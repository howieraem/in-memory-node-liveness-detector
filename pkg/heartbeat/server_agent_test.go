/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package heartbeat

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/klog/v2"
	"k8s.io/klog/v2/ktesting"
	testingclock "k8s.io/utils/clock/testing"
)

type staticResolver struct {
	addrs []string
	err   error
}

func (r staticResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	return r.addrs, r.err
}

type stubAuthenticator struct {
	err error
}

func (s stubAuthenticator) Authenticate(_ context.Context, _ *http.Request, _ string) error {
	return s.err
}

func TestServerEndpoints(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretFile, []byte("tok-123"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	auth, err := NewSharedSecretAuthenticator(secretFile)
	if err != nil {
		t.Fatalf("NewSharedSecretAuthenticator: %v", err)
	}
	clk := testingclock.NewFakeClock(time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	store, err := NewStore(StoreConfig{GracePeriod: 30 * time.Second, Clock: clk})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv, err := NewServer(store, auth)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// /healthz and /readyz return 200.
	for _, p := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", p, rec.Code)
		}
	}

	// Non-POST rejected with 405.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, HeartbeatPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET %s status = %d, want 405", HeartbeatPath, rec.Code)
	}

	// Malformed JSON and oversized request bodies rejected with 400.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, HeartbeatPath, strings.NewReader(`{bad`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d, want 400", rec.Code)
	}
	oversized := fmt.Sprintf(`{"nodeName":%q}`, strings.Repeat("a", 5000))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, HeartbeatPath, strings.NewReader(oversized)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized POST status = %d, want 400", rec.Code)
	}

	// Empty nodeName rejected with 400.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, HeartbeatPath, strings.NewReader(`{"nodeName":""}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty nodeName status = %d, want 400", rec.Code)
	}

	// Unauthenticated POST rejected with 401.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, HeartbeatPath, strings.NewReader(`{"nodeName":"node-1"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status = %d, want 401", rec.Code)
	}

	// Valid POST returns 204 and updates Store.
	req := httptest.NewRequest(http.MethodPost, HeartbeatPath, strings.NewReader(`{"nodeName":"node-1"}`))
	req.Header.Set("Authorization", "Bearer tok-123")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid POST status = %d, want 204", rec.Code)
	}
	if _, ok := store.LastSeen("node-1"); !ok {
		t.Fatalf("expected node-1 heartbeat recorded in store")
	}
}

func TestServerAuthErrorStatusMapping(t *testing.T) {
	store, err := NewStore(DefaultStoreConfig())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	for _, tc := range []struct {
		name         string
		authErr      error
		wantCode     int
		wantV0LogSub string
	}{
		{
			name:     "ErrUnauthenticated maps to 401",
			authErr:  fmt.Errorf("%w: bad token", ErrUnauthenticated),
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "ErrForbidden maps to 403",
			authErr:  fmt.Errorf("%w: node mismatch", ErrForbidden),
			wantCode: http.StatusForbidden,
		},
		{
			name:         "ErrUnavailable maps to 503",
			authErr:      fmt.Errorf("%w: jwks down", ErrUnavailable),
			wantCode:     http.StatusServiceUnavailable,
			wantV0LogSub: "Heartbeat authentication unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := NewServer(store, stubAuthenticator{err: tc.authErr})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			logger := ktesting.NewLogger(t, ktesting.NewConfig(ktesting.Verbosity(0), ktesting.BufferLogs(true)))
			ctx := klog.NewContext(context.Background(), logger)
			req := httptest.NewRequest(http.MethodPost, HeartbeatPath, strings.NewReader(`{"nodeName":"node-1"}`)).WithContext(ctx)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			logged := logger.GetSink().(ktesting.Underlier).GetBuffer().String()
			if tc.wantV0LogSub == "" {
				if logged != "" {
					t.Fatalf("expected no V(0) log output, got %q", logged)
				}
			} else if !strings.Contains(logged, tc.wantV0LogSub) {
				t.Fatalf("expected V(0) log containing %q, got %q", tc.wantV0LogSub, logged)
			}
		})
	}
}

func TestAgentLocalHealthzGateAndHeadlessFanOut(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "token")
	if err := os.WriteFile(secretFile, []byte("shared-token"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	auth, err := NewSharedSecretAuthenticator(secretFile)
	if err != nil {
		t.Fatalf("NewSharedSecretAuthenticator: %v", err)
	}

	var kubeletHealthy atomic.Bool
	kubeletHealthy.Store(true)
	kubeletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		if !kubeletHealthy.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("unhealthy"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer kubeletSrv.Close()

	// Spin up two detector replicas listening on different loopback addresses
	// to verify headless-Service fan-out warms both leader and standby.
	store1, _ := NewStore(DefaultStoreConfig())
	srv1, _ := NewServer(store1, auth)
	ts1 := httptest.NewServer(srv1.Handler())
	defer ts1.Close()

	store2, _ := NewStore(DefaultStoreConfig())
	srv2, _ := NewServer(store2, auth)
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	// Test DNS fan-out using DetectorService + explicit DetectorURLs.
	host1, port1, err := net.SplitHostPort(ts1.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	cfg := DefaultAgentConfig()
	cfg.NodeName = "worker-1"
	cfg.KubeletHealthzURL = kubeletSrv.URL + "/healthz"
	cfg.DetectorService = "detector.kube-system.svc.cluster.local:" + port1
	cfg.DetectorURLs = []string{ts2.URL}
	cfg.TokenFile = secretFile
	cfg.Resolver = staticResolver{addrs: []string{host1}}

	agent, err := NewAgent(cfg)
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}

	// 1. Healthy local kubelet -> heartbeats reach BOTH replicas.
	if err := agent.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce() unexpected error: %v", err)
	}
	if _, ok := store1.LastSeen("worker-1"); !ok {
		t.Fatalf("replica 1 did not receive fan-out heartbeat")
	}
	if _, ok := store2.LastSeen("worker-1"); !ok {
		t.Fatalf("replica 2 did not receive fan-out heartbeat")
	}

	// 2. Unhealthy local kubelet -> agent suppresses heartbeat and returns error.
	store1.Delete("worker-1")
	store2.Delete("worker-1")
	kubeletHealthy.Store(false)
	if err := agent.RunOnce(context.Background()); err == nil {
		t.Fatalf("expected RunOnce() error when local kubelet /healthz returns 500")
	}
	if _, ok := store1.LastSeen("worker-1"); ok {
		t.Fatalf("agent must not push heartbeat when local kubelet is unhealthy")
	}

	// 3. Partial replica outage -> heartbeat still succeeds against surviving replica
	// and logs a V(0) warning about the partial fan-out failure.
	kubeletHealthy.Store(true)
	ts2.Close()
	logger := ktesting.NewLogger(t, ktesting.NewConfig(ktesting.Verbosity(0), ktesting.BufferLogs(true)))
	partialCtx := klog.NewContext(context.Background(), logger)
	if err := agent.RunOnce(partialCtx); err != nil {
		t.Fatalf("expected RunOnce() to succeed while replica 1 is healthy, got: %v", err)
	}
	if _, ok := store1.LastSeen("worker-1"); !ok {
		t.Fatalf("surviving replica 1 did not receive heartbeat")
	}
	logged := logger.GetSink().(ktesting.Underlier).GetBuffer().String()
	if !strings.Contains(logged, "Partial detector heartbeat fan-out failure") {
		t.Fatalf("expected V(0) partial fan-out failure log, got %q", logged)
	}
}

func TestAgentConfigValidationAndTokenRead(t *testing.T) {
	baseCfg := func() AgentConfig {
		cfg := DefaultAgentConfig()
		cfg.NodeName = "worker-1"
		cfg.DetectorURLs = []string{"http://127.0.0.1:8080/v1/heartbeat"}
		return cfg
	}

	mutate := func(fn func(*AgentConfig)) AgentConfig {
		c := baseCfg()
		fn(&c)
		return c
	}

	invalidCases := []struct {
		name string
		cfg  AgentConfig
	}{
		{name: "empty nodeName", cfg: mutate(func(c *AgentConfig) { c.NodeName = "   " })},
		{name: "non-http kubelet URL", cfg: mutate(func(c *AgentConfig) { c.KubeletHealthzURL = "ftp://127.0.0.1:10248/healthz" })},
		{name: "hostless kubelet URL", cfg: mutate(func(c *AgentConfig) { c.KubeletHealthzURL = "http:///healthz" })},
		{name: "missing endpoints", cfg: mutate(func(c *AgentConfig) { c.DetectorURLs = nil; c.DetectorService = "" })},
		{name: "invalid detectorService", cfg: mutate(func(c *AgentConfig) { c.DetectorService = "detector-svc" })},
		{name: "detectorService empty host", cfg: mutate(func(c *AgentConfig) { c.DetectorService = ":8080" })},
		{name: "detectorService empty port", cfg: mutate(func(c *AgentConfig) { c.DetectorService = "svc:" })},
		{name: "detectorService non-numeric port", cfg: mutate(func(c *AgentConfig) { c.DetectorService = "svc:abc" })},
		{name: "detectorService port 0", cfg: mutate(func(c *AgentConfig) { c.DetectorService = "svc:0" })},
		{name: "detectorService port >65535", cfg: mutate(func(c *AgentConfig) { c.DetectorService = "svc:65536" })},
		{name: "empty-host kubelet URL", cfg: mutate(func(c *AgentConfig) { c.KubeletHealthzURL = "http://:8080/healthz" })},
		{name: "empty-port kubelet URL", cfg: mutate(func(c *AgentConfig) { c.KubeletHealthzURL = "http://127.0.0.1:/healthz" })},
		{name: "out-of-range-port kubelet URL", cfg: mutate(func(c *AgentConfig) { c.KubeletHealthzURL = "http://127.0.0.1:70000/healthz" })},
		{name: "invalid detectorScheme", cfg: mutate(func(c *AgentConfig) { c.DetectorScheme = "gopher" })},
		{name: "non-http detectorURL", cfg: mutate(func(c *AgentConfig) { c.DetectorURLs = []string{"file:///tmp/hb"} })},
		{name: "empty-host detectorURL", cfg: mutate(func(c *AgentConfig) { c.DetectorURLs = []string{"http://:8080"} })},
		{name: "port-0 detectorURL", cfg: mutate(func(c *AgentConfig) { c.DetectorURLs = []string{"http://127.0.0.1:0"} })},
		{name: "non-positive heartbeatInterval", cfg: mutate(func(c *AgentConfig) { c.HeartbeatInterval = 0 })},
		{name: "non-positive kubeletTimeout", cfg: mutate(func(c *AgentConfig) { c.KubeletTimeout = -time.Second })},
		{name: "non-positive heartbeatTimeout", cfg: mutate(func(c *AgentConfig) { c.HeartbeatTimeout = 0 })},
	}
	for _, tc := range invalidCases {
		if _, err := NewAgent(tc.cfg); err == nil {
			t.Fatalf("%s: expected NewAgent error", tc.name)
		}
	}

	// NewAgent trims/clones DetectorURLs and isolates caller slice mutations.
	callerURLs := []string{"  http://127.0.0.1:8080/v1/heartbeat  ", "   "}
	cfg := baseCfg()
	cfg.DetectorURLs = callerURLs
	agent, err := NewAgent(cfg)
	if err != nil {
		t.Fatalf("NewAgent valid trimmed URLs: %v", err)
	}
	callerURLs[0] = "http://mutated.example.com"
	if len(agent.cfg.DetectorURLs) != 1 || agent.cfg.DetectorURLs[0] != "http://127.0.0.1:8080/v1/heartbeat" {
		t.Fatalf("unexpected cloned DetectorURLs: %#v", agent.cfg.DetectorURLs)
	}

	// readToken ignores blank leading lines and extracts only the first non-empty line.
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("\n  \n  first-line-token  \nsecond-line-ignored\n"), 0o600); err != nil {
		t.Fatalf("WriteFile token: %v", err)
	}
	cfg.TokenFile = tokenPath
	agent, err = NewAgent(cfg)
	if err != nil {
		t.Fatalf("NewAgent with tokenFile: %v", err)
	}
	tok, err := agent.readToken()
	if err != nil || tok != "first-line-token" {
		t.Fatalf("readToken() = (%q, %v), want (%q, nil)", tok, err, "first-line-token")
	}

	blankTokenPath := filepath.Join(t.TempDir(), "blank-token")
	if err := os.WriteFile(blankTokenPath, []byte("\n  \n\t\n"), 0o600); err != nil {
		t.Fatalf("WriteFile blank token: %v", err)
	}
	cfg.TokenFile = blankTokenPath
	agent, err = NewAgent(cfg)
	if err != nil {
		t.Fatalf("NewAgent with blank tokenFile: %v", err)
	}
	if _, err := agent.readToken(); err == nil {
		t.Fatalf("expected error for whitespace-only token file")
	}

	ipv6Cfg := baseCfg()
	ipv6Cfg.DetectorService = "[::1]:8080"
	ipv6Cfg.DetectorURLs = []string{"http://[::1]:8080"}
	if _, err := NewAgent(ipv6Cfg); err != nil {
		t.Fatalf("expected valid IPv6 config to succeed, got: %v", err)
	}
}

func TestAgentHTTPSDetectorServiceServerName(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}

	signLeaf := func(serial int64, dnsNames []string, ipAddrs []net.IP) tls.Certificate {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey leaf: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "leaf"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     dnsNames,
			IPAddresses:  ipAddrs,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("CreateCertificate leaf: %v", err)
		}
		return tls.Certificate{
			Certificate: [][]byte{der, caDER},
			PrivateKey:  key,
		}
	}

	const serviceDNS = "detector.kube-system.svc.cluster.local"
	serviceCert := signLeaf(2, []string{serviceDNS}, nil)
	ipCert := signLeaf(3, nil, []net.IP{net.ParseIP("127.0.0.1")})

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	dir := t.TempDir()
	secretFile := filepath.Join(dir, "token")
	if err := os.WriteFile(secretFile, []byte("shared-token"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	auth, err := NewSharedSecretAuthenticator(secretFile)
	if err != nil {
		t.Fatalf("NewSharedSecretAuthenticator: %v", err)
	}

	kubeletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer kubeletSrv.Close()

	store1, _ := NewStore(DefaultStoreConfig())
	srv1, _ := NewServer(store1, auth)
	ts1 := httptest.NewUnstartedServer(srv1.Handler())
	ts1.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serviceCert},
	}
	ts1.StartTLS()
	defer ts1.Close()

	store2, _ := NewStore(DefaultStoreConfig())
	srv2, _ := NewServer(store2, auth)
	ts2 := httptest.NewUnstartedServer(srv2.Handler())
	ts2.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{ipCert},
	}
	ts2.StartTLS()
	defer ts2.Close()

	host1, port1, err := net.SplitHostPort(ts1.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	baseTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    caPool,
		},
	}
	baseClient := &http.Client{Transport: baseTransport}

	cfg := DefaultAgentConfig()
	cfg.NodeName = "worker-1"
	cfg.KubeletHealthzURL = kubeletSrv.URL
	cfg.DetectorScheme = "https"
	cfg.DetectorService = serviceDNS + ":" + port1
	cfg.DetectorURLs = []string{ts2.URL}
	cfg.TokenFile = secretFile
	cfg.Resolver = staticResolver{addrs: []string{host1}}
	cfg.DetectorClient = baseClient

	agent, err := NewAgent(cfg)
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	if err := agent.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce() HTTPS fan-out failed: %v", err)
	}
	if _, ok := store1.LastSeen("worker-1"); !ok {
		t.Fatalf("HTTPS DetectorService endpoint did not receive heartbeat")
	}
	if _, ok := store2.LastSeen("worker-1"); !ok {
		t.Fatalf("HTTPS DetectorURLs endpoint did not receive heartbeat")
	}
	if got := baseTransport.TLSClientConfig.ServerName; got != "" {
		t.Fatalf("caller TLSClientConfig.ServerName mutated to %q", got)
	}

	// Explicit caller ServerName must be preserved rather than overwritten.
	explicitClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
				ServerName: "custom.example.com",
			},
		},
	}
	derived := serviceClientForDetector(explicitClient, cfg.DetectorService, "https")
	gotServerName := derived.Transport.(*http.Transport).TLSClientConfig.ServerName
	if gotServerName != "custom.example.com" {
		t.Fatalf("derived ServerName = %q, want %q", gotServerName, "custom.example.com")
	}
}
