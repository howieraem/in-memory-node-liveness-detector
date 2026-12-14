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
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/klog/v2"
	"k8s.io/utils/clock"
)

const (
	// DefaultKubeletLocalHealthzURL is kubelet's default unauthenticated
	// loopback PingHealthz endpoint (healthzPort: 10248, healthzBindAddress: 127.0.0.1).
	DefaultKubeletLocalHealthzURL = "http://127.0.0.1:10248/healthz"
	// DefaultHeartbeatInterval is the agent's push cadence.
	DefaultHeartbeatInterval = 5 * time.Second
	// DefaultKubeletTimeout is the local kubelet /healthz probe timeout.
	DefaultKubeletTimeout = 2 * time.Second
	// DefaultHeartbeatTimeout is the per-replica heartbeat POST timeout.
	DefaultHeartbeatTimeout = 2 * time.Second
	// maxAgentResponseBytes bounds HTTP response body draining for connection reuse.
	maxAgentResponseBytes = 64 << 10
)

// HostResolver resolves a headless Service hostname into backend pod IPs.
type HostResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// AgentConfig configures the DaemonSet node heartbeat agent.
type AgentConfig struct {
	NodeName          string
	KubeletHealthzURL string
	// DetectorService is a host:port (typically a headless Service DNS name,
	// e.g. "in-memory-node-liveness-detector.kube-system.svc.cluster.local:8080")
	// whose resolved IPs all receive fan-out heartbeats so standby replicas stay warm.
	DetectorService string
	// DetectorScheme is the URL scheme used with DetectorService (defaults to "http").
	DetectorScheme string
	// DetectorURLs optionally specifies explicit detector base URLs (e.g.
	// "http://127.0.0.1:8080") in addition to or instead of DetectorService.
	DetectorURLs      []string
	TokenFile         string
	HeartbeatInterval time.Duration
	KubeletTimeout    time.Duration
	HeartbeatTimeout  time.Duration

	KubeletClient  *http.Client
	DetectorClient *http.Client
	Resolver       HostResolver
	Clock          clock.WithTicker
}

// DefaultAgentConfig returns production defaults for the DaemonSet node agent.
func DefaultAgentConfig() AgentConfig {
	return AgentConfig{
		KubeletHealthzURL: DefaultKubeletLocalHealthzURL,
		DetectorScheme:    "http",
		HeartbeatInterval: DefaultHeartbeatInterval,
		KubeletTimeout:    DefaultKubeletTimeout,
		HeartbeatTimeout:  DefaultHeartbeatTimeout,
	}
}

// Validate checks AgentConfig invariants.
func (c *AgentConfig) Validate() error {
	if strings.TrimSpace(c.NodeName) == "" {
		return fmt.Errorf("nodeName must not be empty")
	}
	if err := validateHTTPOrHTTPSURL(c.KubeletHealthzURL); err != nil {
		return fmt.Errorf("invalid kubeletHealthzURL: %w", err)
	}
	if strings.TrimSpace(c.DetectorService) == "" && len(c.DetectorURLs) == 0 {
		return fmt.Errorf("either detectorService or detectorURLs must be configured")
	}
	if svc := strings.TrimSpace(c.DetectorService); svc != "" {
		host, port, err := net.SplitHostPort(svc)
		if err != nil {
			return fmt.Errorf("detectorService %q must be host:port: %w", c.DetectorService, err)
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("detectorService %q must include a host", c.DetectorService)
		}
		if err := validatePort(port); err != nil {
			return fmt.Errorf("detectorService %q has invalid port: %w", c.DetectorService, err)
		}
	}
	scheme := strings.ToLower(strings.TrimSpace(c.DetectorScheme))
	if scheme != "" && scheme != "http" && scheme != "https" {
		return fmt.Errorf("detectorScheme %q must be http or https", c.DetectorScheme)
	}
	for _, u := range c.DetectorURLs {
		if err := validateHTTPOrHTTPSURL(u); err != nil {
			return fmt.Errorf("invalid detectorURL: %w", err)
		}
	}
	if c.HeartbeatInterval <= 0 {
		return fmt.Errorf("heartbeatInterval (%v) must be positive", c.HeartbeatInterval)
	}
	if c.KubeletTimeout <= 0 {
		return fmt.Errorf("kubeletTimeout (%v) must be positive", c.KubeletTimeout)
	}
	if c.HeartbeatTimeout <= 0 {
		return fmt.Errorf("heartbeatTimeout (%v) must be positive", c.HeartbeatTimeout)
	}
	return nil
}

func validateHTTPOrHTTPSURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("URL must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("parsing %q: %w", rawURL, err)
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%q must use http or https scheme", rawURL)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("%q must include a host", rawURL)
	}
	if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("%q has empty port", rawURL)
	}
	if port := u.Port(); port != "" {
		if err := validatePort(port); err != nil {
			return fmt.Errorf("%q has invalid port: %w", rawURL, err)
		}
	}
	return nil
}

func validatePort(port string) error {
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("port %q must be between 1 and 65535", port)
	}
	return nil
}

type heartbeatTarget struct {
	url    string
	client *http.Client
}

// Agent probes kubelet's local /healthz endpoint and fans out authenticated
// heartbeats to every detector Deployment replica.
type Agent struct {
	cfg                   AgentConfig
	kubeletClient         *http.Client
	detectorClient        *http.Client
	serviceDetectorClient *http.Client
	resolver              HostResolver
	clock                 clock.WithTicker
	payload               []byte
}

// NewAgent validates cfg and constructs a DaemonSet heartbeat Agent.
func NewAgent(cfg AgentConfig) (*Agent, error) {
	cfg.NodeName = strings.TrimSpace(cfg.NodeName)
	cfg.KubeletHealthzURL = strings.TrimSpace(cfg.KubeletHealthzURL)
	cfg.DetectorService = strings.TrimSpace(cfg.DetectorService)
	cfg.TokenFile = strings.TrimSpace(cfg.TokenFile)
	cfg.DetectorScheme = strings.ToLower(strings.TrimSpace(cfg.DetectorScheme))
	if cfg.DetectorScheme == "" {
		cfg.DetectorScheme = "http"
	}
	if len(cfg.DetectorURLs) > 0 {
		clonedURLs := make([]string, 0, len(cfg.DetectorURLs))
		for _, u := range cfg.DetectorURLs {
			if trimmed := strings.TrimSpace(u); trimmed != "" {
				clonedURLs = append(clonedURLs, trimmed)
			}
		}
		cfg.DetectorURLs = clonedURLs
	} else {
		cfg.DetectorURLs = nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	kubeletClient := cfg.KubeletClient
	if kubeletClient == nil {
		kubeletClient = &http.Client{}
	}
	detectorClient := cfg.DetectorClient
	if detectorClient == nil {
		detectorClient = &http.Client{}
	}
	serviceDetectorClient := serviceClientForDetector(detectorClient, cfg.DetectorService, cfg.DetectorScheme)
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}
	payload, err := json.Marshal(Request{NodeName: cfg.NodeName})
	if err != nil {
		return nil, fmt.Errorf("marshaling heartbeat payload: %w", err)
	}

	return &Agent{
		cfg:                   cfg,
		kubeletClient:         kubeletClient,
		detectorClient:        detectorClient,
		serviceDetectorClient: serviceDetectorClient,
		resolver:              resolver,
		clock:                 clk,
		payload:               payload,
	}, nil
}

func serviceClientForDetector(base *http.Client, detectorService, scheme string) *http.Client {
	if detectorService == "" || scheme != "https" {
		return base
	}
	host, _, err := net.SplitHostPort(detectorService)
	if err != nil || net.ParseIP(host) != nil {
		return base
	}
	var transport *http.Transport
	if base.Transport == nil {
		transport, _ = http.DefaultTransport.(*http.Transport)
	} else {
		transport, _ = base.Transport.(*http.Transport)
	}
	if transport == nil {
		return base
	}
	cloned := transport.Clone()
	if cloned.TLSClientConfig == nil {
		cloned.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
		}
	} else if cloned.TLSClientConfig.ServerName == "" {
		cloned.TLSClientConfig.ServerName = host
	}
	clientCopy := *base
	clientCopy.Transport = cloned
	return &clientCopy
}

// Run executes the probe-and-push loop until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	logger := klog.FromContext(ctx)
	logger.Info("Starting node liveness heartbeat agent",
		"node", a.cfg.NodeName,
		"kubeletHealthzURL", a.cfg.KubeletHealthzURL,
		"detectorService", a.cfg.DetectorService,
		"detectorURLs", a.cfg.DetectorURLs,
		"heartbeatInterval", a.cfg.HeartbeatInterval,
	)

	if err := a.RunOnce(ctx); err != nil {
		logger.Error(err, "Initial heartbeat cycle failed", "node", a.cfg.NodeName)
	}

	ticker := a.clock.NewTicker(a.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("Shutting down node liveness heartbeat agent", "node", a.cfg.NodeName)
			return nil
		case <-ticker.C():
			if err := a.RunOnce(ctx); err != nil {
				logger.Error(err, "Heartbeat cycle failed", "node", a.cfg.NodeName)
			}
		}
	}
}

// RunOnce checks local kubelet health and, if healthy, fans out a heartbeat
// POST to all resolved detector endpoints.
func (a *Agent) RunOnce(ctx context.Context) error {
	if err := a.checkLocalKubelet(ctx); err != nil {
		return fmt.Errorf("local kubelet healthz check failed: %w", err)
	}

	token, err := a.readToken()
	if err != nil {
		return err
	}

	endpoints, err := a.resolveEndpoints(ctx)
	if err != nil {
		return err
	}
	if len(endpoints) == 0 {
		return fmt.Errorf("no detector endpoints resolved")
	}

	logger := klog.FromContext(ctx)
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		succeeded int
		errs      []string
	)
	for _, ep := range endpoints {
		wg.Add(1)
		go func(target heartbeatTarget) {
			defer wg.Done()
			if err := a.postHeartbeat(ctx, target, token); err != nil {
				logger.V(2).Info("Heartbeat POST to replica failed", "endpoint", target.url, "err", err)
				mu.Lock()
				errs = append(errs, fmt.Sprintf("%s: %v", target.url, err))
				mu.Unlock()
				return
			}
			mu.Lock()
			succeeded++
			mu.Unlock()
		}(ep)
	}
	wg.Wait()

	if len(errs) > 0 {
		slices.Sort(errs)
	}
	if succeeded == 0 {
		return fmt.Errorf("all %d detector heartbeat POSTs failed: %s", len(endpoints), strings.Join(errs, "; "))
	}
	if len(errs) > 0 {
		logger.Error(errors.New(strings.Join(errs, "; ")), "Partial detector heartbeat fan-out failure",
			"node", a.cfg.NodeName,
			"succeeded", succeeded,
			"failed", len(errs),
			"total", len(endpoints),
		)
	}
	return nil
}

func (a *Agent) checkLocalKubelet(ctx context.Context) error {
	probeCtx, cancel := context.WithTimeout(ctx, a.cfg.KubeletTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, a.cfg.KubeletHealthzURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.kubeletClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAgentResponseBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (a *Agent) readToken() (string, error) {
	if strings.TrimSpace(a.cfg.TokenFile) == "" {
		return "", nil
	}
	raw, err := os.ReadFile(a.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("reading heartbeat token file %q: %w", a.cfg.TokenFile, err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if token := strings.TrimSpace(line); token != "" {
			return token, nil
		}
	}
	return "", fmt.Errorf("heartbeat token file %q is empty", a.cfg.TokenFile)
}

func (a *Agent) resolveEndpoints(ctx context.Context) ([]heartbeatTarget, error) {
	seen := make(map[string]struct{})
	var endpoints []heartbeatTarget
	add := func(raw string, client *http.Client) {
		trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
		if trimmed == "" {
			return
		}
		if !strings.HasSuffix(trimmed, HeartbeatPath) {
			trimmed += HeartbeatPath
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			endpoints = append(endpoints, heartbeatTarget{url: trimmed, client: client})
		}
	}

	for _, u := range a.cfg.DetectorURLs {
		add(u, a.detectorClient)
	}

	if strings.TrimSpace(a.cfg.DetectorService) != "" {
		host, port, err := net.SplitHostPort(a.cfg.DetectorService)
		if err != nil {
			return nil, fmt.Errorf("parsing detectorService %q: %w", a.cfg.DetectorService, err)
		}
		lookupCtx, cancel := context.WithTimeout(ctx, a.cfg.HeartbeatTimeout)
		addrs, err := a.resolver.LookupHost(lookupCtx, host)
		cancel()
		if err != nil {
			if len(endpoints) == 0 {
				return nil, fmt.Errorf("resolving detector service %q: %w", host, err)
			}
			klog.FromContext(ctx).V(2).Info("DNS lookup for detectorService failed; using explicit detectorURLs", "host", host, "err", err)
		} else {
			for _, ip := range addrs {
				u := (&url.URL{
					Scheme: a.cfg.DetectorScheme,
					Host:   net.JoinHostPort(ip, port),
					Path:   HeartbeatPath,
				}).String()
				add(u, a.serviceDetectorClient)
			}
		}
	}

	return endpoints, nil
}

func (a *Agent) postHeartbeat(ctx context.Context, target heartbeatTarget, token string) error {
	postCtx, cancel := context.WithTimeout(ctx, a.cfg.HeartbeatTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, target.url, bytes.NewReader(a.payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := target.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAgentResponseBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
