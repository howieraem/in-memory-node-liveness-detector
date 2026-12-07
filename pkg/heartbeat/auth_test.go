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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	testingclock "k8s.io/utils/clock/testing"
)

func signJWTWithAlg(t *testing.T, alg, kid string, priv any, claims map[string]any) string {
	t.Helper()
	hdr := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		hdr["kid"] = kid
	}
	hdrBytes, _ := json.Marshal(hdr)
	payBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)

	var sig []byte
	switch alg {
	case "none":
		return input + "."
	case "RS256", "RS384", "RS512":
		hashAlg := crypto.SHA256
		switch alg {
		case "RS384":
			hashAlg = crypto.SHA384
		case "RS512":
			hashAlg = crypto.SHA512
		}
		h := hashAlg.New()
		h.Write([]byte(input))
		var err error
		sig, err = rsa.SignPKCS1v15(rand.Reader, priv.(*rsa.PrivateKey), hashAlg, h.Sum(nil))
		if err != nil {
			t.Fatalf("rsa.SignPKCS1v15(%s): %v", alg, err)
		}
	case "ES256", "ES384", "ES512":
		hashAlg := crypto.SHA256
		coordLen := 32
		switch alg {
		case "ES384":
			hashAlg = crypto.SHA384
			coordLen = 48
		case "ES512":
			hashAlg = crypto.SHA512
			coordLen = 66
		}
		h := hashAlg.New()
		h.Write([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, priv.(*ecdsa.PrivateKey), h.Sum(nil))
		if err != nil {
			t.Fatalf("ecdsa.Sign(%s): %v", alg, err)
		}
		sig = make([]byte, 2*coordLen)
		r.FillBytes(sig[:coordLen])
		s.FillBytes(sig[coordLen:])
	default:
		t.Fatalf("unsupported test signing alg %q", alg)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	return signJWTWithAlg(t, "RS256", kid, priv, claims)
}

func signES256JWT(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	return signJWTWithAlg(t, "ES256", kid, priv, claims)
}

func rsaJWK(kid, alg string, pub *rsa.PublicKey) jwkKey {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return jwkKey{
		Kty: "RSA",
		Use: "sig",
		Kid: kid,
		Alg: alg,
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

func ecJWK(t *testing.T, kid, alg, crv string, coordLen int, pub *ecdsa.PublicKey) jwkKey {
	t.Helper()
	raw, err := pub.Bytes()
	if err != nil {
		t.Fatalf("pub.Bytes: %v", err)
	}
	if len(raw) != 1+2*coordLen || raw[0] != 0x04 {
		t.Fatalf("unexpected %s uncompressed public key length %d", crv, len(raw))
	}
	return jwkKey{
		Kty: "EC",
		Use: "sig",
		Kid: kid,
		Alg: alg,
		Crv: crv,
		X:   base64.RawURLEncoding.EncodeToString(raw[1 : 1+coordLen]),
		Y:   base64.RawURLEncoding.EncodeToString(raw[1+coordLen:]),
	}
}

func baseTestClaims(now time.Time, issuer, nodeName string) map[string]any {
	return map[string]any{
		"iss": issuer,
		"sub": DefaultAgentSubject,
		"aud": []string{DefaultAudience},
		"exp": now.Add(time.Hour).Unix(),
		"nbf": now.Add(-time.Minute).Unix(),
		"kubernetes.io": map[string]any{
			"namespace": "kube-system",
			"node": map[string]any{
				"name": nodeName,
				"uid":  "uid-" + nodeName,
			},
		},
	}
}

func reqWithBearer(tok string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/heartbeat", nil)
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	return r
}

func TestNewOIDCJWKSAuthenticatorValidation(t *testing.T) {
	hc := &http.Client{}
	tests := []struct {
		name    string
		cfg     OIDCJWKSConfig
		wantErr bool
	}{
		{
			name:    "nil HTTPClient rejected",
			cfg:     OIDCJWKSConfig{DiscoveryURL: "https://apiserver.local/.well-known/openid-configuration"},
			wantErr: true,
		},
		{
			name:    "missing DiscoveryURL and JWKS/Issuer rejected",
			cfg:     OIDCJWKSConfig{HTTPClient: hc, Issuer: "https://iss"},
			wantErr: true,
		},
		{
			name:    "non-HTTPS DiscoveryURL rejected",
			cfg:     OIDCJWKSConfig{HTTPClient: hc, DiscoveryURL: "http://apiserver.local/.well-known/openid-configuration"},
			wantErr: true,
		},
		{
			name:    "non-HTTPS JWKSURL rejected",
			cfg:     OIDCJWKSConfig{HTTPClient: hc, Issuer: "https://iss", JWKSURL: "http://apiserver.local/jwks"},
			wantErr: true,
		},
		{
			name: "negative RefreshInterval rejected",
			cfg: OIDCJWKSConfig{
				HTTPClient:      hc,
				DiscoveryURL:    "https://apiserver.local/.well-known/openid-configuration",
				RefreshInterval: -time.Second,
			},
			wantErr: true,
		},
		{
			name: "negative MinRefreshGap rejected",
			cfg: OIDCJWKSConfig{
				HTTPClient:    hc,
				DiscoveryURL:  "https://apiserver.local/.well-known/openid-configuration",
				MinRefreshGap: -time.Second,
			},
			wantErr: true,
		},
		{
			name: "negative ClockSkewLeeway rejected",
			cfg: OIDCJWKSConfig{
				HTTPClient:      hc,
				DiscoveryURL:    "https://apiserver.local/.well-known/openid-configuration",
				ClockSkewLeeway: -time.Second,
			},
			wantErr: true,
		},
		{
			name: "valid config trimmed and defaults applied",
			cfg: OIDCJWKSConfig{
				HTTPClient:   hc,
				DiscoveryURL: "  https://apiserver.local/.well-known/openid-configuration  ",
				Audience:     "   ",
			},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := NewOIDCJWKSAuthenticator(tc.cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewOIDCJWKSAuthenticator() err = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if auth.cfg.Audience != DefaultAudience {
				t.Fatalf("Audience = %q, want %q", auth.cfg.Audience, DefaultAudience)
			}
			if len(auth.allowedSubjects) != 1 || auth.allowedSubjects[0] != DefaultAgentSubject {
				t.Fatalf("default allowedSubjects = %v, want [%q]", auth.allowedSubjects, DefaultAgentSubject)
			}
		})
	}

	// Verify caller slice mutations do not affect allowedSubjects.
	callerSubs := []string{"system:serviceaccount:kube-system:agent-a"}
	auth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
		HTTPClient:      hc,
		Issuer:          "https://iss",
		JWKSURL:         "https://apiserver.local/jwks",
		AllowedSubjects: callerSubs,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator: %v", err)
	}
	callerSubs[0] = "mutated"
	if auth.allowedSubjects[0] != "system:serviceaccount:kube-system:agent-a" {
		t.Fatalf("allowedSubjects aliased caller slice: %v", auth.allowedSubjects)
	}
}

func TestOIDCJWKSAuthenticatorVerificationAndAntiSpoofing(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	var (
		mu               sync.RWMutex
		currentKeys      = []jwkKey{rsaJWK("rsa-1", "RS256", &rsaKey.PublicKey), ecJWK(t, "ec-1", "ES256", "P-256", 32, &ecKey1.PublicKey)}
		discoveryFetches atomic.Int32
		jwksFetches      atomic.Int32
		issuer           = "https://kubernetes.default.svc.cluster.local"
	)

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			discoveryFetches.Add(1)
			_ = json.NewEncoder(w).Encode(openIDConfiguration{
				Issuer:  issuer,
				JWKSURI: srv.URL + "/openid/v1/jwks",
			})
		case "/openid/v1/jwks":
			jwksFetches.Add(1)
			mu.RLock()
			keys := append([]jwkKey(nil), currentKeys...)
			mu.RUnlock()
			_ = json.NewEncoder(w).Encode(jwkSet{Keys: keys})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clk := testingclock.NewFakeClock(now)

	auth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
		DiscoveryURL:    srv.URL + "/.well-known/openid-configuration",
		Audience:        DefaultAudience,
		AllowedSubjects: []string{DefaultAgentSubject},
		MinRefreshGap:   time.Minute,
		ClockSkewLeeway: 30 * time.Second,
		HTTPClient:      srv.Client(),
		Clock:           clk,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator: %v", err)
	}

	ctx := context.Background()
	if err := auth.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if discoveryFetches.Load() != 1 || jwksFetches.Load() != 1 {
		t.Fatalf("expected 1 discovery and 1 JWKS fetch, got disc=%d jwks=%d", discoveryFetches.Load(), jwksFetches.Load())
	}

	// Valid RS256 and ES256 tokens succeed with zero extra fetches.
	if err := auth.Authenticate(ctx, reqWithBearer(signRS256JWT(t, rsaKey, "rsa-1", baseTestClaims(now, issuer, "node-a"))), "node-a"); err != nil {
		t.Fatalf("RS256 valid token rejected: %v", err)
	}
	if err := auth.Authenticate(ctx, reqWithBearer(signES256JWT(t, ecKey1, "ec-1", baseTestClaims(now, issuer, "node-a"))), "node-a"); err != nil {
		t.Fatalf("ES256 valid token rejected: %v", err)
	}
	if jwksFetches.Load() != 1 {
		t.Fatalf("expected zero steady-state JWKS fetches, got %d", jwksFetches.Load())
	}

	// Anti-spoofing: valid token bound to node-a cannot heartbeat for node-b -> ErrForbidden.
	err = auth.Authenticate(ctx, reqWithBearer(signES256JWT(t, ecKey1, "ec-1", baseTestClaims(now, issuer, "node-a"))), "node-b")
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("spoofed nodeName err = %v, want ErrForbidden", err)
	}

	// Wrong audience -> ErrForbidden.
	badAud := baseTestClaims(now, issuer, "node-a")
	badAud["aud"] = "wrong-aud"
	if err := auth.Authenticate(ctx, reqWithBearer(signES256JWT(t, ecKey1, "ec-1", badAud)), "node-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("wrong aud err = %v, want ErrForbidden", err)
	}

	// Wrong subject -> ErrForbidden.
	badSub := baseTestClaims(now, issuer, "node-a")
	badSub["sub"] = "system:serviceaccount:default:rogue-pod"
	if err := auth.Authenticate(ctx, reqWithBearer(signES256JWT(t, ecKey1, "ec-1", badSub)), "node-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("wrong sub err = %v, want ErrForbidden", err)
	}

	// Missing kubernetes.io node claim -> ErrForbidden.
	noNode := baseTestClaims(now, issuer, "node-a")
	delete(noNode, "kubernetes.io")
	if err := auth.Authenticate(ctx, reqWithBearer(signES256JWT(t, ecKey1, "ec-1", noNode)), "node-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("missing node claim err = %v, want ErrForbidden", err)
	}

	// Expired token -> ErrUnauthenticated.
	expired := baseTestClaims(now, issuer, "node-a")
	expired["exp"] = now.Add(-2 * time.Minute).Unix()
	if err := auth.Authenticate(ctx, reqWithBearer(signES256JWT(t, ecKey1, "ec-1", expired)), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired token err = %v, want ErrUnauthenticated", err)
	}

	// Invalid signature on known kid -> ErrUnauthenticated without JWKS refetch.
	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	clk.Step(2 * time.Minute)
	if err := auth.Authenticate(ctx, reqWithBearer(signES256JWT(t, otherEC, "ec-1", baseTestClaims(clk.Now(), issuer, "node-a"))), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("bad sig on known kid err = %v, want ErrUnauthenticated", err)
	}
	if jwksFetches.Load() != 1 {
		t.Fatalf("known kid bad sig must not trigger JWKS fetch, got %d", jwksFetches.Load())
	}

	// Key rotation: unknown kid within MinRefreshGap is rate-limited.
	mu.Lock()
	currentKeys = append(currentKeys, ecJWK(t, "ec-2", "ES256", "P-256", 32, &ecKey2.PublicKey))
	mu.Unlock()
	rotatedTok := signES256JWT(t, ecKey2, "ec-2", baseTestClaims(clk.Now(), issuer, "node-a"))
	// Advance only 0s from last failed/initial check? Initial fetch was 2m ago, so reset lastAttempt by forcing a failed unknown-kid check right after wait:
	// First check at t+2m was >1m after initial fetch at t=0, and did NOT trigger JWKS fetch. Move back by setting clk via another unknown kid test below:
	// Here let's verify rotation after MinRefreshGap (2m > 1m) succeeds and reuses discovery (discoveryFetches still == 1).
	if err := auth.Authenticate(ctx, reqWithBearer(rotatedTok), "node-a"); err != nil {
		t.Fatalf("expected rotated key token to succeed after JWKS refresh: %v", err)
	}
	if jwksFetches.Load() != 2 || discoveryFetches.Load() != 1 {
		t.Fatalf("expected discovery=1 jwks=2 after rotation, got disc=%d jwks=%d", discoveryFetches.Load(), jwksFetches.Load())
	}

	// Now verify MinRefreshGap rate-limits another unknown kid added immediately.
	ecKey3, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	mu.Lock()
	currentKeys = append(currentKeys, ecJWK(t, "ec-3", "ES256", "P-256", 32, &ecKey3.PublicKey))
	mu.Unlock()
	tok3 := signES256JWT(t, ecKey3, "ec-3", baseTestClaims(clk.Now(), issuer, "node-a"))
	if err := auth.Authenticate(ctx, reqWithBearer(tok3), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected rate-limited unknown kid to return ErrUnauthenticated, got %v", err)
	}
	if jwksFetches.Load() != 2 {
		t.Fatalf("rate-limited unknown kid must not refetch JWKS, got %d", jwksFetches.Load())
	}
}

func TestOIDCJWKSAlgorithmsClaimsAndJWKConstraints(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaDupKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ec384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P384): %v", err)
	}
	ec521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P521): %v", err)
	}
	unnamedECKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256): %v", err)
	}
	signOnlyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256): %v", err)
	}

	nonVerifyKey := ecJWK(t, "sign-only", "ES256", "P-256", 32, &signOnlyKey.PublicKey)
	nonVerifyKey.KeyOps = []string{"sign"}

	keys := []jwkKey{
		rsaJWK("rsa-multi", "RS256", &rsaKey.PublicKey),
		rsaJWK("rsa-dup", "RS384", &rsaKey.PublicKey),
		rsaJWK("rsa-dup", "RS512", &rsaDupKey.PublicKey), // duplicate kid with distinct key+alg
		ecJWK(t, "ec-384", "ES384", "P-384", 48, &ec384Key.PublicKey),
		ecJWK(t, "ec-512", "ES512", "P-521", 66, &ec521Key.PublicKey),
		ecJWK(t, "", "", "P-256", 32, &unnamedECKey.PublicKey), // unnamed JWK
		nonVerifyKey,
	}

	var jwksFetches atomic.Int32
	issuer := "https://kubernetes.default.svc.cluster.local"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jwksFetches.Add(1)
		_ = json.NewEncoder(w).Encode(jwkSet{Keys: keys})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clk := testingclock.NewFakeClock(now)

	auth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
		Issuer:          issuer,
		JWKSURL:         srv.URL + "/jwks",
		HTTPClient:      srv.Client(),
		Clock:           clk,
		MinRefreshGap:   time.Minute,
		ClockSkewLeeway: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator: %v", err)
	}

	ctx := context.Background()
	if err := auth.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	// Default AllowedSubjects blocks arbitrary workload pods even when empty in config.
	workloadClaims := baseTestClaims(now, issuer, "node-a")
	workloadClaims["sub"] = "system:serviceaccount:default:workload-pod"
	if err := auth.Authenticate(ctx, reqWithBearer(signJWTWithAlg(t, "RS256", "rsa-multi", rsaKey, workloadClaims)), "node-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("default AllowedSubjects should reject workload SA with ErrForbidden, got %v", err)
	}

	// All supported algs work, including duplicate kid entries and single-string aud.
	singleAudClaims := baseTestClaims(now, issuer, "node-a")
	singleAudClaims["aud"] = DefaultAudience

	for _, tc := range []struct {
		alg string
		kid string
		key any
	}{
		{"RS384", "rsa-dup", rsaKey},
		{"RS512", "rsa-dup", rsaDupKey},
		{"ES384", "ec-384", ec384Key},
		{"ES512", "ec-512", ec521Key},
		{"ES256", "", unnamedECKey},
	} {
		tok := signJWTWithAlg(t, tc.alg, tc.kid, tc.key, singleAudClaims)
		if err := auth.Authenticate(ctx, reqWithBearer(tok), "node-a"); err != nil {
			t.Fatalf("valid %s (kid=%q) rejected: %v", tc.alg, tc.kid, err)
		}
	}

	// JWK alg pinning rejects mismatched token alg (rsa-multi is pinned to RS256).
	if err := auth.Authenticate(ctx, reqWithBearer(signJWTWithAlg(t, "RS384", "rsa-multi", rsaKey, singleAudClaims)), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("mismatched jwk.Alg should fail with ErrUnauthenticated, got %v", err)
	}

	// key_ops without "verify" must not be trusted.
	clk.Step(2 * time.Minute)
	now = clk.Now()
	if err := auth.Authenticate(ctx, reqWithBearer(signJWTWithAlg(t, "ES256", "sign-only", signOnlyKey, baseTestClaims(now, issuer, "node-a"))), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("sign-only JWK should be rejected, got %v", err)
	}

	// Invalid signature with omitted kid must NOT trigger a JWKS refresh.
	fetchesBefore := jwksFetches.Load()
	badUnnamedKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := auth.Authenticate(ctx, reqWithBearer(signJWTWithAlg(t, "ES256", "", badUnnamedKey, baseTestClaims(now, issuer, "node-a"))), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("bad sig with empty kid err = %v, want ErrUnauthenticated", err)
	}
	if jwksFetches.Load() != fetchesBefore {
		t.Fatalf("empty kid failure must not refetch JWKS: before=%d after=%d", fetchesBefore, jwksFetches.Load())
	}

	// alg: "none", malformed tokens, bad iss, and nbf outside leeway -> ErrUnauthenticated.
	noneTok := signJWTWithAlg(t, "none", "", nil, baseTestClaims(now, issuer, "node-a"))
	if err := auth.Authenticate(ctx, reqWithBearer(noneTok), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("alg=none err = %v, want ErrUnauthenticated", err)
	}
	if err := auth.Authenticate(ctx, reqWithBearer("only-two.segments"), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("malformed JWT err = %v, want ErrUnauthenticated", err)
	}

	badIss := baseTestClaims(now, "https://wrong-issuer", "node-a")
	if err := auth.Authenticate(ctx, reqWithBearer(signJWTWithAlg(t, "RS256", "rsa-multi", rsaKey, badIss)), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("wrong iss err = %v, want ErrUnauthenticated", err)
	}

	futureNBF := baseTestClaims(now, issuer, "node-a")
	futureNBF["nbf"] = now.Add(2 * time.Minute).Unix()
	if err := auth.Authenticate(ctx, reqWithBearer(signJWTWithAlg(t, "RS256", "rsa-multi", rsaKey, futureNBF)), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("future nbf err = %v, want ErrUnauthenticated", err)
	}

	// AllowAnySubject opts into accepting any authenticated pod SA.
	openAuth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
		Issuer:          issuer,
		JWKSURL:         srv.URL + "/jwks",
		HTTPClient:      srv.Client(),
		Clock:           clk,
		AllowAnySubject: true,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator(AllowAnySubject): %v", err)
	}
	if err := openAuth.Refresh(ctx); err != nil {
		t.Fatalf("openAuth.Refresh: %v", err)
	}
	workloadClaims = baseTestClaims(now, issuer, "node-a")
	workloadClaims["sub"] = "system:serviceaccount:default:workload-pod"
	if err := openAuth.Authenticate(ctx, reqWithBearer(signJWTWithAlg(t, "RS256", "rsa-multi", rsaKey, workloadClaims)), "node-a"); err != nil {
		t.Fatalf("AllowAnySubject should accept valid pod SA: %v", err)
	}
}

func TestOIDCJWKSPeriodicRefreshOutageFallbackAndHTTPS(t *testing.T) {
	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	var (
		mu         sync.RWMutex
		jwksStatus = http.StatusOK
		activeKeys = []jwkKey{ecJWK(t, "k1", "ES256", "P-256", 32, &key1.PublicKey)}
		discCalls  atomic.Int32
		jwksCalls  atomic.Int32
		issuer     = "https://kubernetes.default.svc.cluster.local"
	)

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			discCalls.Add(1)
			_ = json.NewEncoder(w).Encode(openIDConfiguration{
				Issuer:  issuer,
				JWKSURI: srv.URL + "/openid/v1/jwks",
			})
		case "/openid/v1/jwks":
			jwksCalls.Add(1)
			mu.RLock()
			status := jwksStatus
			keys := append([]jwkKey(nil), activeKeys...)
			mu.RUnlock()
			if status != http.StatusOK {
				http.Error(w, "outage", status)
				return
			}
			_ = json.NewEncoder(w).Encode(jwkSet{Keys: keys})
		case "/bad-disc":
			_ = json.NewEncoder(w).Encode(openIDConfiguration{
				Issuer:  issuer,
				JWKSURI: "http://insecure.local/jwks",
			})
		case "/redirect-http":
			http.Redirect(w, r, "http://insecure.local/jwks", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clk := testingclock.NewFakeClock(now)

	// Cold cache failure returns ErrUnavailable and enforces MinRefreshGap cooldown.
	mu.Lock()
	jwksStatus = http.StatusServiceUnavailable
	mu.Unlock()
	coldAuth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
		Issuer:        issuer,
		JWKSURL:       srv.URL + "/openid/v1/jwks",
		HTTPClient:    srv.Client(),
		Clock:         clk,
		MinRefreshGap: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator: %v", err)
	}
	if err := coldAuth.Authenticate(context.Background(), reqWithBearer(signES256JWT(t, key1, "k1", baseTestClaims(now, issuer, "node-a"))), "node-a"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cold cache failure err = %v, want ErrUnavailable", err)
	}
	if err := coldAuth.Authenticate(context.Background(), reqWithBearer(signES256JWT(t, key1, "k1", baseTestClaims(now, issuer, "node-a"))), "node-a"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("rate-limited cold cache err = %v, want ErrUnavailable", err)
	}
	if jwksCalls.Load() != 1 {
		t.Fatalf("failed cold refresh must obey MinRefreshGap, got %d calls", jwksCalls.Load())
	}

	// Non-HTTPS jwks_uri from discovery and HTTPS->HTTP redirects are rejected.
	for _, discPath := range []string{"/bad-disc", "/redirect-http"} {
		badAuth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
			DiscoveryURL: srv.URL + discPath,
			HTTPClient:   srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewOIDCJWKSAuthenticator(%s): %v", discPath, err)
		}
		if err := badAuth.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("expected non-HTTPS error for %s, got %v", discPath, err)
		}
	}

	// Healthy warm cache -> periodic RefreshInterval reload -> outage fallback + lastAttempt cooldown.
	mu.Lock()
	jwksStatus = http.StatusOK
	mu.Unlock()
	discCalls.Store(0)
	jwksCalls.Store(0)

	auth, err := NewOIDCJWKSAuthenticator(OIDCJWKSConfig{
		DiscoveryURL:    srv.URL + "/.well-known/openid-configuration",
		RefreshInterval: 5 * time.Minute,
		MinRefreshGap:   time.Minute,
		HTTPClient:      srv.Client(),
		Clock:           clk,
	})
	if err != nil {
		t.Fatalf("NewOIDCJWKSAuthenticator: %v", err)
	}
	if err := auth.Refresh(context.Background()); err != nil {
		t.Fatalf("initial Refresh: %v", err)
	}

	// Advance past RefreshInterval with new key added to JWKS -> periodic reload picks up k2.
	mu.Lock()
	activeKeys = append(activeKeys, ecJWK(t, "k2", "ES256", "P-256", 32, &key2.PublicKey))
	mu.Unlock()
	clk.Step(6 * time.Minute)
	if err := auth.Authenticate(context.Background(), reqWithBearer(signES256JWT(t, key2, "k2", baseTestClaims(clk.Now(), issuer, "node-a"))), "node-a"); err != nil {
		t.Fatalf("periodic RefreshInterval reload failed: %v", err)
	}
	if discCalls.Load() != 1 || jwksCalls.Load() != 2 {
		t.Fatalf("expected disc=1 jwks=2 after periodic reload, got disc=%d jwks=%d", discCalls.Load(), jwksCalls.Load())
	}

	// Outage after next RefreshInterval: cached keys keep working and failed fetch obeys MinRefreshGap.
	mu.Lock()
	jwksStatus = http.StatusInternalServerError
	mu.Unlock()
	clk.Step(6 * time.Minute)
	for range 3 {
		if err := auth.Authenticate(context.Background(), reqWithBearer(signES256JWT(t, key1, "k1", baseTestClaims(clk.Now(), issuer, "node-a"))), "node-a"); err != nil {
			t.Fatalf("cached keys should survive OIDC outage: %v", err)
		}
	}
	if jwksCalls.Load() != 3 {
		t.Fatalf("expected 1 failing refresh attempt obeying MinRefreshGap, got total %d calls", jwksCalls.Load())
	}

	// Concurrent Authenticate and Refresh under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				_ = auth.Authenticate(context.Background(), reqWithBearer(signES256JWT(t, key1, "k1", baseTestClaims(clk.Now(), issuer, "node-a"))), "node-a")
			}
		})
	}
	wg.Go(func() {
		for range 5 {
			_ = auth.Refresh(context.Background())
		}
	})
	wg.Wait()
}

func TestSharedSecretAuthenticatorAndRotation(t *testing.T) {
	if _, err := NewSharedSecretAuthenticator("   "); err == nil {
		t.Fatalf("expected empty path to be rejected")
	}
	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing")
	if _, err := NewSharedSecretAuthenticator(missingPath); err == nil {
		t.Fatalf("expected missing secret file to fail")
	}

	secretPath := filepath.Join(dir, "token")
	if err := os.WriteFile(secretPath, []byte("  \n\t\n"), 0o600); err != nil {
		t.Fatalf("WriteFile empty: %v", err)
	}
	if _, err := NewSharedSecretAuthenticator(secretPath); err == nil {
		t.Fatalf("expected empty/whitespace secret file to fail")
	}

	if err := os.WriteFile(secretPath, []byte("secret-v1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile v1: %v", err)
	}

	clk := testingclock.NewFakeClock(time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	auth, err := NewSharedSecretAuthenticator(secretPath)
	if err != nil {
		t.Fatalf("NewSharedSecretAuthenticator: %v", err)
	}
	auth.clock = clk
	auth.lastReload = clk.Now()

	if err := auth.Authenticate(context.Background(), reqWithBearer("secret-v1"), "node-a"); err != nil {
		t.Fatalf("valid shared secret rejected: %v", err)
	}
	if err := auth.Authenticate(context.Background(), reqWithBearer("wrong"), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("invalid shared secret err = %v, want ErrUnauthenticated", err)
	}
	if err := auth.Authenticate(context.Background(), reqWithBearer(""), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("missing bearer header err = %v, want ErrUnauthenticated", err)
	}

	// Zero-downtime multi-token rotation: both v1 and v2 are valid during overlap.
	if err := os.WriteFile(secretPath, []byte("secret-v1\nsecret-v2\n"), 0o600); err != nil {
		t.Fatalf("WriteFile overlap: %v", err)
	}
	// Cached within reloadInterval (5s): v2 not yet loaded, v1 still accepted.
	clk.Step(2 * time.Second)
	if err := auth.Authenticate(context.Background(), reqWithBearer("secret-v1"), "node-a"); err != nil {
		t.Fatalf("v1 should remain valid within reloadInterval: %v", err)
	}

	// Advance past reloadInterval: both v1 and v2 accepted.
	clk.Step(4 * time.Second)
	if err := auth.Authenticate(context.Background(), reqWithBearer("secret-v1"), "node-a"); err != nil {
		t.Fatalf("v1 rejected during overlap: %v", err)
	}
	if err := auth.Authenticate(context.Background(), reqWithBearer("secret-v2"), "node-a"); err != nil {
		t.Fatalf("v2 rejected during overlap: %v", err)
	}

	// Finalize rotation to v2 only and test explicit Reload().
	if err := os.WriteFile(secretPath, []byte("secret-v2\n"), 0o600); err != nil {
		t.Fatalf("WriteFile v2: %v", err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if err := auth.Authenticate(context.Background(), reqWithBearer("secret-v2"), "node-a"); err != nil {
		t.Fatalf("rotated shared secret rejected: %v", err)
	}
	if err := auth.Authenticate(context.Background(), reqWithBearer("secret-v1"), "node-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old shared secret err = %v, want ErrUnauthenticated", err)
	}

	// Concurrent Authenticate + Reload under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				_ = auth.Authenticate(context.Background(), reqWithBearer("secret-v2"), "node-a")
			}
		})
	}
	wg.Go(func() {
		for range 5 {
			_ = auth.Reload()
		}
	})
	wg.Wait()

	// Unreadable/removed secret file after reload interval returns ErrUnavailable.
	if err := os.Remove(secretPath); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	clk.Step(defaultSecretReloadInterval + time.Second)
	if err := auth.Authenticate(context.Background(), reqWithBearer("secret-v2"), "node-a"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("removed secret file err = %v, want ErrUnavailable", err)
	}
}
