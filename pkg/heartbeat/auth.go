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

// Package heartbeat implements authentication for push-based node heartbeats.
package heartbeat

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/utils/clock"
)

const (
	// DefaultAudience is the projected ServiceAccount token audience expected
	// by the OIDC/JWKS heartbeat authenticator.
	DefaultAudience = "in-memory-node-liveness-detector"
	// DefaultAgentSubject is the default ServiceAccount subject allowed to post
	// node heartbeats.
	DefaultAgentSubject = "system:serviceaccount:kube-system:in-memory-node-liveness-agent"

	defaultJWKSRefreshInterval  = time.Hour
	defaultJWKSMinRefreshGap    = time.Minute
	defaultClockSkewLeeway      = 30 * time.Second
	defaultSecretReloadInterval = 5 * time.Second
	maxOIDCResponseBytes        = 1 << 20
)

var (
	// ErrUnauthenticated indicates missing, malformed, cryptographically invalid,
	// expired, or untrusted credentials (HTTP 401).
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrForbidden indicates valid credentials whose audience, subject, or
	// bound node identity is not authorized for the request (HTTP 403).
	ErrForbidden = errors.New("forbidden")
	// ErrUnavailable indicates an authentication dependency (such as OIDC/JWKS
	// discovery or shared-secret reload) is temporarily unavailable (HTTP 503).
	ErrUnavailable = errors.New("authentication unavailable")
)

// Authenticator validates an incoming heartbeat HTTP request for claimedNode.
//
// Callers may classify failures with errors.Is:
//   - ErrUnauthenticated: missing/malformed Bearer token, malformed JWT,
//     unsupported signing algorithm, invalid/unverified signature, expired or
//     not-yet-valid token, untrusted issuer, or invalid shared secret.
//   - ErrForbidden: cryptographically valid token whose audience, subject, or
//     bound kubernetes.io node.name claim does not authorize claimedNode.
//   - ErrUnavailable: cold OIDC/JWKS cache fetch failure or shared secret file
//     reload failure.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request, claimedNode string) error
}

// OIDCJWKSConfig configures local OIDC/JWKS verification of pod-bound
// Kubernetes ServiceAccount JWTs without calling kube-apiserver TokenReview.
type OIDCJWKSConfig struct {
	// DiscoveryURL points to https://.../.well-known/openid-configuration.
	// Optional when Issuer and JWKSURL are both set explicitly.
	DiscoveryURL string
	// JWKSURL points to https://.../openid/v1/jwks. When empty, discovered from DiscoveryURL.
	JWKSURL string
	// Issuer overrides the expected JWT "iss" claim. When empty, discovered
	// from DiscoveryURL.
	Issuer string
	// Audience is the required JWT "aud" claim (defaults to DefaultAudience).
	Audience string
	// AllowedSubjects restricts the JWT "sub" claim. Defaults to
	// []string{DefaultAgentSubject} when empty unless AllowAnySubject is true.
	AllowedSubjects []string
	// AllowAnySubject permits any JWT subject (with valid signature, audience,
	// and node.name claim) when AllowedSubjects is empty.
	AllowAnySubject bool
	// RefreshInterval controls periodic lazy JWKS refresh (defaults to 1h).
	RefreshInterval time.Duration
	// MinRefreshGap rate-limits JWKS refresh attempts (defaults to 1m).
	MinRefreshGap time.Duration
	// ClockSkewLeeway tolerates small clock skew on exp/nbf checks (defaults to 30s).
	ClockSkewLeeway time.Duration
	// HTTPClient fetches OIDC discovery and JWKS documents over HTTPS.
	HTTPClient *http.Client
	// Clock defaults to clock.RealClock{} when nil.
	Clock clock.PassiveClock
}

type keyEntry struct {
	pub crypto.PublicKey
	alg string
}

// OIDCJWKSAuthenticator verifies Kubernetes pod-bound ServiceAccount JWTs
// locally using cached public keys from the cluster's OIDC JWKS endpoint,
// asserting that kubernetes.io -> node.name matches the heartbeat's nodeName.
type OIDCJWKSAuthenticator struct {
	cfg             OIDCJWKSConfig
	httpClient      *http.Client
	allowedSubjects []string
	clock           clock.PassiveClock

	mu          sync.RWMutex
	issuer      string
	jwksURL     string
	keys        map[string][]keyEntry
	unnamedKeys []keyEntry
	lastFetch   time.Time
	lastAttempt time.Time
	refreshSem  chan struct{}
}

// NewOIDCJWKSAuthenticator validates cfg and builds an OIDCJWKSAuthenticator.
// Callers should invoke Refresh once at startup to fail fast on misconfigured
// discovery/JWKS endpoints.
func NewOIDCJWKSAuthenticator(cfg OIDCJWKSConfig) (*OIDCJWKSAuthenticator, error) {
	if cfg.HTTPClient == nil {
		return nil, fmt.Errorf("OIDC JWKS HTTPClient must not be nil")
	}
	cfg.DiscoveryURL = strings.TrimSpace(cfg.DiscoveryURL)
	cfg.JWKSURL = strings.TrimSpace(cfg.JWKSURL)
	cfg.Issuer = strings.TrimSpace(cfg.Issuer)
	cfg.Audience = strings.TrimSpace(cfg.Audience)
	if cfg.DiscoveryURL == "" && (cfg.JWKSURL == "" || cfg.Issuer == "") {
		return nil, fmt.Errorf("either DiscoveryURL or both Issuer and JWKSURL must be set")
	}
	if cfg.DiscoveryURL != "" {
		if err := validateHTTPSURL(cfg.DiscoveryURL); err != nil {
			return nil, fmt.Errorf("invalid DiscoveryURL: %w", err)
		}
	}
	if cfg.JWKSURL != "" {
		if err := validateHTTPSURL(cfg.JWKSURL); err != nil {
			return nil, fmt.Errorf("invalid JWKSURL: %w", err)
		}
	}
	if cfg.Audience == "" {
		cfg.Audience = DefaultAudience
	}
	if cfg.RefreshInterval < 0 {
		return nil, fmt.Errorf("refreshInterval (%v) must not be negative", cfg.RefreshInterval)
	}
	if cfg.RefreshInterval == 0 {
		cfg.RefreshInterval = defaultJWKSRefreshInterval
	}
	if cfg.MinRefreshGap < 0 {
		return nil, fmt.Errorf("minRefreshGap (%v) must not be negative", cfg.MinRefreshGap)
	}
	if cfg.MinRefreshGap == 0 {
		cfg.MinRefreshGap = defaultJWKSMinRefreshGap
	}
	if cfg.ClockSkewLeeway < 0 {
		return nil, fmt.Errorf("clockSkewLeeway (%v) must not be negative", cfg.ClockSkewLeeway)
	}
	if cfg.ClockSkewLeeway == 0 {
		cfg.ClockSkewLeeway = defaultClockSkewLeeway
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}

	var allowedSubjects []string
	for _, sub := range cfg.AllowedSubjects {
		if trimmed := strings.TrimSpace(sub); trimmed != "" {
			allowedSubjects = append(allowedSubjects, trimmed)
		}
	}
	if len(allowedSubjects) == 0 && !cfg.AllowAnySubject {
		allowedSubjects = []string{DefaultAgentSubject}
	}

	return &OIDCJWKSAuthenticator{
		cfg:             cfg,
		httpClient:      wrapHTTPSOnlyClient(cfg.HTTPClient),
		allowedSubjects: allowedSubjects,
		clock:           clk,
		issuer:          cfg.Issuer,
		jwksURL:         cfg.JWKSURL,
		keys:            make(map[string][]keyEntry),
		refreshSem:      make(chan struct{}, 1),
	}, nil
}

func validateHTTPSURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("URL %q must use https scheme with non-empty host", rawURL)
	}
	return nil
}

func wrapHTTPSOnlyClient(orig *http.Client) *http.Client {
	cp := *orig
	origCheck := orig.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing non-HTTPS OIDC redirect to %v", req.URL)
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cp
}

type openIDConfiguration struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type jwkSet struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty    string   `json:"kty"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Kid    string   `json:"kid"`
	Alg    string   `json:"alg"`
	// RSA fields
	N string `json:"n"`
	E string `json:"e"`
	// EC fields
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (a *OIDCJWKSAuthenticator) lockRefresh(ctx context.Context) error {
	select {
	case a.refreshSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *OIDCJWKSAuthenticator) tryLockRefresh() bool {
	select {
	case a.refreshSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (a *OIDCJWKSAuthenticator) unlockRefresh() {
	<-a.refreshSem
}

// Refresh fetches OIDC discovery metadata (when not yet cached) and reloads
// public signing keys from the JWKS endpoint.
func (a *OIDCJWKSAuthenticator) Refresh(ctx context.Context) error {
	if err := a.lockRefresh(ctx); err != nil {
		return err
	}
	defer a.unlockRefresh()
	return a.refreshLocked(ctx)
}

func (a *OIDCJWKSAuthenticator) refreshLocked(ctx context.Context) error {
	defer func() {
		a.mu.Lock()
		a.lastAttempt = a.clock.Now()
		a.mu.Unlock()
	}()

	a.mu.RLock()
	issuer := a.issuer
	jwksURL := a.jwksURL
	a.mu.RUnlock()

	if a.cfg.DiscoveryURL != "" && (issuer == "" || jwksURL == "") {
		var disc openIDConfiguration
		if err := a.fetchJSON(ctx, a.cfg.DiscoveryURL, &disc); err != nil {
			return fmt.Errorf("fetching OIDC discovery %s: %w", a.cfg.DiscoveryURL, err)
		}
		if issuer == "" {
			issuer = strings.TrimSpace(disc.Issuer)
		}
		if jwksURL == "" {
			jwksURL = strings.TrimSpace(disc.JWKSURI)
		}
	}

	if issuer == "" {
		return fmt.Errorf("OIDC discovery returned an empty issuer")
	}
	if jwksURL == "" {
		return fmt.Errorf("OIDC discovery returned an empty jwks_uri")
	}
	if err := validateHTTPSURL(jwksURL); err != nil {
		return fmt.Errorf("invalid OIDC jwks_uri: %w", err)
	}

	var set jwkSet
	if err := a.fetchJSON(ctx, jwksURL, &set); err != nil {
		return fmt.Errorf("fetching JWKS %s: %w", jwksURL, err)
	}

	keys := make(map[string][]keyEntry, len(set.Keys))
	var unnamed []keyEntry
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if len(k.KeyOps) > 0 && !slices.Contains(k.KeyOps, "verify") {
			continue
		}
		alg := strings.TrimSpace(k.Alg)
		if alg != "" && !isSupportedAlg(alg) {
			continue
		}
		pub, err := parseJWKPublicKey(k)
		if err != nil {
			continue
		}
		entry := keyEntry{pub: pub, alg: alg}
		if k.Kid != "" {
			keys[k.Kid] = append(keys[k.Kid], entry)
		} else {
			unnamed = append(unnamed, entry)
		}
	}
	if len(keys) == 0 && len(unnamed) == 0 {
		return fmt.Errorf("JWKS %s contained no supported RSA/EC signing keys", jwksURL)
	}

	a.mu.Lock()
	a.issuer = issuer
	a.jwksURL = jwksURL
	a.keys = keys
	a.unnamedKeys = unnamed
	a.lastFetch = a.clock.Now()
	a.mu.Unlock()
	return nil
}

func (a *OIDCJWKSAuthenticator) fetchJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxOIDCResponseBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("unexpected HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxOIDCResponseBytes)).Decode(out)
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwtAudience []string

func (a *jwtAudience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = jwtAudience{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = jwtAudience(multi)
		return nil
	}
	return fmt.Errorf("aud claim must be a string or string array")
}

type k8sTokenClaims struct {
	Issuer     string      `json:"iss"`
	Subject    string      `json:"sub"`
	Audience   jwtAudience `json:"aud"`
	Expiry     *int64      `json:"exp"`
	NotBefore  *int64      `json:"nbf"`
	Kubernetes *struct {
		Namespace string `json:"namespace"`
		Node      *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"node"`
	} `json:"kubernetes.io"`
}

// Authenticate verifies the Bearer JWT in r and asserts that its
// kubernetes.io -> node.name claim equals claimedNode.
func (a *OIDCJWKSAuthenticator) Authenticate(ctx context.Context, r *http.Request, claimedNode string) error {
	rawToken, err := extractBearerToken(r)
	if err != nil {
		return err
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%w: malformed JWT: expected 3 segments", ErrUnauthenticated)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("%w: decoding JWT header: %w", ErrUnauthenticated, err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return fmt.Errorf("%w: parsing JWT header: %w", ErrUnauthenticated, err)
	}
	if !isSupportedAlg(hdr.Alg) {
		return fmt.Errorf("%w: unsupported JWT signing algorithm %q", ErrUnauthenticated, hdr.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("%w: decoding JWT payload: %w", ErrUnauthenticated, err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("%w: decoding JWT signature: %w", ErrUnauthenticated, err)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	issuer, err := a.verifySignatureWithRefresh(ctx, hdr.Alg, hdr.Kid, signingInput, sigBytes)
	if err != nil {
		return err
	}

	var claims k8sTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return fmt.Errorf("%w: parsing JWT claims: %w", ErrUnauthenticated, err)
	}

	now := a.clock.Now()
	if claims.Expiry == nil {
		return fmt.Errorf("%w: JWT missing required exp claim", ErrUnauthenticated)
	}
	if now.After(time.Unix(*claims.Expiry, 0).Add(a.cfg.ClockSkewLeeway)) {
		return fmt.Errorf("%w: JWT has expired", ErrUnauthenticated)
	}
	if claims.NotBefore != nil && now.Add(a.cfg.ClockSkewLeeway).Before(time.Unix(*claims.NotBefore, 0)) {
		return fmt.Errorf("%w: JWT is not yet valid", ErrUnauthenticated)
	}
	if claims.Issuer != issuer {
		return fmt.Errorf("%w: JWT issuer %q does not match expected %q", ErrUnauthenticated, claims.Issuer, issuer)
	}
	if !slices.Contains(claims.Audience, a.cfg.Audience) {
		return fmt.Errorf("%w: JWT audience %v does not include %q", ErrForbidden, []string(claims.Audience), a.cfg.Audience)
	}
	if len(a.allowedSubjects) > 0 && !slices.Contains(a.allowedSubjects, claims.Subject) {
		return fmt.Errorf("%w: JWT subject %q is not allowed", ErrForbidden, claims.Subject)
	}
	if claims.Kubernetes == nil || claims.Kubernetes.Node == nil || strings.TrimSpace(claims.Kubernetes.Node.Name) == "" {
		return fmt.Errorf("%w: JWT missing kubernetes.io node.name claim", ErrForbidden)
	}
	if claims.Kubernetes.Node.Name != claimedNode {
		return fmt.Errorf("%w: JWT node.name %q does not match heartbeat node %q", ErrForbidden, claims.Kubernetes.Node.Name, claimedNode)
	}

	return nil
}

func (a *OIDCJWKSAuthenticator) verifySignatureWithRefresh(
	ctx context.Context,
	alg, kid string,
	signingInput, sigBytes []byte,
) (string, error) {
	now := a.clock.Now()

	a.mu.RLock()
	empty := len(a.keys) == 0 && len(a.unnamedKeys) == 0
	needPeriodic := !empty && (a.lastFetch.IsZero() || now.Sub(a.lastFetch) >= a.cfg.RefreshInterval)
	attemptCooledDown := a.lastAttempt.IsZero() || now.Sub(a.lastAttempt) >= a.cfg.MinRefreshGap
	a.mu.RUnlock()

	if empty {
		if err := a.lockRefresh(ctx); err != nil {
			return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		var refreshErr error
		a.mu.RLock()
		stillEmpty := len(a.keys) == 0 && len(a.unnamedKeys) == 0
		now = a.clock.Now()
		cooledDown := a.lastAttempt.IsZero() || now.Sub(a.lastAttempt) >= a.cfg.MinRefreshGap
		a.mu.RUnlock()
		if stillEmpty && cooledDown {
			refreshErr = a.refreshLocked(ctx)
		} else if stillEmpty {
			refreshErr = fmt.Errorf("JWKS refresh rate-limited")
		}
		a.unlockRefresh()

		a.mu.RLock()
		stillEmpty = len(a.keys) == 0 && len(a.unnamedKeys) == 0
		a.mu.RUnlock()
		if stillEmpty {
			return "", fmt.Errorf("%w: %w", ErrUnavailable, refreshErr)
		}
	} else if needPeriodic && attemptCooledDown {
		// Best-effort non-blocking refresh when cached keys exist so transient
		// OIDC outages never serialize or stall incoming heartbeats.
		if a.tryLockRefresh() {
			a.mu.RLock()
			now = a.clock.Now()
			stillNeed := a.lastFetch.IsZero() || now.Sub(a.lastFetch) >= a.cfg.RefreshInterval
			stillCooled := a.lastAttempt.IsZero() || now.Sub(a.lastAttempt) >= a.cfg.MinRefreshGap
			a.mu.RUnlock()
			if stillNeed && stillCooled {
				_ = a.refreshLocked(ctx)
			}
			a.unlockRefresh()
		}
	}

	issuer, matched, verifyErr := a.verifyAgainstCachedKeys(alg, kid, signingInput, sigBytes)
	if verifyErr == nil {
		return issuer, nil
	}
	if matched || kid == "" {
		// Key with matching kid existed (or token omitted kid) and failed verification.
		return "", fmt.Errorf("%w: %w", ErrUnauthenticated, verifyErr)
	}

	// Unknown non-empty kid (possible key rotation): perform a rate-limited JWKS
	// refresh and retry once.
	if err := a.lockRefresh(ctx); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnauthenticated, verifyErr)
	}
	a.mu.RLock()
	_, nowPresent := a.keys[kid]
	now = a.clock.Now()
	cooledDown := a.lastAttempt.IsZero() || now.Sub(a.lastAttempt) >= a.cfg.MinRefreshGap
	a.mu.RUnlock()

	var rateLimitedErr error
	if !nowPresent && cooledDown {
		rateLimitedErr = a.refreshLocked(ctx)
	} else if !nowPresent {
		rateLimitedErr = fmt.Errorf("JWKS refresh rate-limited")
	}
	a.unlockRefresh()

	if rateLimitedErr != nil {
		return "", fmt.Errorf("%w: %w", ErrUnauthenticated, verifyErr)
	}
	issuer, _, retryErr := a.verifyAgainstCachedKeys(alg, kid, signingInput, sigBytes)
	if retryErr != nil {
		return "", fmt.Errorf("%w: %w", ErrUnauthenticated, retryErr)
	}
	return issuer, nil
}

func (a *OIDCJWKSAuthenticator) verifyAgainstCachedKeys(
	alg, kid string,
	signingInput, sigBytes []byte,
) (issuer string, keyFound bool, err error) {
	a.mu.RLock()
	issuer = a.issuer
	if kid != "" {
		entries := a.keys[kid]
		a.mu.RUnlock()
		if len(entries) == 0 {
			return issuer, false, fmt.Errorf("no JWKS key found for kid %q", kid)
		}
		return issuer, true, verifyKeyEntries(alg, entries, signingInput, sigBytes)
	}
	candidates := make([]keyEntry, 0, len(a.unnamedKeys)+len(a.keys)*2)
	candidates = append(candidates, a.unnamedKeys...)
	for _, entries := range a.keys {
		candidates = append(candidates, entries...)
	}
	a.mu.RUnlock()

	if err := verifyKeyEntries(alg, candidates, signingInput, sigBytes); err != nil {
		return issuer, false, fmt.Errorf("JWT signature did not verify against any cached JWKS key: %w", err)
	}
	return issuer, true, nil
}

func verifyKeyEntries(alg string, entries []keyEntry, signingInput, sigBytes []byte) error {
	var lastErr error
	for _, entry := range entries {
		if entry.alg != "" && entry.alg != alg {
			lastErr = fmt.Errorf("JWK alg %q does not match token alg %q", entry.alg, alg)
			continue
		}
		if err := verifyJWSSignature(alg, entry.pub, signingInput, sigBytes); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("no matching JWKS key entries")
}

func isSupportedAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512":
		return true
	default:
		return false
	}
}

func parseJWKPublicKey(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nBytes)
		e := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || !e.IsInt64() || e.Int64() <= 1 {
			return nil, fmt.Errorf("invalid RSA JWK parameters")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil

	case "EC":
		var (
			curve    elliptic.Curve
			coordLen int
		)
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
			coordLen = 32
		case "P-384":
			curve = elliptic.P384()
			coordLen = 48
		case "P-521":
			curve = elliptic.P521()
			coordLen = 66
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		if len(xBytes) == 0 || len(yBytes) == 0 || len(xBytes) > coordLen || len(yBytes) > coordLen {
			return nil, fmt.Errorf("invalid EC JWK coordinate lengths (%d, %d) for %s", len(xBytes), len(yBytes), k.Crv)
		}
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		copy(uncompressed[1+coordLen-len(xBytes):1+coordLen], xBytes)
		copy(uncompressed[1+2*coordLen-len(yBytes):], yBytes)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, fmt.Errorf("invalid EC JWK public key for %s: %w", k.Crv, err)
		}
		return pub, nil

	default:
		return nil, fmt.Errorf("unsupported JWK key type %q", k.Kty)
	}
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, signingInput, sigBytes []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("key type mismatch for %s", alg)
		}
		var hashAlg crypto.Hash
		switch alg {
		case "RS256":
			hashAlg = crypto.SHA256
		case "RS384":
			hashAlg = crypto.SHA384
		case "RS512":
			hashAlg = crypto.SHA512
		}
		h := hashAlg.New()
		h.Write(signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, hashAlg, h.Sum(nil), sigBytes); err != nil {
			return fmt.Errorf("invalid %s signature: %w", alg, err)
		}
		return nil

	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("key type mismatch for %s", alg)
		}
		var (
			hashAlg   crypto.Hash
			wantCurve elliptic.Curve
			keySize   int
		)
		switch alg {
		case "ES256":
			hashAlg = crypto.SHA256
			wantCurve = elliptic.P256()
			keySize = 32
		case "ES384":
			hashAlg = crypto.SHA384
			wantCurve = elliptic.P384()
			keySize = 48
		case "ES512":
			hashAlg = crypto.SHA512
			wantCurve = elliptic.P521()
			keySize = 66
		}
		if ecPub.Curve != wantCurve {
			return fmt.Errorf("EC curve mismatch for %s", alg)
		}
		if len(sigBytes) != 2*keySize {
			return fmt.Errorf("invalid %s signature length %d", alg, len(sigBytes))
		}
		h := hashAlg.New()
		h.Write(signingInput)
		r := new(big.Int).SetBytes(sigBytes[:keySize])
		s := new(big.Int).SetBytes(sigBytes[keySize:])
		if !ecdsa.Verify(ecPub, h.Sum(nil), r, s) {
			return fmt.Errorf("invalid %s signature", alg)
		}
		return nil

	default:
		return fmt.Errorf("unsupported algorithm %q", alg)
	}
}

// SharedSecretAuthenticator authenticates heartbeats against one or more
// newline-delimited bearer tokens loaded from a cluster-internal file. Supporting
// multiple active tokens allows zero-downtime secret rotation across nodes, while
// avoiding kube-apiserver TokenReview load on clusters without OIDC discovery.
type SharedSecretAuthenticator struct {
	secretFile     string
	reloadInterval time.Duration
	clock          clock.PassiveClock

	mu         sync.RWMutex
	secrets    [][]byte
	lastReload time.Time
	reloadMu   sync.Mutex
}

// NewSharedSecretAuthenticator loads one or more newline-delimited bearer
// tokens from secretFile and periodically refreshes them when cached secrets
// age past the reload interval.
func NewSharedSecretAuthenticator(secretFile string) (*SharedSecretAuthenticator, error) {
	if strings.TrimSpace(secretFile) == "" {
		return nil, fmt.Errorf("shared secret file path must not be empty")
	}
	a := &SharedSecretAuthenticator{
		secretFile:     secretFile,
		reloadInterval: defaultSecretReloadInterval,
		clock:          clock.RealClock{},
	}
	if err := a.Reload(); err != nil {
		return nil, err
	}
	return a, nil
}

// Reload immediately reloads the active bearer tokens from secretFile.
func (a *SharedSecretAuthenticator) Reload() error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	return a.reloadLocked()
}

func (a *SharedSecretAuthenticator) reloadLocked() error {
	raw, err := os.ReadFile(a.secretFile)
	if err != nil {
		return fmt.Errorf("%w: reading shared secret file %q: %w", ErrUnavailable, a.secretFile, err)
	}
	var tokens [][]byte
	for line := range strings.SplitSeq(string(raw), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			tokens = append(tokens, []byte(trimmed))
		}
	}
	if len(tokens) == 0 {
		return fmt.Errorf("%w: shared secret file %q is empty", ErrUnavailable, a.secretFile)
	}

	a.mu.Lock()
	a.secrets = tokens
	a.lastReload = a.clock.Now()
	a.mu.Unlock()
	return nil
}

func (a *SharedSecretAuthenticator) currentSecrets() ([][]byte, error) {
	now := a.clock.Now()
	a.mu.RLock()
	if len(a.secrets) > 0 && now.Sub(a.lastReload) < a.reloadInterval {
		secs := a.secrets
		a.mu.RUnlock()
		return secs, nil
	}
	a.mu.RUnlock()

	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	now = a.clock.Now()
	a.mu.RLock()
	if len(a.secrets) > 0 && now.Sub(a.lastReload) < a.reloadInterval {
		secs := a.secrets
		a.mu.RUnlock()
		return secs, nil
	}
	a.mu.RUnlock()

	if err := a.reloadLocked(); err != nil {
		return nil, err
	}
	a.mu.RLock()
	secs := a.secrets
	a.mu.RUnlock()
	return secs, nil
}

// Authenticate verifies the Bearer token in r in constant time against all active
// tokens loaded from secretFile.
func (a *SharedSecretAuthenticator) Authenticate(_ context.Context, r *http.Request, _ string) error {
	tok, err := extractBearerToken(r)
	if err != nil {
		return err
	}
	secrets, err := a.currentSecrets()
	if err != nil {
		return err
	}
	tokBytes := []byte(tok)
	matched := 0
	for _, sec := range secrets {
		matched |= subtle.ConstantTimeCompare(tokBytes, sec)
	}
	if matched != 1 {
		return fmt.Errorf("%w: invalid shared bearer token", ErrUnauthenticated)
	}
	return nil
}

func extractBearerToken(r *http.Request) (string, error) {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if authz == "" {
		return "", fmt.Errorf("%w: missing Authorization header", ErrUnauthenticated)
	}
	scheme, token, ok := strings.Cut(authz, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("%w: invalid Bearer Authorization header", ErrUnauthenticated)
	}
	return strings.TrimSpace(token), nil
}
