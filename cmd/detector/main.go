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

// Command detector runs the KEP-6371 in-memory external node liveness detector.
// It receives authenticated HTTP heartbeats pushed from a hostNetwork DaemonSet
// agent (probing local 127.0.0.1:10248/healthz) and marks timed-out nodes
// Ready=Unknown.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/pflag"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/klog/v2"

	"sigs.k8s.io/in-memory-node-liveness-detector/pkg/detector"
	"sigs.k8s.io/in-memory-node-liveness-detector/pkg/heartbeat"
)

const (
	signalModePush = "push"

	authModeOIDCJWKS     = "oidc-jwks"
	authModeSharedSecret = "shared-secret"
)

type options struct {
	kubeconfig   string
	resyncPeriod time.Duration
	nodeSelector string

	signalMode  string
	detectorCfg detector.Config

	// Push-mode (default) heartbeat receiver & auth options.
	heartbeatListenAddr    string
	heartbeatGracePeriod   time.Duration
	heartbeatAuthMode      string
	oidcDiscoveryURL       string
	oidcJWKSURL            string
	oidcIssuer             string
	oidcAudience           string
	oidcAllowedSubjects    []string
	heartbeatSharedSecFile string

	// Leader election (KEP-6361 WriteGate + Recovery).
	leaderElect                 bool
	leaderElectLeaseNamespace   string
	leaderElectLeaseName        string
	leaderElectIdentity         string
	leaderElectLeaseDuration    time.Duration
	leaderElectRenewDeadline    time.Duration
	leaderElectRetryPeriod      time.Duration
	leaderElectRecoveryDeadline time.Duration
}

func defaultOptions() *options {
	return &options{
		signalMode:                  signalModePush,
		detectorCfg:                 detector.DefaultConfig(),
		heartbeatListenAddr:         heartbeat.DefaultListenAddr,
		heartbeatGracePeriod:        heartbeat.DefaultGracePeriod,
		heartbeatAuthMode:           authModeOIDCJWKS,
		oidcAudience:                heartbeat.DefaultAudience,
		oidcAllowedSubjects:         []string{heartbeat.DefaultAgentSubject},
		leaderElect:                 false,
		leaderElectLeaseNamespace:   "kube-system",
		leaderElectLeaseName:        "in-memory-node-liveness-detector",
		leaderElectLeaseDuration:    15 * time.Second,
		leaderElectRenewDeadline:    10 * time.Second,
		leaderElectRetryPeriod:      2 * time.Second,
		leaderElectRecoveryDeadline: 5 * time.Minute,
	}
}

func (o *options) addFlags(fs *pflag.FlagSet) {
	fs.StringVar(&o.kubeconfig, "kubeconfig", o.kubeconfig, "Path to a kubeconfig file; uses in-cluster configuration when empty.")
	fs.DurationVar(&o.resyncPeriod, "resync-period", o.resyncPeriod, "Informer resync period (0 disables periodic full resyncs).")
	fs.StringVar(&o.nodeSelector, "node-selector", o.nodeSelector, "Optional label selector restricting which Nodes are monitored (e.g. kubernetes.io/os=linux).")
	fs.StringVar(&o.signalMode, "signal-mode", o.signalMode, "Out-of-band signal mode: 'push' (DaemonSet heartbeat receiver).")

	fs.DurationVar(&o.detectorCfg.ProbeInterval, "probe-interval", o.detectorCfg.ProbeInterval, "Interval between node liveness evaluation passes.")
	fs.DurationVar(&o.detectorCfg.ProbeTimeout, "probe-timeout", o.detectorCfg.ProbeTimeout, "Per-node observation timeout.")
	fs.IntVar(&o.detectorCfg.ProbeConcurrency, "probe-concurrency", o.detectorCfg.ProbeConcurrency, "Maximum concurrent node observations per pass.")
	fs.IntVar(&o.detectorCfg.FailureThreshold, "failure-threshold", o.detectorCfg.FailureThreshold, "Consecutive unhealthy passes required before demoting a node (>= 2).")
	fs.DurationVar(&o.detectorCfg.WarmUpDuration, "warmup-duration", o.detectorCfg.WarmUpDuration, "Startup/failover warm-up duration during which demotions are deferred.")
	fs.DurationVar(&o.detectorCfg.NodeStartupGrace, "node-startup-grace", o.detectorCfg.NodeStartupGrace, "Per-node grace duration after Node creation before demotion is eligible.")
	fs.DurationVar(&o.detectorCfg.GracefulShutdownGrace, "graceful-shutdown-grace", o.detectorCfg.GracefulShutdownGrace, "Maximum duration a graceful-shutdown Ready=False node stays exempt from demotion (0 disables exemption).")
	fs.DurationVar(&o.detectorCfg.RecoveryBackoffBase, "recovery-backoff-base", o.detectorCfg.RecoveryBackoffBase, "Initial cooldown duration after a demoted node recovers Ready=True/False (0 disables cooldown).")
	fs.DurationVar(&o.detectorCfg.RecoveryBackoffMax, "recovery-backoff-max", o.detectorCfg.RecoveryBackoffMax, "Maximum exponential cooldown duration after repeated demotion/recovery cycles.")
	fs.IntVar(&o.detectorCfg.MaxConsecutivePauseResets, "max-pause-resets", o.detectorCfg.MaxConsecutivePauseResets, "Maximum consecutive monotonic-clock stall resets before failure counts are preserved.")
	fs.IntVar(&o.detectorCfg.DemotionsPerPass, "demotions-per-pass", o.detectorCfg.DemotionsPerPass, "Maximum number of nodes demoted to Ready=Unknown in a single pass.")
	fs.Float64Var(&o.detectorCfg.MassFailureThreshold, "mass-failure-threshold", o.detectorCfg.MassFailureThreshold, "Fraction of failing nodes in (0, 1] above which demotions are deferred on clusters with > 2 nodes.")
	fs.DurationVar(&o.detectorCfg.MaxMassDeferral, "max-mass-deferral", o.detectorCfg.MaxMassDeferral, "Maximum duration mass-failure deferral suppresses demotions before capped demotions proceed.")
	fs.DurationVar(&o.detectorCfg.WriteRetryBackoffBase, "write-retry-backoff-base", o.detectorCfg.WriteRetryBackoffBase, "Initial backoff duration after non-conflict nodes/status patch errors.")
	fs.DurationVar(&o.detectorCfg.WriteRetryBackoffMax, "write-retry-backoff-max", o.detectorCfg.WriteRetryBackoffMax, "Maximum exponential backoff duration between nodes/status patch retries.")
	fs.StringVar(&o.detectorCfg.Reason, "reason", o.detectorCfg.Reason, "Node Ready=Unknown condition reason (must not be NodeStatusUnknown).")
	fs.StringVar(&o.detectorCfg.Message, "message", o.detectorCfg.Message, "Node Ready=Unknown condition message.")

	fs.StringVar(&o.heartbeatListenAddr, "heartbeat-listen-addr", o.heartbeatListenAddr, "Listen address for the push-mode heartbeat HTTP server (and /healthz /readyz).")
	fs.DurationVar(&o.heartbeatGracePeriod, "heartbeat-grace-period", o.heartbeatGracePeriod, "Maximum heartbeat age before a node is observed unhealthy in push mode (must exceed DaemonSet rollout duration).")
	fs.StringVar(&o.heartbeatAuthMode, "heartbeat-auth-mode", o.heartbeatAuthMode, "Heartbeat authentication mode in push mode: 'oidc-jwks' (default, verifies bound SA node.name JWTs locally) or 'shared-secret'.")
	fs.StringVar(&o.oidcDiscoveryURL, "oidc-discovery-url", o.oidcDiscoveryURL, "Override OIDC discovery URL (defaults to <apiserver>/.well-known/openid-configuration).")
	fs.StringVar(&o.oidcJWKSURL, "oidc-jwks-url", o.oidcJWKSURL, "Override OIDC JWKS URL (defaults to <apiserver>/openid/v1/jwks).")
	fs.StringVar(&o.oidcIssuer, "oidc-issuer", o.oidcIssuer, "Override expected JWT issuer (discovered from /.well-known/openid-configuration when empty).")
	fs.StringVar(&o.oidcAudience, "oidc-audience", o.oidcAudience, "Required JWT audience claim for push heartbeats.")
	fs.StringSliceVar(&o.oidcAllowedSubjects, "oidc-allowed-subjects", o.oidcAllowedSubjects, "Allowed JWT subject(s) for push heartbeats (defaults to kube-system agent ServiceAccount when empty).")
	fs.StringVar(&o.heartbeatSharedSecFile, "heartbeat-shared-secret-file", o.heartbeatSharedSecFile, "Path to bearer token file when --heartbeat-auth-mode=shared-secret.")

	fs.BoolVar(&o.leaderElect, "leader-elect", o.leaderElect, "Enable Lease-based leader election with KEP-6361 WriteGate and Recovery.")
	fs.StringVar(&o.leaderElectLeaseNamespace, "leader-elect-lease-namespace", o.leaderElectLeaseNamespace, "Namespace of the leader election Lease object.")
	fs.StringVar(&o.leaderElectLeaseName, "leader-elect-lease-name", o.leaderElectLeaseName, "Name of the leader election Lease object.")
	fs.StringVar(&o.leaderElectIdentity, "leader-elect-identity", o.leaderElectIdentity, "Unique holder identity for leader election (defaults to $POD_NAME or hostname + UUID).")
	fs.DurationVar(&o.leaderElectLeaseDuration, "leader-elect-lease-duration", o.leaderElectLeaseDuration, "Duration non-leaders wait before acquiring an unrenewed leader Lease.")
	fs.DurationVar(&o.leaderElectRenewDeadline, "leader-elect-renew-deadline", o.leaderElectRenewDeadline, "Duration the acting leader retries Lease renewal before stepping down.")
	fs.DurationVar(&o.leaderElectRetryPeriod, "leader-elect-retry-period", o.leaderElectRetryPeriod, "Interval between leader election Lease acquisition/renewal attempts.")
	fs.DurationVar(&o.leaderElectRecoveryDeadline, "leader-elect-recovery-deadline", o.leaderElectRecoveryDeadline, "Maximum duration to attempt KEP-6361 leader Lease recovery after transient API loss (0 for no limit; otherwise must be >= 1s).")
}

func (o *options) validate() error {
	if o.resyncPeriod < 0 {
		return fmt.Errorf("--resync-period (%v) must not be negative", o.resyncPeriod)
	}
	if strings.TrimSpace(o.nodeSelector) != "" {
		sel, err := labels.Parse(o.nodeSelector)
		if err != nil {
			return fmt.Errorf("invalid --node-selector %q: %w", o.nodeSelector, err)
		}
		o.detectorCfg.NodeSelector = sel
	}
	if err := o.detectorCfg.Validate(); err != nil {
		return err
	}

	if o.signalMode != signalModePush {
		return fmt.Errorf("unsupported --signal-mode %q (want %q)", o.signalMode, signalModePush)
	}
	listenAddr := strings.TrimSpace(o.heartbeatListenAddr)
	if listenAddr == "" {
		return fmt.Errorf("--heartbeat-listen-addr must not be empty in push mode")
	}
	_, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid --heartbeat-listen-addr %q: %w", o.heartbeatListenAddr, err)
	}
	if port, err := strconv.Atoi(portStr); err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid --heartbeat-listen-addr port %q: must be between 0 and 65535", portStr)
	}
	o.heartbeatListenAddr = listenAddr
	if o.heartbeatGracePeriod <= 0 {
		return fmt.Errorf("--heartbeat-grace-period (%v) must be positive in push mode", o.heartbeatGracePeriod)
	}
	switch o.heartbeatAuthMode {
	case authModeOIDCJWKS:
		if strings.TrimSpace(o.oidcAudience) == "" {
			return fmt.Errorf("--oidc-audience must not be empty when --heartbeat-auth-mode=%s", authModeOIDCJWKS)
		}
	case authModeSharedSecret:
		if strings.TrimSpace(o.heartbeatSharedSecFile) == "" {
			return fmt.Errorf("--heartbeat-shared-secret-file must be set when --heartbeat-auth-mode=%s", authModeSharedSecret)
		}
	default:
		return fmt.Errorf("unsupported --heartbeat-auth-mode %q (want %q or %q)", o.heartbeatAuthMode, authModeOIDCJWKS, authModeSharedSecret)
	}

	if o.leaderElect {
		if strings.TrimSpace(o.leaderElectLeaseNamespace) == "" {
			return fmt.Errorf("--leader-elect-lease-namespace must not be empty when --leader-elect is enabled")
		}
		if strings.TrimSpace(o.leaderElectLeaseName) == "" {
			return fmt.Errorf("--leader-elect-lease-name must not be empty when --leader-elect is enabled")
		}
		if o.leaderElectLeaseDuration <= 0 {
			return fmt.Errorf("--leader-elect-lease-duration (%v) must be positive", o.leaderElectLeaseDuration)
		}
		if o.leaderElectRenewDeadline <= 0 {
			return fmt.Errorf("--leader-elect-renew-deadline (%v) must be positive", o.leaderElectRenewDeadline)
		}
		if o.leaderElectRetryPeriod <= 0 {
			return fmt.Errorf("--leader-elect-retry-period (%v) must be positive", o.leaderElectRetryPeriod)
		}
		if o.leaderElectLeaseDuration <= o.leaderElectRenewDeadline {
			return fmt.Errorf("--leader-elect-lease-duration (%v) must exceed --leader-elect-renew-deadline (%v)", o.leaderElectLeaseDuration, o.leaderElectRenewDeadline)
		}
		if minRenew := time.Duration(leaderelection.JitterFactor * float64(o.leaderElectRetryPeriod)); o.leaderElectRenewDeadline <= minRenew {
			return fmt.Errorf("--leader-elect-renew-deadline (%v) must exceed --leader-elect-retry-period * %.1f (%v)", o.leaderElectRenewDeadline, leaderelection.JitterFactor, minRenew)
		}
		if o.leaderElectRecoveryDeadline != 0 && o.leaderElectRecoveryDeadline < time.Second {
			return fmt.Errorf("--leader-elect-recovery-deadline (%v) must be 0 (unlimited) or at least 1s", o.leaderElectRecoveryDeadline)
		}
	}
	return nil
}

func normalizedOrigin(rawURL string) (scheme, host, port string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", "", false
	}
	scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	if scheme == "" || host == "" {
		return "", "", "", false
	}
	port = u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme, host, port, true
}

type originScopedRoundTripper struct {
	apiScheme        string
	apiHost          string
	apiPort          string
	apiTransport     http.RoundTripper
	defaultTransport http.RoundTripper
}

func (rt *originScopedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req != nil && req.URL != nil {
		scheme, host, port, ok := normalizedOrigin(req.URL.String())
		if ok && scheme == rt.apiScheme && host == rt.apiHost && port == rt.apiPort {
			return rt.apiTransport.RoundTrip(req)
		}
	}
	return rt.defaultTransport.RoundTrip(req)
}

func buildOIDCHTTPClient(baseCfg *rest.Config, defaultTransport http.RoundTripper) (*http.Client, error) {
	if defaultTransport == nil {
		defaultTransport = http.DefaultTransport
	}
	if baseCfg == nil {
		return &http.Client{Timeout: 10 * time.Second, Transport: defaultTransport}, nil
	}
	oidcCfg := rest.CopyConfig(baseCfg)
	oidcCfg.Timeout = 10 * time.Second
	apiTransport, err := rest.TransportFor(oidcCfg)
	if err != nil {
		return nil, fmt.Errorf("building OIDC HTTP transport: %w", err)
	}
	scheme, host, port, ok := normalizedOrigin(baseCfg.Host)
	if !ok {
		return &http.Client{Timeout: oidcCfg.Timeout, Transport: defaultTransport}, nil
	}
	return &http.Client{
		Timeout: oidcCfg.Timeout,
		Transport: &originScopedRoundTripper{
			apiScheme:        scheme,
			apiHost:          host,
			apiPort:          port,
			apiTransport:     apiTransport,
			defaultTransport: defaultTransport,
		},
	}, nil
}

func buildHeartbeatAuthenticator(ctx context.Context, o *options, baseCfg *rest.Config) (heartbeat.Authenticator, error) {
	return buildHeartbeatAuthenticatorWithTransport(ctx, o, baseCfg, http.DefaultTransport)
}

func buildHeartbeatAuthenticatorWithTransport(
	ctx context.Context,
	o *options,
	baseCfg *rest.Config,
	defaultTransport http.RoundTripper,
) (heartbeat.Authenticator, error) {
	switch o.heartbeatAuthMode {
	case authModeSharedSecret:
		return heartbeat.NewSharedSecretAuthenticator(o.heartbeatSharedSecFile)
	case authModeOIDCJWKS:
		hc, err := buildOIDCHTTPClient(baseCfg, defaultTransport)
		if err != nil {
			return nil, err
		}
		var apiHost string
		if baseCfg != nil {
			apiHost = strings.TrimRight(strings.TrimSpace(baseCfg.Host), "/")
		}
		explicitDiscovery := strings.TrimSpace(o.oidcDiscoveryURL)
		discoveryURL := explicitDiscovery
		jwksURL := strings.TrimSpace(o.oidcJWKSURL)
		issuer := strings.TrimSpace(o.oidcIssuer)
		if discoveryURL == "" && issuer == "" && apiHost != "" {
			discoveryURL = apiHost + "/.well-known/openid-configuration"
		}
		if jwksURL == "" && explicitDiscovery == "" && apiHost != "" {
			// Prefer the cluster's local kube-apiserver /openid/v1/jwks path when
			// no explicit discovery URL was given so in-cluster TLS and SA
			// credentials work without external egress.
			jwksURL = apiHost + "/openid/v1/jwks"
		}
		auth, err := heartbeat.NewOIDCJWKSAuthenticator(heartbeat.OIDCJWKSConfig{
			DiscoveryURL:    discoveryURL,
			JWKSURL:         jwksURL,
			Issuer:          issuer,
			Audience:        o.oidcAudience,
			AllowedSubjects: o.oidcAllowedSubjects,
			HTTPClient:      hc,
		})
		if err != nil {
			return nil, err
		}
		if err := auth.Refresh(ctx); err != nil {
			return nil, fmt.Errorf("initial OIDC/JWKS fetch failed: %w", err)
		}
		return auth, nil
	default:
		return nil, fmt.Errorf("unsupported heartbeat auth mode %q", o.heartbeatAuthMode)
	}
}

func resolveLeaderIdentity(explicit string) (string, error) {
	if id := strings.TrimSpace(explicit); id != "" {
		return id, nil
	}
	if podName := strings.TrimSpace(os.Getenv("POD_NAME")); podName != "" {
		return podName, nil
	}
	host, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("resolving hostname for leader election identity: %w", err)
	}
	return fmt.Sprintf("%s_%s", host, uuid.NewUUID()), nil
}

// buildClientsAndElector wires an ungated LeaseLock client and a WriteGate-wrapped
// Node client when leader election is enabled, so in-flight nodes/status patches
// are immediately rejected with ErrWriteGateClosed if leadership is lost while
// Lease renewal continues over the ungated client.
func buildClientsAndElector(
	o *options,
	baseCfg *rest.Config,
	onStartedLeading func(context.Context),
	onStoppedLeading func(),
) (nodeClient kubernetes.Interface, elector *leaderelection.LeaderElector, err error) {
	if !o.leaderElect {
		client, err := kubernetes.NewForConfig(rest.CopyConfig(baseCfg))
		if err != nil {
			return nil, nil, fmt.Errorf("building kubernetes client: %w", err)
		}
		return client, nil, nil
	}

	identity, err := resolveLeaderIdentity(o.leaderElectIdentity)
	if err != nil {
		return nil, nil, err
	}

	leaseClient, err := kubernetes.NewForConfig(rest.CopyConfig(baseCfg))
	if err != nil {
		return nil, nil, fmt.Errorf("building ungated leader-election client: %w", err)
	}

	lock := &resourcelock.LeaseLock{
		LeaseMeta: metav1.ObjectMeta{
			Namespace: o.leaderElectLeaseNamespace,
			Name:      o.leaderElectLeaseName,
		},
		Client: leaseClient.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{
			Identity: identity,
		},
	}

	recovery := &leaderelection.RecoveryConfig{}
	if o.leaderElectRecoveryDeadline > 0 {
		recoveryDeadline := o.leaderElectRecoveryDeadline
		recovery.RecoveryDeadline = &recoveryDeadline
	}
	elector, err = leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:          lock,
		LeaseDuration: o.leaderElectLeaseDuration,
		RenewDeadline: o.leaderElectRenewDeadline,
		RetryPeriod:   o.leaderElectRetryPeriod,
		Name:          o.leaderElectLeaseName,
		Recovery:      recovery,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: onStartedLeading,
			OnStoppedLeading: onStoppedLeading,
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("building leader elector: %w", err)
	}

	gatedCfg := rest.CopyConfig(baseCfg)
	gatedCfg.Wrap(elector.WriteGate())
	nodeClient, err = kubernetes.NewForConfig(gatedCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("building WriteGate-wrapped node client: %w", err)
	}

	return nodeClient, elector, nil
}

func run(ctx context.Context, o *options) error {
	logger := klog.FromContext(ctx)

	var (
		baseCfg *rest.Config
		err     error
	)
	if o.kubeconfig != "" {
		baseCfg, err = clientcmd.BuildConfigFromFlags("", o.kubeconfig)
	} else {
		baseCfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return fmt.Errorf("loading kubernetes client configuration: %w", err)
	}

	var (
		observer       detector.Observer
		heartbeatStore *heartbeat.Store
		hbSrv          *heartbeat.Server
		srvErrCh       = make(chan error, 1)
	)

	if o.signalMode == signalModePush {
		heartbeatStore, err = heartbeat.NewStore(heartbeat.StoreConfig{
			GracePeriod:      o.heartbeatGracePeriod,
			FailoverWarmUp:   o.detectorCfg.WarmUpDuration,
			NodeStartupGrace: o.detectorCfg.NodeStartupGrace,
		})
		if err != nil {
			return err
		}
		auth, err := buildHeartbeatAuthenticator(ctx, o, baseCfg)
		if err != nil {
			return err
		}
		hbSrv, err = heartbeat.NewServer(heartbeatStore, auth)
		if err != nil {
			return err
		}
		observer = heartbeatStore
	}

	var det *detector.Detector
	runErrCh := make(chan error, 1)
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	nodeClient, elector, err := buildClientsAndElector(
		o,
		baseCfg,
		func(leadCtx context.Context) {
			defer cancelRun()
			if heartbeatStore != nil {
				heartbeatStore.MarkStarted()
			}
			if err := det.Run(leadCtx); err != nil && leadCtx.Err() == nil {
				select {
				case runErrCh <- err:
				default:
				}
			}
		},
		func() {
			logger.Info("Leader lease lost or temporarily unrenewed; WriteGate closed for nodes/status writes")
		},
	)
	if err != nil {
		return err
	}

	factory := informers.NewSharedInformerFactory(nodeClient, o.resyncPeriod)
	nodeInformer := factory.Core().V1().Nodes()
	if heartbeatStore != nil {
		_, _ = nodeInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
			DeleteFunc: func(obj any) {
				switch n := obj.(type) {
				case *corev1.Node:
					heartbeatStore.Delete(n.Name)
				case cache.DeletedFinalStateUnknown:
					if node, ok := n.Obj.(*corev1.Node); ok {
						heartbeatStore.Delete(node.Name)
					}
				}
			},
		})
	}

	det, err = detector.New(nodeClient, nodeInformer, observer, o.detectorCfg)
	if err != nil {
		return err
	}

	if hbSrv != nil {
		ln, err := net.Listen("tcp", o.heartbeatListenAddr)
		if err != nil {
			return fmt.Errorf("listening on %s: %w", o.heartbeatListenAddr, err)
		}
		httpSrv := &http.Server{
			Handler:           hbSrv.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		logger.Info("Starting push-mode heartbeat HTTP server",
			"addr", ln.Addr().String(),
			"authMode", o.heartbeatAuthMode,
			"gracePeriod", o.heartbeatGracePeriod,
		)
		go func() {
			if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				srvErrCh <- err
			}
		}()
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
		}()
		go func() {
			select {
			case err := <-srvErrCh:
				select {
				case runErrCh <- fmt.Errorf("heartbeat HTTP server failed: %w", err):
				default:
				}
				cancelRun()
			case <-runCtx.Done():
			}
		}()
	}

	factory.Start(runCtx.Done())

	if elector == nil {
		if heartbeatStore != nil {
			heartbeatStore.MarkStarted()
		}
		detErr := det.Run(runCtx)
		select {
		case err := <-runErrCh:
			return err
		default:
			if ctx.Err() != nil {
				return nil
			}
			return detErr
		}
	}

	elector.Run(runCtx)
	select {
	case err := <-runErrCh:
		return err
	default:
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("leader election exited after losing lease")
	}
}

func main() {
	klog.InitFlags(nil)
	opts := defaultOptions()

	fs := pflag.NewFlagSet("detector", pflag.ExitOnError)
	fs.AddGoFlagSet(flag.CommandLine)
	opts.addFlags(fs)
	_ = fs.Parse(os.Args[1:])

	if err := opts.validate(); err != nil {
		fmt.Fprintf(os.Stderr, "invalid configuration: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, opts); err != nil {
		klog.FromContext(ctx).Error(err, "Detector exited with error")
		klog.FlushAndExit(klog.ExitFlushTimeout, 1)
	}
}
