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

// Command agent runs the hostNetwork DaemonSet heartbeat agent that probes
// kubelet's local 127.0.0.1:10248/healthz listener and pushes authenticated
// HTTP heartbeats to every replica of in-memory-node-liveness-detector.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/pflag"
	"k8s.io/klog/v2"

	"sigs.k8s.io/in-memory-node-liveness-detector/pkg/heartbeat"
)

func defaultAgentConfig() heartbeat.AgentConfig {
	cfg := heartbeat.DefaultAgentConfig()
	cfg.NodeName = strings.TrimSpace(os.Getenv("NODE_NAME"))
	cfg.DetectorService = "in-memory-node-liveness-detector.kube-system.svc.cluster.local:8080"
	cfg.TokenFile = "/var/run/secrets/detector/token"
	return cfg
}

func addFlags(fs *pflag.FlagSet, cfg *heartbeat.AgentConfig) {
	fs.StringVar(&cfg.NodeName, "node-name", cfg.NodeName, "Kubernetes Node name reported in heartbeats (defaults to $NODE_NAME).")
	fs.StringVar(&cfg.KubeletHealthzURL, "kubelet-healthz-url", cfg.KubeletHealthzURL, "Local kubelet /healthz URL checked before sending each heartbeat.")
	fs.StringVar(&cfg.DetectorService, "detector-service", cfg.DetectorService, "Headless Service host:port resolved via DNS for multi-replica heartbeat fan-out.")
	fs.StringVar(&cfg.DetectorScheme, "detector-scheme", cfg.DetectorScheme, "URL scheme used with --detector-service (http or https).")
	fs.StringSliceVar(&cfg.DetectorURLs, "detector-urls", cfg.DetectorURLs, "Optional explicit detector base URL(s) in addition to or instead of --detector-service.")
	fs.StringVar(&cfg.TokenFile, "token-file", cfg.TokenFile, "Path to projected ServiceAccount JWT or shared bearer token file.")
	fs.DurationVar(&cfg.HeartbeatInterval, "heartbeat-interval", cfg.HeartbeatInterval, "Interval between local kubelet checks and heartbeat pushes.")
	fs.DurationVar(&cfg.KubeletTimeout, "kubelet-timeout", cfg.KubeletTimeout, "Timeout for local kubelet /healthz checks.")
	fs.DurationVar(&cfg.HeartbeatTimeout, "heartbeat-timeout", cfg.HeartbeatTimeout, "Timeout for each detector heartbeat POST.")
}

func main() {
	klog.InitFlags(nil)
	cfg := defaultAgentConfig()

	fs := pflag.NewFlagSet("agent", pflag.ExitOnError)
	fs.AddGoFlagSet(flag.CommandLine)
	addFlags(fs, &cfg)
	_ = fs.Parse(os.Args[1:])

	agent, err := heartbeat.NewAgent(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid configuration: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := agent.Run(ctx); err != nil {
		klog.FromContext(ctx).Error(err, "Heartbeat agent exited with error")
		klog.FlushAndExit(klog.ExitFlushTimeout, 1)
	}
}
