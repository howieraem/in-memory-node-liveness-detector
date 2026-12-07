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

package main

import (
	"testing"
	"time"

	"github.com/spf13/pflag"
)

func TestAgentFlagsAndValidation(t *testing.T) {
	cfg := defaultAgentConfig()
	fs := pflag.NewFlagSet("agent-test", pflag.ContinueOnError)
	addFlags(fs, &cfg)
	args := []string{
		"--node-name=worker-1",
		"--kubelet-healthz-url=http://127.0.0.1:10248/healthz",
		"--detector-service=in-memory-node-liveness-detector.kube-system.svc.cluster.local:8080",
		"--heartbeat-interval=3s",
		"--token-file=/var/run/secrets/detector/token",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.NodeName != "worker-1" || cfg.HeartbeatInterval != 3*time.Second {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}
