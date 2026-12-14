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

// Package heartbeat implements the default push-based liveness signal for
// in-memory-node-liveness-detector: a hostNetwork DaemonSet agent probing
// kubelet's local 127.0.0.1:10248/healthz endpoint and pushing authenticated
// HTTP heartbeats to an in-memory Deployment store.
package heartbeat

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/clock"
)

const (
	// DefaultGracePeriod is the maximum age of a node heartbeat before Observe
	// reports the node unhealthy. Must exceed DaemonSet rollout/restart time.
	DefaultGracePeriod = 30 * time.Second
	// DefaultFailoverWarmUp is the grace window after detector startup or
	// failover before unseen nodes are reported unhealthy.
	DefaultFailoverWarmUp = 20 * time.Second
	// DefaultNodeStartupGrace is the per-node grace window after Node creation
	// before an unseen node is reported unhealthy.
	DefaultNodeStartupGrace = 60 * time.Second
)

// StoreConfig configures the in-memory heartbeat Store.
type StoreConfig struct {
	GracePeriod      time.Duration
	FailoverWarmUp   time.Duration
	NodeStartupGrace time.Duration
	Clock            clock.PassiveClock
}

// DefaultStoreConfig returns production defaults for the in-memory Store.
func DefaultStoreConfig() StoreConfig {
	return StoreConfig{
		GracePeriod:      DefaultGracePeriod,
		FailoverWarmUp:   DefaultFailoverWarmUp,
		NodeStartupGrace: DefaultNodeStartupGrace,
	}
}

// Validate checks StoreConfig invariants.
func (c *StoreConfig) Validate() error {
	if c.GracePeriod <= 0 {
		return fmt.Errorf("gracePeriod (%v) must be positive", c.GracePeriod)
	}
	if c.FailoverWarmUp < 0 {
		return fmt.Errorf("failoverWarmUp (%v) must not be negative", c.FailoverWarmUp)
	}
	if c.NodeStartupGrace < 0 {
		return fmt.Errorf("nodeStartupGrace (%v) must not be negative", c.NodeStartupGrace)
	}
	return nil
}

// Store holds per-node last-heartbeat timestamps in memory and implements
// detector.Observer. Monitored node membership comes from the Detector's Node
// informer so nodes that died before failover (and therefore never sent a
// heartbeat to the new leader) still expire after grace rather than staying
// invisible.
type Store struct {
	cfg   StoreConfig
	clock clock.PassiveClock

	mu        sync.RWMutex
	startedAt time.Time
	records   map[string]time.Time
}

// NewStore validates cfg and creates an in-memory heartbeat Store.
func NewStore(cfg StoreConfig) (*Store, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}
	return &Store{
		cfg:       cfg,
		clock:     clk,
		startedAt: clk.Now(),
		records:   make(map[string]time.Time),
	}, nil
}

// MarkStarted resets the replica's baseline start time used when evaluating
// nodes that have never sent a heartbeat to this replica. Existing heartbeat
// records (for example, populated while standing by via headless-Service
// fan-out) are preserved.
func (s *Store) MarkStarted() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startedAt = s.clock.Now()
}

// Record stores the current timestamp as the latest heartbeat for nodeName.
func (s *Store) Record(nodeName string) {
	name := strings.TrimSpace(nodeName)
	if name == "" {
		return
	}
	now := s.clock.Now()
	s.mu.Lock()
	s.records[name] = now
	s.mu.Unlock()
}

// Delete removes any stored heartbeat record for nodeName.
func (s *Store) Delete(nodeName string) {
	s.mu.Lock()
	delete(s.records, nodeName)
	s.mu.Unlock()
}

// Prune removes stored heartbeat records whose node names are not in keep.
func (s *Store) Prune(keep map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.records {
		if _, ok := keep[name]; !ok {
			delete(s.records, name)
		}
	}
}

// LastSeen returns the latest recorded heartbeat timestamp for nodeName.
func (s *Store) LastSeen(nodeName string) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ts, ok := s.records[nodeName]
	return ts, ok
}

// Observe implements detector.Observer. It returns (true, nil) while a node's
// last heartbeat is within GracePeriod, or (for a node never seen on this
// replica) within max(startedAt+FailoverWarmUp, nodeCreation+NodeStartupGrace)
// plus GracePeriod. Once stale past that threshold, it returns (false, nil).
func (s *Store) Observe(ctx context.Context, node *corev1.Node) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if node == nil || strings.TrimSpace(node.Name) == "" {
		return false, fmt.Errorf("node must have a non-empty name")
	}

	now := s.clock.Now()

	s.mu.RLock()
	lastSeen, seen := s.records[node.Name]
	startedAt := s.startedAt
	s.mu.RUnlock()

	// Ignore a cached heartbeat recorded before a same-name Node was recreated.
	if seen && !node.CreationTimestamp.IsZero() && lastSeen.Before(node.CreationTimestamp.Time) {
		seen = false
	}

	if seen {
		return now.Sub(lastSeen) <= s.cfg.GracePeriod, nil
	}

	baseline := startedAt.Add(s.cfg.FailoverWarmUp)
	if !node.CreationTimestamp.IsZero() {
		nodeReadyAt := node.CreationTimestamp.Add(s.cfg.NodeStartupGrace)
		if nodeReadyAt.After(baseline) {
			baseline = nodeReadyAt
		}
	}
	return now.Sub(baseline) <= s.cfg.GracePeriod, nil
}
