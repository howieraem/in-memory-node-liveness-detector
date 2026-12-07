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
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	testingclock "k8s.io/utils/clock/testing"
)

func TestStoreObserveFreshStaleAndUnseenExpiry(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clk := testingclock.NewFakeClock(t0)

	store, err := NewStore(StoreConfig{
		GracePeriod:      30 * time.Second,
		FailoverWarmUp:   20 * time.Second,
		NodeStartupGrace: 60 * time.Second,
		Clock:            clk,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ctx := context.Background()

	// Pre-existing node created 10m ago (so NodeStartupGrace already elapsed).
	oldNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "node-old",
			CreationTimestamp: metav1.NewTime(t0.Add(-10 * time.Minute)),
		},
	}
	// Newly joined node created at t0.
	newNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "node-new",
			CreationTimestamp: metav1.NewTime(t0),
		},
	}

	// 1. Unseen oldNode stays healthy during FailoverWarmUp (20s) + GracePeriod (30s) = 50s.
	clk.SetTime(t0.Add(50 * time.Second))
	healthy, err := store.Observe(ctx, oldNode)
	if err != nil || !healthy {
		t.Fatalf("at t+50s expected unseen oldNode healthy=(true, nil), got (%v, %v)", healthy, err)
	}

	// At t+51s (> FailoverWarmUp + GracePeriod), oldNode expires as unhealthy (avoids never-seen blindness).
	clk.SetTime(t0.Add(51 * time.Second))
	healthy, err = store.Observe(ctx, oldNode)
	if err != nil || healthy {
		t.Fatalf("at t+51s expected unseen oldNode unhealthy=(false, nil), got (%v, %v)", healthy, err)
	}

	// Meanwhile unseen newNode is still protected until NodeStartupGrace (60s) + GracePeriod (30s) = 90s.
	healthy, err = store.Observe(ctx, newNode)
	if err != nil || !healthy {
		t.Fatalf("at t+51s expected unseen newNode healthy=(true, nil), got (%v, %v)", healthy, err)
	}
	clk.SetTime(t0.Add(91 * time.Second))
	healthy, err = store.Observe(ctx, newNode)
	if err != nil || healthy {
		t.Fatalf("at t+91s expected unseen newNode unhealthy=(false, nil), got (%v, %v)", healthy, err)
	}

	// 2. Recording a heartbeat marks oldNode healthy for GracePeriod (30s).
	store.Record("node-old")
	clk.SetTime(t0.Add(91*time.Second + 30*time.Second))
	healthy, err = store.Observe(ctx, oldNode)
	if err != nil || !healthy {
		t.Fatalf("at lastSeen+30s expected oldNode healthy=(true, nil), got (%v, %v)", healthy, err)
	}
	clk.SetTime(t0.Add(91*time.Second + 31*time.Second))
	healthy, err = store.Observe(ctx, oldNode)
	if err != nil || healthy {
		t.Fatalf("at lastSeen+31s expected oldNode unhealthy=(false, nil), got (%v, %v)", healthy, err)
	}
}

func TestStoreIgnoresHeartbeatFromEarlierNodeIncarnation(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clk := testingclock.NewFakeClock(t0)

	store, err := NewStore(StoreConfig{
		GracePeriod:      30 * time.Second,
		FailoverWarmUp:   0,
		NodeStartupGrace: 10 * time.Second,
		Clock:            clk,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Record heartbeat for earlier incarnation at t0.
	store.Record("node-1")

	// Node recreated with same name at t0+5s.
	recreated := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "node-1",
			CreationTimestamp: metav1.NewTime(t0.Add(5 * time.Second)),
		},
	}

	// At t0+40s: old heartbeat would be stale (40s > 30s), but recreated node is
	// still within creation(5s)+startupGrace(10s)+grace(30s) = 45s.
	clk.SetTime(t0.Add(40 * time.Second))
	healthy, err := store.Observe(context.Background(), recreated)
	if err != nil || !healthy {
		t.Fatalf("expected recreated node to ignore pre-creation heartbeat and use startup grace, got (%v, %v)", healthy, err)
	}

	// At t0+46s, recreated node expires cleanly.
	clk.SetTime(t0.Add(46 * time.Second))
	healthy, err = store.Observe(context.Background(), recreated)
	if err != nil || healthy {
		t.Fatalf("expected recreated unseen node to expire at t+46s, got (%v, %v)", healthy, err)
	}
}

func TestStoreMarkStartedAndPrune(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clk := testingclock.NewFakeClock(t0)

	store, err := NewStore(StoreConfig{
		GracePeriod:      30 * time.Second,
		FailoverWarmUp:   10 * time.Second,
		NodeStartupGrace: 0,
		Clock:            clk,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Standby receives fan-out heartbeat for node-warm at t0+50s, then becomes leader.
	clk.SetTime(t0.Add(50 * time.Second))
	store.Record("node-warm")
	store.Record("node-stale-deleted")
	store.MarkStarted()

	if _, ok := store.LastSeen("node-warm"); !ok {
		t.Fatalf("MarkStarted must preserve existing fan-out records")
	}

	store.Prune(map[string]struct{}{"node-warm": {}})
	if _, ok := store.LastSeen("node-stale-deleted"); ok {
		t.Fatalf("Prune failed to remove deleted node")
	}
	if _, ok := store.LastSeen("node-warm"); !ok {
		t.Fatalf("Prune unexpectedly removed live node")
	}
}

func TestStoreConfigValidateAndEdgeCases(t *testing.T) {
	invalidConfigs := []StoreConfig{
		{GracePeriod: 0},
		{GracePeriod: -1 * time.Second},
		{GracePeriod: 10 * time.Second, FailoverWarmUp: -1 * time.Second},
		{GracePeriod: 10 * time.Second, NodeStartupGrace: -1 * time.Second},
	}
	for i, cfg := range invalidConfigs {
		if _, err := NewStore(cfg); err == nil {
			t.Fatalf("case %d (%+v): expected NewStore error", i, cfg)
		}
	}

	store, err := NewStore(DefaultStoreConfig())
	if err != nil {
		t.Fatalf("NewStore(DefaultStoreConfig): %v", err)
	}

	if _, err := store.Observe(context.Background(), nil); err == nil {
		t.Fatalf("expected error for nil node")
	}
	if _, err := store.Observe(context.Background(), &corev1.Node{}); err == nil {
		t.Fatalf("expected error for node with empty name")
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Observe(canceledCtx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}); err == nil {
		t.Fatalf("expected error for canceled context")
	}

	store.Record("node-1")
	if _, ok := store.LastSeen("node-1"); !ok {
		t.Fatalf("expected node-1 in store after Record")
	}
	store.Delete("node-1")
	if _, ok := store.LastSeen("node-1"); ok {
		t.Fatalf("expected node-1 removed after Delete")
	}
}
