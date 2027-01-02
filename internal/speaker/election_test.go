// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package speaker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// node is a speaker whose link to the (shared) API server can be cut.
type node struct {
	name    string
	cut     atomic.Bool
	leading atomic.Bool
	terms   atomic.Int32
	overlap atomic.Bool
}

func startNode(ctx context.Context, t *testing.T, api *fake.Clientset, name string) (*node, <-chan error) {
	t.Helper()
	n := &node{name: name}
	client := fake.NewClientset()
	client.PrependReactor("*", "*", k8stesting.ObjectReaction(api.Tracker()))
	client.PrependReactor("*", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		if n.cut.Load() {
			return true, nil, errors.New("network is unreachable")
		}
		return false, nil, nil
	})
	s := &Speaker{
		clientset: client, namespace: "rivora-system", identity: name,
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		leaseDuration: 2 * time.Second, renewDeadline: time.Second, retryPeriod: 100 * time.Millisecond,
	}
	s.leadFn = func(ctx context.Context) {
		if !n.leading.CompareAndSwap(false, true) {
			n.overlap.Store(true)
		}
		n.terms.Add(1)
		<-ctx.Done()
		n.leading.Store(false)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	return n, done
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting until %s", what)
		}
	}
}

// Cut each leader off in turn. Every node must go back into the election after
// losing it, or after one round nobody is left to answer for the VIPs.
func TestSpeakerRejoinsElectionAfterLosingIt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	api := fake.NewClientset()
	a, doneA := startNode(ctx, t, api, "node-a")
	eventually(t, "node-a leads", a.leading.Load)
	b, doneB := startNode(ctx, t, api, "node-b")

	from, to := a, b
	for round := range 4 {
		from.cut.Store(true)
		eventually(t, from.name+" stops leading", func() bool { return !from.leading.Load() })
		eventually(t, to.name+" takes over", to.leading.Load)
		if from.leading.Load() {
			t.Fatalf("round %d: both nodes lead", round)
		}
		from.cut.Store(false)
		from, to = to, from
	}
	for _, n := range []*node{a, b} {
		if n.terms.Load() < 2 || n.overlap.Load() {
			t.Errorf("%s: terms = %d, overlapping terms = %v", n.name, n.terms.Load(), n.overlap.Load())
		}
	}

	cancel()
	for _, done := range []<-chan error{doneA, doneB} {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Run did not return after cancel")
		}
	}
	if a.leading.Load() || b.leading.Load() {
		t.Error("a node still leads after cancel")
	}
}
