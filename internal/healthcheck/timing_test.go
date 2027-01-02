// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package healthcheck

import (
	"testing"
	"time"

	"github.com/zyvorai/rivora/internal/config"
)

// run starts a checker over targets and returns a channel of backends going down.
func run(t *testing.T, c *Checker, targets []Target) <-chan uint32 {
	t.Helper()
	down := make(chan uint32, 16)
	c.OnChange = func(id uint32, healthy bool) {
		if !healthy {
			down <- id
		}
	}
	c.SetTargets(targets)
	go c.Run()
	t.Cleanup(c.Stop)
	return down
}

func expectDown(t *testing.T, down <-chan uint32, want uint32) {
	t.Helper()
	select {
	case id := <-down:
		if id != want {
			t.Fatalf("backend %d went down, want %d", id, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("backend %d never went down", want)
	}
}

func expectQuiet(t *testing.T, down <-chan uint32) {
	t.Helper()
	select {
	case id := <-down:
		t.Fatalf("backend %d went down before its interval", id)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestPerTargetInterval(t *testing.T) {
	port := closedPort(t)
	c := New(time.Hour, 200*time.Millisecond, 1, 1, nil)
	down := run(t, c, []Target{
		{BackendID: 1, Address: "127.0.0.1", Port: port},
		{BackendID: 2, Address: "127.0.0.1", Port: port, Probe: config.ProbeSpec{Interval: 100 * time.Millisecond}},
	})
	expectDown(t, down, 2)
	expectQuiet(t, down) // backend 1 keeps the hour-long default
}

func TestShorterIntervalAppliesImmediately(t *testing.T) {
	port := closedPort(t)
	c := New(time.Hour, 200*time.Millisecond, 1, 1, nil)
	target := Target{BackendID: 1, Address: "127.0.0.1", Port: port}
	down := run(t, c, []Target{target})
	expectQuiet(t, down)
	target.Probe.Interval = 100 * time.Millisecond
	c.SetTargets([]Target{target}) // as a config reload does
	expectDown(t, down, 1)
}

func TestTargetsAddedWhileRunning(t *testing.T) {
	c := New(100*time.Millisecond, 200*time.Millisecond, 1, 1, nil)
	down := run(t, c, nil)
	c.SetTargets([]Target{{BackendID: 7, Address: "127.0.0.1", Port: closedPort(t)}})
	expectDown(t, down, 7)
}

func TestSlowProbeDoesNotDelayOthers(t *testing.T) {
	_, silent := listenOn(t) // accepts, never answers
	c := New(100*time.Millisecond, 200*time.Millisecond, 1, 1, nil)
	down := run(t, c, []Target{
		{BackendID: 1, Address: "127.0.0.1", Port: silent, Probe: config.ProbeSpec{Type: config.ProbeHTTP, Timeout: time.Minute}},
		{BackendID: 2, Address: "127.0.0.1", Port: closedPort(t)},
	})
	expectDown(t, down, 2)
}

func TestPerTargetTimeoutAndThresholds(t *testing.T) {
	_, silent := listenOn(t)
	// Defaults that could not take a backend down in this test's lifetime.
	c := New(time.Hour, time.Minute, 100, 100, nil)
	tgt := Target{BackendID: 1, Address: "127.0.0.1", Port: silent, Probe: config.ProbeSpec{
		Type: config.ProbeHTTP, Timeout: 100 * time.Millisecond, FailThreshold: 2, SuccessThreshold: 1,
	}}
	c.SetTargets([]Target{tgt})
	c.probeOne(tgt)
	if !c.IsHealthy(1) {
		t.Fatal("down after one failure with failThreshold 2")
	}
	c.probeOne(tgt)
	if c.IsHealthy(1) {
		t.Fatal("still up after two failures with failThreshold 2")
	}
	_, open := listenOn(t)
	tgt.Port, tgt.Probe.Type = open, config.ProbeTCP
	c.probeOne(tgt)
	if !c.IsHealthy(1) {
		t.Fatal("not recovered after one success with successThreshold 1")
	}
}
