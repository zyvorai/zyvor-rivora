// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"testing"

	"github.com/zyvorai/rivora/internal/config"
)

// probeOf returns what Targets() says to probe backend id with.
func probeOf(d *Dataplane, id uint32) config.ProbeSpec {
	for _, tgt := range d.Targets() {
		if tgt.ID == id {
			return tgt.Probe
		}
	}
	return config.ProbeSpec{}
}

// A VIP with no healthCheck (a Service with no ServicePolicy) must not override the probe of
// one sharing its backend, whichever was programmed last.
func TestTargetsPreferAConfiguredProbe(t *testing.T) {
	spec := config.ProbeSpec{Type: config.ProbeHTTP, Path: "/ready"}
	for _, keys := range [][2]string{{"a", "b"}, {"b", "a"}} {
		d := &Dataplane{
			backendStates: map[uint32]*backendState{1: {}, 2: {}},
			services: map[string]*serviceEntry{
				keys[0]: {vip: config.VIP{HealthCheck: spec}, backendIDs: map[string]uint32{"x": 1}},
				keys[1]: {backendIDs: map[string]uint32{"x": 1, "y": 2}},
			},
		}
		if got := probeOf(d, 1); got != spec {
			t.Errorf("shared backend, policy on %q: probe = %+v, want %+v", keys[0], got, spec)
		}
		if got := probeOf(d, 2); got != (config.ProbeSpec{}) {
			t.Errorf("unshared backend: probe = %+v, want the default", got)
		}
		// With the configured one gone, the default returns.
		delete(d.services, keys[0])
		if got := probeOf(d, 1); got != (config.ProbeSpec{}) {
			t.Errorf("after the VIP with a probe left: %+v", got)
		}
	}
}

// Two different probes: the same one wins on every call.
func TestTargetsResolveConflictingProbesByVIP(t *testing.T) {
	first := config.ProbeSpec{Type: config.ProbeHTTP, Path: "/a"}
	d := &Dataplane{
		backendStates: map[uint32]*backendState{1: {}},
		services: map[string]*serviceEntry{
			"b": {vip: config.VIP{HealthCheck: config.ProbeSpec{Type: config.ProbeHTTP, Path: "/b"}}, backendIDs: map[string]uint32{"x": 1}},
			"a": {vip: config.VIP{HealthCheck: first}, backendIDs: map[string]uint32{"x": 1}},
		},
	}
	for range 50 {
		if got := probeOf(d, 1); got != first {
			t.Fatalf("probe = %+v, want %+v", got, first)
		}
	}
}

func TestTargetsProbeUDPBackendsOverUDP(t *testing.T) {
	// 1 is UDP only, 2 is shared with a TCP VIP, 3 is UDP only with a configured port.
	d := &Dataplane{
		backendStates: map[uint32]*backendState{1: {}, 2: {}, 3: {}},
		services: map[string]*serviceEntry{
			"u": {vip: config.VIP{Protocol: config.ProtoUDP}, backendIDs: map[string]uint32{"a": 1, "b": 2, "c": 3}},
			"t": {vip: config.VIP{Protocol: config.ProtoTCP}, backendIDs: map[string]uint32{"b": 2}},
			"p": {vip: config.VIP{Protocol: config.ProtoUDP, HealthCheck: config.ProbeSpec{Port: 8080}}, backendIDs: map[string]uint32{"c": 3}},
		},
	}
	got := map[uint32]config.ProbeType{}
	for _, tgt := range d.Targets() {
		got[tgt.ID] = tgt.Probe.Effective().Type
	}
	want := map[uint32]config.ProbeType{1: config.ProbeUDP, 2: config.ProbeTCP, 3: config.ProbeTCP}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("backend %d is probed with %q, want %q", id, got[id], w)
		}
	}
}

func TestPlanReloadNoticesAProbeChange(t *testing.T) {
	// Editing only a VIP's healthCheck must count as a change, or a reload would
	// leave the old probe running while reporting "unchanged".
	base := vip("10.0.0.1", 80, "10.1.0.1")
	edited := base
	edited.HealthCheck = config.ProbeSpec{Type: config.ProbeHTTP, Path: "/ready"}
	if p := planReload(specs(base), []config.VIP{edited}); p.updated != 1 {
		t.Errorf("a healthCheck-only edit was not seen as a change: %+v", p)
	}
	if p := planReload(specs(edited), []config.VIP{edited}); p.unchanged != 1 {
		t.Errorf("an identical healthCheck was seen as a change: %+v", p)
	}
}

func TestAffinityByte(t *testing.T) {
	if affinityByte("") != 0 || affinityByte(config.AffinityNone) != 0 {
		t.Error("none must encode as 0 (what an old pinned service_config holds)")
	}
	if affinityByte(config.AffinityClientIP) != 1 {
		t.Error("clientIP must encode as 1 (RIVORA_AFFINITY_CLIENT_IP)")
	}
	// A round trip, so an adopted service reads back the affinity it was given.
	for _, a := range []config.SessionAffinity{config.AffinityNone, config.AffinityClientIP} {
		if got := affinityFromByte(affinityByte(a)); got != a {
			t.Errorf("round trip of %q = %q", a, got)
		}
	}
}

func TestPlanReloadNoticesAnAffinityChange(t *testing.T) {
	base := vip("10.0.0.1", 80, "10.1.0.1")
	sticky := base
	sticky.SessionAffinity = config.AffinityClientIP
	if p := planReload(specs(base), []config.VIP{sticky}); p.updated != 1 {
		t.Errorf("an affinity-only edit was not seen as a change: %+v", p)
	}
}
