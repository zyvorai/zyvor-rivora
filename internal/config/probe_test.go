// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProbeSpecGRPCAndTimingValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		spec ProbeSpec
		want string // substring of the error; "" means valid
	}{
		"grpc":               {ProbeSpec{Type: ProbeGRPC}, ""},
		"grpc with service":  {ProbeSpec{Type: ProbeGRPC, Service: "a.b.Svc", Port: 9}, ""},
		"grpc with path":     {ProbeSpec{Type: ProbeGRPC, Path: "/x"}, "only apply to type http"},
		"service on tcp":     {ProbeSpec{Service: "a"}, "only applies to type grpc"},
		"service on http":    {ProbeSpec{Type: ProbeHTTP, Service: "a"}, "only applies to type grpc"},
		"timing":             {ProbeSpec{Interval: time.Second, Timeout: MinProbeInterval, FailThreshold: 3, SuccessThreshold: 1}, ""},
		"interval too short": {ProbeSpec{Interval: time.Millisecond}, "interval"},
		"negative interval":  {ProbeSpec{Interval: -time.Second}, "interval"},
		"timeout too short":  {ProbeSpec{Timeout: 5}, "timeout"},
		"negative threshold": {ProbeSpec{FailThreshold: -1}, "Threshold"},
		"negative successes": {ProbeSpec{SuccessThreshold: -1}, "Threshold"},
	} {
		err := tc.spec.Validate()
		if tc.want == "" && err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
		if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tc.want)
		}
	}
}

func TestLoadPerVIPProbeTiming(t *testing.T) {
	load := func(second string) (Config, error) {
		path := filepath.Join(t.TempDir(), "c.yaml")
		yaml := `interface: eth0
healthCheck: {interval: 3s}
vips:
  - {address: 10.0.0.1, port: 80, protocol: tcp, mode: nat, healthCheck: {type: grpc, service: app, interval: 500ms, timeout: 200ms, failThreshold: 4, successThreshold: 1}, backends: [{address: 10.0.1.1, port: 8080}]}
  - {address: 10.0.0.2, port: 80, protocol: tcp, mode: nat, healthCheck: ` + second + `, backends: [{address: 10.0.1.1, port: 8080}]}
`
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load("{type: grpc, service: app, interval: 500ms, timeout: 200ms, failThreshold: 4, successThreshold: 1}")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := cfg.VIPs[0].HealthCheck
	want := ProbeSpec{Type: ProbeGRPC, Service: "app", Interval: 500 * time.Millisecond, Timeout: 200 * time.Millisecond, FailThreshold: 4, SuccessThreshold: 1}
	if got != want {
		t.Errorf("probe = %+v, want %+v", got, want)
	}
	// A shared backend is probed once, so its VIPs must agree on timing too.
	if _, err := load("{type: grpc, service: app}"); err == nil || !strings.Contains(err.Error(), "must agree") {
		t.Errorf("error = %v, want a shared-backend conflict", err)
	}
}

func TestSharedBackendExplicitDefaultTimingAgrees(t *testing.T) {
	global := defaults().HealthCheck
	a := ProbeSpec{}.Effective().WithTiming(global)
	b := ProbeSpec{Interval: global.Interval, FailThreshold: global.FailThreshold}.Effective().WithTiming(global)
	if a != b {
		t.Errorf("explicit defaults should equal unset: %+v vs %+v", a, b)
	}
}
