// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"testing"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/config"
)

// Against real kernel maps (see unhealthy_kernel_test.go): what ejection refuses, what it
// writes, and that the last backend left is never taken out.
func TestMaglevEjection(t *testing.T) {
	d := New(config.Config{OutlierDetection: config.OutlierDetection{Enabled: true, MaxEjectedPercent: 50}}, kernelDatapath(t))
	if err := d.Apply(nil); err != nil {
		t.Fatal(err)
	}
	v := vip("10.0.0.1", 80, "10.1.0.1", "10.1.0.2", "10.1.0.3", "10.1.0.4")
	if err := d.UpsertVIP(v); err != nil {
		t.Fatal(err)
	}
	ids := d.services[vipKeyString(v)].backendIDs
	a, b, c := ids["10.1.0.1:8080"], ids["10.1.0.2:8080"], ids["10.1.0.3:8080"]
	health := func(id uint32) uint8 {
		var h uint8
		if err := d.dp.Maps[bpfmaps.MapBackendHealth].Lookup(&id, &h); err != nil {
			t.Fatal(err)
		}
		return h
	}

	if !d.Eject(a) || !d.Eject(b) {
		t.Fatal("two of four may be ejected at 50%")
	}
	if health(a) != bpfmaps.HealthDraining {
		t.Errorf("health of an ejected backend = %d, want draining", health(a))
	}
	if d.Eject(c) {
		t.Error("a third of four is over maxEjectedPercent")
	}
	// The two healthy ones fail their probes: a suspect backend beats none.
	for _, id := range []uint32{c, ids["10.1.0.4:8080"]} {
		if err := d.SetBackendHealth(id, false); err != nil {
			t.Fatal(err)
		}
	}
	if health(a) != bpfmaps.HealthHealthy || health(b) != bpfmaps.HealthHealthy {
		t.Errorf("ejections were not lifted with nothing else healthy: %d %d", health(a), health(b))
	}
	if !d.Eject(a) {
		t.Fatal("one of the two remaining may be ejected")
	}
	if d.Eject(b) {
		t.Error("the last healthy backend must not be ejected")
	}
	d.Restore(a)
	if health(a) != bpfmaps.HealthHealthy {
		t.Errorf("health after restore = %d", health(a))
	}
}
