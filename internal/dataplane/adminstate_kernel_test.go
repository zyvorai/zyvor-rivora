// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zyvorai/rivora/internal/config"
)

// A second Dataplane over empty maps is a restart (or a reboot): only the file carries over.
func TestAdminStateSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "admin.json")
	v := natVIP("10.0.0.1", 80, config.ProtoTCP, "10.1.0.1", "10.1.0.2")
	key := VIPKey(v)
	start := func() *Dataplane {
		d := New(config.Config{}, kernelDatapath(t))
		if err := d.LoadAdminState(path, func(err error) { t.Error(err) }); err != nil {
			t.Fatal(err)
		}
		if err := d.Apply(nil); err != nil {
			t.Fatal(err)
		}
		return d
	}
	backend := func(d *Dataplane, addr string) BackendStatus {
		statuses, err := d.Statuses()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range statuses {
			for _, b := range s.Backends {
				if b.Address == addr {
					return b
				}
			}
		}
		t.Fatalf("no backend %s", addr)
		return BackendStatus{}
	}

	d := start()
	if err := d.UpsertVIP(v); err != nil {
		t.Fatal(err)
	}
	if err := d.SetBackendAdminDraining(backendID(t, d, key, "10.1.0.1"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetBackendWeight(backendID(t, d, key, "10.1.0.2"), "", 7); err != nil {
		t.Fatal(err)
	}

	// Restarted twice: the second time proves that starting up does not lose what is not yet claimed.
	start()
	d = start()
	if err := d.UpsertVIP(v); err != nil {
		t.Fatal(err)
	}
	d.ForgetUnclaimedAdminState()
	if b := backend(d, "10.1.0.1"); !b.AdminDraining || b.State != "draining" {
		t.Errorf("drain not restored: %+v", b)
	}
	if b := backend(d, "10.1.0.2"); b.Weight != 7 {
		t.Errorf("weight override not restored: %+v", b)
	}

	// Undoing them is saved too.
	if err := d.SetBackendAdminDraining(backendID(t, d, key, "10.1.0.1"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetBackendWeight(backendID(t, d, key, "10.1.0.2"), "", 0); err != nil {
		t.Fatal(err)
	}
	d = start()
	if err := d.UpsertVIP(v); err != nil {
		t.Fatal(err)
	}
	if b := backend(d, "10.1.0.1"); b.AdminDraining {
		t.Error("an undrain was not saved")
	}
	if b := backend(d, "10.1.0.2"); b.Weight == 7 {
		t.Error("a cleared weight override came back")
	}

	// A removed VIP takes its state with it, and so does state nothing claims.
	if err := d.SetBackendAdminDraining(backendID(t, d, key, "10.1.0.1"), true); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveVIP(key); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "{}" {
		t.Errorf("state after removing the VIP = %s", raw)
	}
	if err := os.WriteFile(path, []byte(`{"drains":["10.9.9.9:8080"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	start().ForgetUnclaimedAdminState()
	if raw, _ := os.ReadFile(path); string(raw) != "{}" {
		t.Errorf("unclaimed state kept: %s", raw)
	}
}

func TestAdminStateCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(config.Config{}, nil).LoadAdminState(path, nil); err == nil {
		t.Fatal("a corrupt file must be reported")
	}
}
