// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// What an operator changed at run time (drains and weight overrides), kept in a
// file so a restart does not silently undo it. Backends are named "addr:port",
// which outlives the IDs. Entries read at start-up wait in pendingDrains and
// pendingWeights until a VIP lists them again.

type adminState struct {
	Drains  []string                     `json:"drains,omitempty"`
	Weights map[string]map[string]uint32 `json:"weights,omitempty"` // VIP key -> backend -> weight
}

type adminStore struct {
	path           string
	onError        func(error)
	saved          []byte
	pendingDrains  map[string]bool
	pendingWeights map[string]map[string]uint32
}

// LoadAdminState reads path, if it exists, and keeps it up to date from now on.
// Call it before Apply. A file that cannot be read or parsed is reported and
// returned as an error; the dataplane then starts with no saved changes and
// overwrites it on the next one. onError receives later write failures.
func (d *Dataplane) LoadAdminState(path string, onError func(error)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.admin = adminStore{path: path, onError: onError, pendingDrains: map[string]bool{}, pendingWeights: map[string]map[string]uint32{}}

	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read admin state: %w", err)
	}
	var s adminState
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("parse admin state %s: %w", path, err)
	}
	for _, name := range s.Drains {
		d.admin.pendingDrains[name] = true
	}
	for key, weights := range s.Weights {
		for name, w := range weights {
			if w == 0 || w > MaxBackendWeight {
				continue
			}
			if d.admin.pendingWeights[key] == nil {
				d.admin.pendingWeights[key] = map[string]uint32{}
			}
			d.admin.pendingWeights[key][name] = w
		}
	}
	return nil
}

// ForgetUnclaimedAdminState drops the saved changes no VIP has asked for. Call
// it once every VIP this node should have is programmed, so that a later backend
// that happens to reuse an address does not inherit them.
func (d *Dataplane) ForgetUnclaimedAdminState() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.admin.pendingDrains)
	clear(d.admin.pendingWeights)
	d.saveAdminStateLocked()
}

// restoreWeightsLocked moves key's saved overrides onto its entry.
func (d *Dataplane) restoreWeightsLocked(key string, entry *serviceEntry) {
	for name, w := range d.admin.pendingWeights[key] {
		if entry.weightOverrides == nil {
			entry.weightOverrides = map[string]uint32{}
		}
		if _, set := entry.weightOverrides[name]; !set {
			entry.weightOverrides[name] = w
		}
	}
}

// claimedAdminStateLocked ends the wait for what entry, now programmed, carries.
func (d *Dataplane) claimedAdminStateLocked(key string, entry *serviceEntry) {
	delete(d.admin.pendingWeights, key)
	for name := range entry.backendIDs {
		delete(d.admin.pendingDrains, name)
	}
	d.saveAdminStateLocked()
}

func (d *Dataplane) saveAdminStateLocked() {
	if d.admin.path == "" {
		return
	}
	drains := maps.Clone(d.admin.pendingDrains)
	s := adminState{Weights: map[string]map[string]uint32{}}
	for key, w := range d.admin.pendingWeights {
		s.Weights[key] = maps.Clone(w)
	}
	for key, entry := range d.services {
		for name, id := range entry.backendIDs {
			if st := d.backendStates[id]; st != nil && st.adminDraining {
				drains[name] = true
			}
		}
		for name, w := range entry.weightOverrides {
			if s.Weights[key] == nil {
				s.Weights[key] = map[string]uint32{}
			}
			s.Weights[key][name] = w
		}
	}
	s.Drains = slices.Sorted(maps.Keys(drains))

	raw, err := json.Marshal(s) // map keys are sorted, so equal states are equal bytes
	if err == nil && bytes.Equal(raw, d.admin.saved) {
		return
	}
	if err == nil {
		err = writeFileAtomic(d.admin.path, raw)
	}
	if err != nil {
		if d.admin.onError != nil {
			d.admin.onError(fmt.Errorf("save admin state: %w", err))
		}
		return
	}
	d.admin.saved = raw
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".admin-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op after the rename
	_, err = tmp.Write(data)
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
