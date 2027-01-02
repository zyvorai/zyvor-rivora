// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package config

import (
	"fmt"
	"strings"
	"testing"
)

func capacityConfig(vips, backends int, weight uint32) Config {
	c := Config{Interface: "eth0"}
	for i := range vips {
		v := VIP{Address: fmt.Sprintf("10.%d.%d.1", i/256, i%256), Port: 80, Protocol: ProtoTCP, Mode: ModeNAT}
		for b := range backends {
			v.Backends = append(v.Backends, Backend{Address: fmt.Sprintf("10.200.%d.%d", b/256, b%256), Port: 80, Weight: weight})
		}
		c.VIPs = append(c.VIPs, v)
	}
	return c
}

func TestValidateRejectsWhatTheDatapathCannotHold(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want string // "" for a config that must pass
	}{
		{"4096 VIPs of 10 backends", capacityConfig(4096, 10, 0), ""},
		{"4097 VIPs", capacityConfig(4097, 1, 0), "VIPs"},
		{"64 VIPs of 165 backends", capacityConfig(64, 165, 0), ""},
		{"65 VIPs of 165 backends", capacityConfig(65, 165, 0), "Maglev table slots"},
		{"total weight", capacityConfig(1, 66, 1000), "weights add up"},
	} {
		err := tc.cfg.Validate()
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: error = %v, want one about %q", tc.name, err, tc.want)
		}
	}
}
