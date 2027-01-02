// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package config

import (
	"fmt"
	"net"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/maglev"
)

// checkCapacity rejects a VIP set the datapath's fixed-size maps cannot hold, so that a config
// that validates is one rivorad can program.
func (c Config) checkCapacity() error {
	if len(c.VIPs) > bpfmaps.MaxVIPs {
		return fmt.Errorf("%d VIPs: the datapath holds %d (a ports list counts one VIP a port)", len(c.VIPs), bpfmaps.MaxVIPs)
	}
	var (
		backends = map[string]bool{}
		slots    uint64
		timed    int
		blocks   = map[bool]int{} // range trie entries, by address family (true: IPv4)
	)
	for _, v := range c.VIPs {
		weights := make(map[string]uint32, len(v.Backends)) // a repeated backend counts once
		for _, b := range v.Backends {
			name := fmt.Sprintf("%s:%d", b.Address, b.Port)
			weights[name] = maglev.NormalizeWeight(b.Weight)
			backends[name] = true
		}
		var total uint64
		for _, w := range weights {
			total += uint64(w)
		}
		if total > maglev.MaxTotalWeight {
			return fmt.Errorf("vip %s:%s: backend weights add up to %d; the most one VIP can have is %d", v.Address, v.PortLabel(), total, maglev.MaxTotalWeight)
		}
		slots += uint64(maglev.TableSize(len(weights), total))
		if v.AffinityTimeout != 0 {
			timed += len(weights)
		}
		if v.IsRange() {
			blocks[net.ParseIP(v.Address).To4() != nil] += portBlocks(v.Port, v.PortEnd)
		}
	}
	if len(backends) > bpfmaps.MaxBackends {
		return fmt.Errorf("%d different backends: the datapath holds %d", len(backends), bpfmaps.MaxBackends)
	}
	if slots > bpfmaps.MaglevM {
		return fmt.Errorf("the VIPs need %d Maglev table slots and there are %d: a VIP takes 1031 slots with up to 10 backends, 4099 up to 40, 16411 up to 164, and 65537 beyond (more with large weights)", slots, bpfmaps.MaglevM)
	}
	if timed > bpfmaps.MaxAffinityMembers {
		return fmt.Errorf("the VIPs with affinityTimeout list %d backends in all; the datapath holds %d", timed, bpfmaps.MaxAffinityMembers)
	}
	for _, n := range blocks {
		if n > bpfmaps.MaxRangeBlocks {
			return fmt.Errorf("the port ranges need %d table entries; the datapath holds %d per address family", n, bpfmaps.MaxRangeBlocks)
		}
	}
	return nil
}

// portBlocks counts the aligned power-of-two blocks that tile lo..hi, which is how many entries
// the datapath stores a port range as.
func portBlocks(lo, hi uint16) int {
	n := 0
	for cur, end := uint32(lo), uint32(hi); cur <= end; n++ {
		size := uint32(1)
		for size < 1<<15 && cur%(size*2) == 0 && cur+size*2-1 <= end {
			size *= 2
		}
		cur += size
	}
	return n
}
