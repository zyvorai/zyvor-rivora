// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package maglev

// A VIP's table is a slice of one shared table in the datapath. These rules say how long a
// slice it needs; config validation and the datapath both use them, so that they agree.

// sizeClasses are the table sizes a VIP is given, all prime. Fixed classes, rather than exact
// sizing, let a VIP gain and lose backends without moving.
var sizeClasses = [...]uint32{1031, 4099, 16411, 65537}

// SizeClasses returns the table sizes, smallest first.
func SizeClasses() []uint32 { return append([]uint32(nil), sizeClasses[:]...) }

// MaxTotalWeight is the largest sum of one VIP's backend weights the largest table holds.
const MaxTotalWeight = 65536

// TableSize returns the smallest size class for a VIP with this many backends and this sum of
// weights: 100 slots a backend and twice the total weight, for an even spread, capped at the
// largest class.
func TableSize(backends int, totalWeight uint64) uint32 {
	want := max(uint64(backends)*100, totalWeight*2)
	for _, c := range sizeClasses {
		if uint64(c) >= want {
			return c
		}
	}
	return sizeClasses[len(sizeClasses)-1]
}

// FitWeights returns backends such that BuildTable(size, ...) accepts them: unchanged if their
// weights already fit, otherwise with the weights scaled down in proportion. Backends beyond
// size-1 are left out.
func FitWeights(backends []Backend, size int) []Backend {
	if len(backends) >= size {
		backends = backends[:size-1]
	}
	var total uint64
	for _, b := range backends {
		total += uint64(NormalizeWeight(b.Weight))
	}
	if total < uint64(size) {
		return backends
	}
	n := uint64(len(backends))
	spare := uint64(size-1) - n
	out := make([]Backend, len(backends))
	for i, b := range backends {
		b.Weight = 1 + uint32((uint64(NormalizeWeight(b.Weight))-1)*spare/(total-n))
		out[i] = b
	}
	return out
}

// LargestPrime returns the largest prime no greater than n, or 0. A table's size must be prime:
// BuildTable's permutations only reach every slot then.
func LargestPrime(n uint32) uint32 {
	for ; n >= 2; n-- {
		prime := true
		for d := uint32(2); d*d <= n; d++ {
			if n%d == 0 {
				prime = false
				break
			}
		}
		if prime {
			return n
		}
	}
	return 0
}
