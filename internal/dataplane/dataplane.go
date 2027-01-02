// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package dataplane wires config into the loaded BPF maps: VIP/service/
// backend/maglev population, and backend health updates as the health
// checker (or, from v0.2, a Kubernetes reconciler) reports transitions.
// It's also the source of truth the local HTTP API (internal/api) reads
// status from.
//
// v0.1 supported exactly one VIP, applied once at startup. v0.2 supports N
// VIPs — either the full static-YAML set via Apply(), or incrementally via
// UpsertVIP/RemoveVIP (what a live Kubernetes reconciler calls) — sharing
// the same global backend-ID allocator (internal/dataplane/idalloc.go) and
// Maglev-table extent allocator (internal/dataplane/maglevalloc.go), since
// backend_map/backend_health_map/stats_map and maglev_table are flat maps
// with no per-service namespacing of their own.
package dataplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/config"
	"github.com/zyvorai/rivora/internal/loader"
	"github.com/zyvorai/rivora/internal/maglev"
)

// Errors returned by the operator-facing admin calls (SetBackendAdminDraining,
// SetBackendWeight) so the API layer can map them to 404 vs 500.
var (
	ErrBackendNotFound = errors.New("backend not found")
	ErrVIPNotFound     = errors.New("vip not found")
	ErrInvalidWeight   = errors.New("invalid weight")
)

// MaxBackendWeight bounds an operator-supplied weight. BuildTable creates one
// virtual entry per unit of weight, so an unbounded value would let a single
// API call make a Maglev rebuild arbitrarily expensive.
const MaxBackendWeight = 1000

type BackendStatus struct {
	// VIP is the key of the VIP this row is for ("addr:port:proto", the form `rivoractl weight --vip`
	// takes). A backend shared by several VIPs appears once per VIP, with that VIP's weight; its
	// counters are the backend's own, so they repeat.
	VIP     string `json:"vip,omitempty"`
	ID      uint32 `json:"id"`
	Address string `json:"address"`
	Port    uint16 `json:"port"`
	Weight  uint32 `json:"weight"`
	// Healthy is true only for "healthy": a draining or down backend is not
	// taking new flows. State distinguishes the two ("healthy", "draining",
	// "down"), and AdminDraining is set when an operator (rivoractl drain)
	// rather than a Kubernetes EndpointSlice asked for the drain.
	Healthy       bool   `json:"healthy"`
	State         string `json:"state"`
	AdminDraining bool   `json:"adminDraining,omitempty"`
	// Ejected is set while passive outlier detection has taken the backend out.
	Ejected bool   `json:"ejected,omitempty"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// PortLabel is the VIP's port as text: "443", or "30000-30100" for a range.
func (s Status) PortLabel() string {
	if s.VIPPortEnd != 0 {
		return fmt.Sprintf("%d-%d", s.VIPPort, s.VIPPortEnd)
	}
	return fmt.Sprintf("%d", s.VIPPort)
}

type Status struct {
	VIPAddress string `json:"vipAddress"`
	VIPPort    uint16 `json:"vipPort"` // the port, or a port range's first port
	// VIPPortEnd is a port range's last port; 0 for a single-port VIP.
	VIPPortEnd uint16          `json:"vipPortEnd,omitempty"`
	Protocol   string          `json:"protocol"`
	Mode       string          `json:"mode"`
	SourceNAT  bool            `json:"sourceNAT,omitempty"`
	Interface  string          `json:"interface"`
	StartedAt  time.Time       `json:"startedAt"`
	Backends   []BackendStatus `json:"backends"`
	// BGPCommunities are the VIP's own bgpCommunities, read by the BGP speaker.
	BGPCommunities []string `json:"bgpCommunities,omitempty"`
	// BGPPeers are the peers the VIP's route is limited to; empty means every peer.
	BGPPeers []string `json:"bgpPeers,omitempty"`
	Packets  uint64   `json:"packets"`
	Bytes    uint64   `json:"bytes"`
	// Dropped is node-wide (stats_map's global slot), the sum of every VIP's
	// drops, not this VIP's own count — the fields below are this VIP's own.
	Dropped uint64 `json:"dropped"`

	// This VIP's own drops by reason, plus packets that matched the VIP but
	// bypassed the load balancer (drop_stats_map, summed across CPUs). Like the
	// other counters they run from when the BPF maps were pinned.
	DroppedRateLimited uint64 `json:"droppedRateLimited"` // SYNs over the per-source rate limit
	DroppedNoBackend   uint64 `json:"droppedNoBackend"`   // no healthy backend in the probe window
	Unserved           uint64 `json:"unserved"`           // XDP_PASS: VIP matched but couldn't be served
}

// serviceEntry is a node's live state for one VIP.
type serviceEntry struct {
	serviceID uint32
	// vipSpec is the VIP exactly as the last UpsertVIP caller (config or a
	// Kubernetes reconciler) supplied it; vip is what is actually programmed,
	// i.e. vipSpec with weightOverrides applied. Keeping both lets an operator
	// override survive reconciler re-syncs and lets a reset restore the
	// caller's original weight.
	vipSpec         config.VIP
	vip             config.VIP
	weightOverrides map[string]uint32 // "addr:port" -> operator-set weight
	backendIDs      map[string]uint32 // "addr:port" -> backend_id, this VIP's current backend set
	extent          extent            // this VIP's slice of the shared maglev_table
	members         map[uint32]bool   // backend IDs published in service_member_map

	// tableMembers names the backends the table in extent was built over, and table holds the
	// backend IDs written to it. Both are empty when unknown (a new or adopted VIP, or after a
	// failed write), which forces the next build and makes it write every slot.
	tableMembers string
	table        []uint32
}

// backendState is a node's live state for one backend, shared across every
// VIP that currently references it (refCount tracks how many).
type backendState struct {
	address      string
	port         uint16
	isV4         bool // which of backend_map/backend_map6 this ID lives in (v0.3)
	probeHealthy bool // from internal/healthcheck's active TCP probes
	draining     bool // from a Kubernetes reconciler's EndpointSlice terminating state (v0.2+)
	// mac is the backend's MAC as last given by a VIP that names one (DSR). A backend
	// shared with a VIP that names none (full-NAT) must keep it: writing that VIP's empty
	// MAC over it would leave the DSR VIP forwarding to 00:00:00:00:00:00.
	mac    [6]byte
	hasMAC bool
	// adminDraining is an operator's drain (rivoractl drain). Tracked apart
	// from draining so a reconciler clearing its own terminating state can't
	// silently undo an operator's drain, and vice versa.
	adminDraining bool
	// ejected is passive outlier detection's: like a drain, no new flows.
	ejected  bool
	refCount int
}

type Dataplane struct {
	cfg       config.Config
	dp        *loader.Datapath
	startedAt time.Time
	iface     *net.Interface

	mu            sync.Mutex
	services      map[string]*serviceEntry // vipKeyString -> entry
	backendStates map[uint32]*backendState
	serviceAlloc  *idAllocator
	backendAlloc  *idAllocator
	maglevAlloc   *extentAllocator

	// tunnelSrc4/6 are the outer-header sources of the dsr-ipip / dsr-gre modes, resolved at Apply
	// (configured, else the attached interface's own address). nil means none was found.
	tunnelSrc4 net.IP
	tunnelSrc6 net.IP

	// enableSNAT makes the node able to source-NAT (attaches the marking program and installs the
	// netfilter rule). It is idempotent, and nil when this datapath cannot do it.
	enableSNAT func() error

	// unclaimed holds the VIPs adopted from a previous run's pinned maps that no reconciler has
	// programmed since (Kubernetes mode; see PruneUnclaimed). An adopted entry has no spec yet, so
	// it must not be re-upserted from one (SetBackendWeight skips it).
	unclaimed map[string]bool

	// orphans are backends found in the pinned backend maps at start-up that no adopted Maglev
	// table names ("addr:port" -> backend_id): tables hold only the backends that were healthy.
	// Their IDs stay reserved, so a backend that comes back keeps its ID and with it the
	// connections pinned to it. releaseOrphansLocked removes those nothing asks for.
	orphans map[string]uint32

	admin adminStore // drains and weight overrides kept across restarts

	startup StartupSummary

	logger *slog.Logger // nil: nothing is logged
}

// SetLogger sets where the datapath reports VIPs it could only serve in a degraded way. Set
// before Apply.
func (d *Dataplane) SetLogger(logger *slog.Logger) { d.logger = logger }

func (d *Dataplane) warn(msg string, args ...any) {
	if d.logger != nil {
		d.logger.Warn(msg, args...)
	}
}

func New(cfg config.Config, dp *loader.Datapath) *Dataplane {
	return &Dataplane{
		cfg:           cfg,
		dp:            dp,
		startedAt:     time.Now(),
		services:      map[string]*serviceEntry{},
		unclaimed:     map[string]bool{},
		orphans:       map[string]uint32{},
		backendStates: map[uint32]*backendState{},
		serviceAlloc:  newIDAllocator(bpfmaps.MaxVIPs),
		backendAlloc:  newIDAllocator(bpfmaps.MaxBackends),
		maglevAlloc:   newExtentAllocator(bpfmaps.MaglevM),
	}
}

// SetSNATEnabler supplies what a VIP with sourceNAT needs from the host. Set before Apply.
func (d *Dataplane) SetSNATEnabler(enable func() error) { d.enableSNAT = enable }

// checkSNATReady refuses a sourceNAT VIP that could not be honoured, rather than programming it
// without, which would silently leave remote backends' replies bypassing this node.
func (d *Dataplane) checkSNATReady(vip config.VIP) error {
	if !vip.SourceNAT {
		return nil
	}
	if vip.Mode != config.ModeNAT {
		return fmt.Errorf("sourceNAT needs mode nat, not %s", vip.Mode)
	}
	if d.enableSNAT == nil {
		return errors.New("sourceNAT is not available in this datapath")
	}
	if err := d.enableSNAT(); err != nil {
		return fmt.Errorf("enable sourceNAT: %w", err)
	}
	return nil
}

// Apply writes the full static-YAML VIP set into the BPF maps, plus (for
// DSR) the attached interface's own MAC. Internally this is just UpsertVIP
// called once per configured VIP — the same path a Kubernetes reconciler
// uses one VIP at a time.
func (d *Dataplane) Apply(iface *net.Interface) error {
	d.mu.Lock()
	d.iface = iface
	d.mu.Unlock()

	if iface != nil && len(iface.HardwareAddr) == 6 {
		if err := d.writeIfaceMAC(iface); err != nil {
			return err
		}
	}

	if err := d.applyRateLimit(); err != nil {
		return err
	}
	if err := d.applyTunnelConfig(iface); err != nil {
		return err
	}
	if err := d.applyOutlierConfig(); err != nil {
		return err
	}

	// Static-YAML mode: the file is the whole desired VIP set, so recover what
	// a previous run left in the pinned maps and reconcile it against the file
	// (see adopt.go) instead of programming on top of leftovers.
	//
	// Kubernetes mode calls Apply with no VIPs: its reconcilers supply them later, so there is
	// nothing to reconcile against yet. It still adopts, so the leftovers' service IDs, Maglev
	// extents and backend IDs are not handed out again, but it must not remove them: they are
	// most likely still wanted, and tearing them down would drop every connection until the
	// reconcilers caught up. They are left forwarding, marked unclaimed; an UpsertVIP claims one,
	// and PruneUnclaimed removes what nothing claimed once the first reconcile pass is done.
	if len(d.cfg.VIPs) == 0 {
		d.mu.Lock()
		defer d.mu.Unlock()
		sum, err := d.adoptLocked()
		if err != nil {
			return fmt.Errorf("adopt existing datapath state: %w", err)
		}
		for key := range d.services {
			d.unclaimed[key] = true
		}
		d.startup = StartupSummary{AdoptSummary: sum}
		return nil
	}
	d.mu.Lock()
	sum, err := d.adoptLocked()
	d.mu.Unlock()
	if err != nil {
		return fmt.Errorf("adopt existing datapath state: %w", err)
	}
	res, err := d.ReloadVIPs(d.cfg.VIPs)
	d.mu.Lock()
	d.releaseOrphansLocked()
	d.startup = StartupSummary{AdoptSummary: sum, ReloadResult: res}
	d.mu.Unlock()
	return err
}

// StartupSummary is what Apply found already programmed and what it did about
// it: Adopted VIPs recovered from the pinned maps, Dropped entries it couldn't
// trust, and the add/update/remove/unchanged split of reconciling them against
// the config (Removed are VIPs left over from a previous config).
type StartupSummary struct {
	AdoptSummary
	ReloadResult
}

// Startup returns the summary of the last Apply. Zero in Kubernetes mode.
func (d *Dataplane) Startup() StartupSummary {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.startup
}

func (d *Dataplane) writeIfaceMAC(iface *net.Interface) error {
	var mac [6]byte
	copy(mac[:], iface.HardwareAddr)
	ifidx := uint32(iface.Index)
	if err := d.dp.Maps[bpfmaps.MapIfaceMAC].Update(&ifidx, &mac, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update iface_mac_map: %w", err)
	}
	return nil
}

// applyRateLimit writes rl_config_map[0] from d.cfg.RateLimit. Runs
// unconditionally (both the static-YAML and Kubernetes-mode startup
// paths call Apply()) — a zero-value RateLimit (Enabled: false, the
// default) writes an all-zero, disabled entry, matching the "opt-in,
// zero-cost-when-off" contract rate_limit_exceeded() in bpf/xdp_ingress.c
// documents (it returns immediately on !enabled, before ever touching
// rl_buckets_map).
//
// rate_limit_exceeded() runs once per CPU independently (rl_buckets_map
// is BPF_MAP_TYPE_LRU_PERCPU_HASH, avoiding cross-CPU lock/atomic
// contention exactly where a real flood would create the most of it) —
// so the *effective* global rate is roughly configured-rate times
// however many CPUs end up processing a given source's traffic. Dividing
// by runtime.NumCPU() here is a best-effort approximation of that CPU
// count (XDP's actual RX-queue-to-CPU spread isn't introspected), so the
// value in rivorad's config means what it says despite per-CPU
// enforcement underneath.
func (d *Dataplane) applyRateLimit() error {
	rl := bpfmaps.RLConfig{}
	if d.cfg.RateLimit.Enabled {
		rl = scaleRateLimit(d.cfg.RateLimit.PerSourcePacketsPerSecond, d.cfg.RateLimit.Burst)
	}
	var zero uint32
	if err := d.dp.Maps[bpfmaps.MapRateLimitConfig].Update(&zero, &rl, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update rl_config_map: %w", err)
	}
	return nil
}

// applyTunnelConfig resolves the outer-header source of the tunnel modes for each family
// (configured, else the attached interface's own address) and writes tunnel_config_map. Finding
// none is not an error here: only a tunnel VIP needs one, and upsertVIPLocked says so then.
func (d *Dataplane) applyTunnelConfig(iface *net.Interface) error {
	var src4, src6 net.IP
	if d.cfg.TunnelSource != "" {
		src4 = net.ParseIP(d.cfg.TunnelSource).To4()
	}
	if d.cfg.TunnelSource6 != "" {
		src6 = net.ParseIP(d.cfg.TunnelSource6)
	}
	if iface != nil && (src4 == nil || src6 == nil) {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipn.IP.To4(); v4 != nil {
				if src4 == nil {
					src4 = v4
				}
			} else if src6 == nil && ipn.IP.IsGlobalUnicast() {
				src6 = ipn.IP
			}
		}
	}
	d.mu.Lock()
	d.tunnelSrc4, d.tunnelSrc6 = src4, src6
	d.mu.Unlock()

	m := d.dp.Maps[bpfmaps.MapTunnelConfig]
	if m == nil {
		return nil // an object built before tunnel modes existed; a tunnel VIP fails in upsertVIPLocked
	}
	var tc bpfmaps.TunnelConfig
	if src4 != nil {
		tc.Src4 = ip4ToBE32(src4)
	}
	if src6 != nil {
		tc.Src6 = ip6To16(src6)
	}
	var zero uint32
	if err := m.Update(&zero, &tc, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update tunnel_config_map: %w", err)
	}
	return nil
}

// TunnelSources returns the outer-header source addresses in use for the tunnel modes
// (IPv4, IPv6); nil means none was configured or found.
func (d *Dataplane) TunnelSources() (v4, v6 net.IP) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tunnelSrc4, d.tunnelSrc6
}

// checkTunnelReady says why a tunnel-mode VIP cannot be programmed, or nil.
func (d *Dataplane) checkTunnelReady(vip config.VIP) error {
	if !vip.Mode.IsTunnel() {
		return nil
	}
	if d.dp.Maps[bpfmaps.MapTunnelConfig] == nil {
		return fmt.Errorf("mode %s: this datapath object has no tunnel support; rebuild the BPF objects", vip.Mode)
	}
	ip := net.ParseIP(vip.Address)
	if ip != nil && ip.To4() != nil {
		if d.tunnelSrc4 == nil {
			return fmt.Errorf("mode %s: no IPv4 tunnel source: set tunnelSource, or give %s an IPv4 address", vip.Mode, d.cfg.Interface)
		}
	} else if d.tunnelSrc6 == nil {
		return fmt.Errorf("mode %s: no IPv6 tunnel source: set tunnelSource6, or give %s a global IPv6 address", vip.Mode, d.cfg.Interface)
	}
	return nil
}

// scaleRateLimit turns a configured per-source rate and burst into what the BPF
// program enforces. Each CPU keeps its own bucket, so both are divided by the CPU
// count (see applyRateLimit), with a floor of 1 so a small limit still admits
// something.
func scaleRateLimit(pps, burst uint64) bpfmaps.RLConfig {
	cpus := uint64(runtime.NumCPU())
	if cpus == 0 {
		cpus = 1
	}
	rate, b := pps/cpus, burst/cpus
	if rate == 0 {
		rate = 1
	}
	if b == 0 {
		b = 1
	}
	return bpfmaps.RLConfig{RatePerSec: rate, Burst: b, Enabled: 1}
}

// applyServiceRateLimitLocked writes (or, for the zero value, clears) service id's
// own SYN limit. A datapath object built before per-service limits existed has no
// svc_rl_config_map: a VIP that asks for one then fails loudly rather than being
// quietly left unlimited.
func (d *Dataplane) applyServiceRateLimitLocked(id uint32, rl config.VIPRateLimit) error {
	m := d.dp.Maps[bpfmaps.MapServiceRateLimit]
	if m == nil {
		if rl.Set() {
			return fmt.Errorf("this datapath object has no per-VIP rate limit support; rebuild the BPF objects")
		}
		return nil
	}
	val := bpfmaps.RLConfig{}
	if rl.Set() {
		val = scaleRateLimit(rl.PerSourcePacketsPerSecond, rl.Burst)
	}
	if err := m.Update(&id, &val, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update svc_rl_config_map[%d]: %w", id, err)
	}
	return nil
}

// UpsertVIP creates or updates one VIP's state: service_config_map,
// backend_map/backend_health_map for its backends, and its slice of
// maglev_table. Safe to call repeatedly — only touches the maglev table
// when the backend set, a weight, or which backends are healthy changed,
// and only reallocates its maglev extent when the backend count outgrows
// its current size class; an in-place rebuild otherwise.
func (d *Dataplane) UpsertVIP(vip config.VIP) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.upsertVIPLocked(vip)
}

func (d *Dataplane) upsertVIPLocked(spec config.VIP) error {
	key := vipKeyString(spec)
	if err := d.checkTunnelReady(spec); err != nil {
		return fmt.Errorf("vip %s: %w", key, err)
	}
	if err := d.checkSNATReady(spec); err != nil {
		return fmt.Errorf("vip %s: %w", key, err)
	}
	entry, existed := d.services[key]
	if !existed {
		id, err := d.serviceAlloc.Alloc(key)
		if err != nil {
			return fmt.Errorf("vip %s: %w", key, err)
		}
		entry = &serviceEntry{serviceID: id, backendIDs: map[string]uint32{}}
		d.services[key] = entry
		// drop_stats_map is pinned and outlives VIPs, so a freed ID may still
		// carry the previous VIP's counts; a new VIP starts from zero.
		d.resetDropStatsLocked(id)
	}

	d.restoreWeightsLocked(key, entry)
	vip := entry.applyWeightOverrides(spec)
	desired := make(map[string]config.Backend, len(vip.Backends))
	for _, b := range vip.Backends {
		desired[backendName(b)] = b
	}

	backendSetChanged := false
	for name, id := range entry.backendIDs {
		if _, keep := desired[name]; keep {
			continue
		}
		d.removeMemberLocked(entry, id) // before the ID can be reused
		d.releaseBackendLocked(name, id)
		delete(entry.backendIDs, name)
		backendSetChanged = true
	}
	// A backend that cannot be added must not stop the update: the ones removed above still have
	// to leave the table.
	var errs []error
	for name, b := range desired {
		if id, already := entry.backendIDs[name]; already {
			if err := d.writeBackendInfoLocked(id, b); err != nil {
				errs = append(errs, fmt.Errorf("vip %s: %w", key, err))
			}
			continue
		}
		id, err := d.acquireBackendLocked(name, b)
		if err != nil {
			errs = append(errs, fmt.Errorf("vip %s: %w", key, err))
			continue
		}
		entry.backendIDs[name] = id
		backendSetChanged = true
	}

	// Before the table names them: a new backend's connections are checked against this.
	if err := d.syncMembersLocked(entry); err != nil {
		return fmt.Errorf("vip %s: %w", key, err)
	}

	d.restoreEjectedLocked(entry)

	oldWeights := make(map[string]uint32, len(entry.vip.Backends))
	for _, b := range entry.vip.Backends {
		oldWeights[backendName(b)] = maglev.NormalizeWeight(b.Weight)
	}
	weightsChanged := false
	for name, b := range desired {
		if oldWeights[name] != maglev.NormalizeWeight(b.Weight) {
			weightsChanged = true
			break
		}
	}

	if backendSetChanged || weightsChanged || !existed || entry.tableMembers != d.tableMembersKeyLocked(entry) ||
		entry.extent.size < maglevSizeLocked(entry, desired) {
		if err := d.rebuildMaglevLocked(entry, desired, true); err != nil {
			if !existed {
				d.discardNewLocked(key, entry)
			}
			return fmt.Errorf("vip %s: %w", key, err)
		}
	}

	mode := uint8(bpfmaps.ModeDSR)
	switch vip.Mode {
	case config.ModeNAT:
		mode = bpfmaps.ModeNAT
	case config.ModeDSRIPIP:
		mode = bpfmaps.ModeTunnelIPIP
	case config.ModeDSRGRE:
		mode = bpfmaps.ModeTunnelGRE
	}
	sc := bpfmaps.ServiceConfig{
		BackendCount: uint32(len(entry.backendIDs)),
		MaglevOffset: entry.extent.offset,
		MaglevSize:   entry.extent.size,
		Mode:         mode,
		Affinity:     affinityByte(vip.SessionAffinity),
	}
	if vip.IsRange() {
		sc.Flags |= bpfmaps.SvcRange
	}
	if d.dp.Maps[bpfmaps.MapServiceMember] != nil {
		sc.Flags |= bpfmaps.SvcMembers
	}
	if vip.SourceNAT {
		sc.Flags |= bpfmaps.SvcSNAT
	}
	if err := d.dp.Maps[bpfmaps.MapServiceConfig].Update(&entry.serviceID, &sc, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update service_config_map: %w", err)
	}
	if err := d.applyServiceRateLimitLocked(entry.serviceID, vip.RateLimit); err != nil {
		return fmt.Errorf("vip %s: %w", key, err)
	}
	if err := d.applyAffinityTimeoutLocked(entry.serviceID, vip.AffinityTimeout, slices.Collect(maps.Values(entry.backendIDs))); err != nil {
		return fmt.Errorf("vip %s: %w", key, err)
	}

	if err := d.vipMapWrite(vip, entry.serviceID); err != nil {
		return fmt.Errorf("vip %s: %w", key, err)
	}

	entry.vip = vip
	if len(errs) > 0 {
		delete(d.unclaimed, key)
		return errors.Join(errs...) // the spec is not recorded, so a reload tries again
	}
	entry.vipSpec = spec
	delete(d.unclaimed, key)
	d.claimedAdminStateLocked(key, entry)
	return nil
}

// discardNewLocked undoes a new VIP that could not be given a table. It was never in vip_map.
func (d *Dataplane) discardNewLocked(key string, entry *serviceEntry) {
	for name, id := range entry.backendIDs {
		d.removeMemberLocked(entry, id) // before the ID can be reused
		d.releaseBackendLocked(name, id)
	}
	d.serviceAlloc.Release(key)
	delete(d.services, key)
}

// PruneUnclaimed removes every VIP adopted at start-up that no UpsertVIP has claimed since, and
// returns their keys. Call it once every reconciler has finished its first full pass: at that
// point a leftover nothing claimed belongs to a Service or Gateway that no longer exists (or no
// longer wants it), and it would otherwise stay programmed for good, since the reconcilers never
// heard of it and so never remove it. Calling it earlier would tear down VIPs still wanted.
func (d *Dataplane) PruneUnclaimed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	keys := make([]string, 0, len(d.unclaimed))
	for k := range d.unclaimed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_ = d.removeVIPLocked(k) // never fails: it deletes best-effort
	}
	d.releaseOrphansLocked()
	return keys
}

// Unclaimed returns how many adopted VIPs are still waiting to be claimed or pruned.
func (d *Dataplane) Unclaimed() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.unclaimed)
}

// applyWeightOverrides returns spec with each operator-overridden backend's
// weight replaced. Overrides for backends spec no longer contains are dropped,
// so a backend that leaves and later rejoins starts from its configured
// weight rather than a stale override. spec's own Backends slice is never
// mutated (it belongs to the caller).
func (e *serviceEntry) applyWeightOverrides(spec config.VIP) config.VIP {
	if len(e.weightOverrides) == 0 {
		return spec
	}
	present := make(map[string]bool, len(spec.Backends))
	out := spec
	out.Backends = make([]config.Backend, len(spec.Backends))
	for i, b := range spec.Backends {
		name := backendName(b)
		present[name] = true
		if w, ok := e.weightOverrides[name]; ok {
			b.Weight = w
		}
		out.Backends[i] = b
	}
	for name := range e.weightOverrides {
		if !present[name] {
			delete(e.weightOverrides, name)
		}
	}
	return out
}

// ReloadResult summarises what ReloadVIPs changed.
type ReloadResult struct {
	Added     int `json:"added"`
	Updated   int `json:"updated"`
	Removed   int `json:"removed"`
	Unchanged int `json:"unchanged"`
}

// reloadPlan is what ReloadVIPs will do, computed without touching any map.
type reloadPlan struct {
	upserts   []config.VIP // new or changed, in desired order
	removes   []string     // vip keys no longer wanted, sorted
	added     int
	updated   int
	unchanged int
}

// planReload diffs the VIP specs currently programmed (current: key -> spec as
// last supplied by the caller, i.e. without operator weight overrides) against
// the desired set. A VIP whose spec is deep-equal is left alone entirely, so a
// reload of an unchanged file rewrites no BPF map. If desired lists the same
// key twice the later entry wins, matching how map writes would resolve it.
func planReload(current map[string]config.VIP, desired []config.VIP) reloadPlan {
	var plan reloadPlan
	want := make(map[string]config.VIP, len(desired))
	order := make([]string, 0, len(desired))
	for _, v := range desired {
		k := vipKeyString(v)
		if _, dup := want[k]; !dup {
			order = append(order, k)
		}
		want[k] = v
	}
	for _, k := range order {
		v := want[k]
		cur, exists := current[k]
		switch {
		case !exists:
			plan.added++
			plan.upserts = append(plan.upserts, v)
		case !reflect.DeepEqual(cur, v):
			plan.updated++
			plan.upserts = append(plan.upserts, v)
		default:
			plan.unchanged++
		}
	}
	for k := range current {
		if _, keep := want[k]; !keep {
			plan.removes = append(plan.removes, k)
		}
	}
	sort.Strings(plan.removes)
	return plan
}

// ReloadVIPs makes the programmed VIP set equal desired: it removes VIPs that
// are gone, then adds or updates the rest (removals first, so their backend IDs
// and Maglev extents are free for the additions). It is only meaningful for
// static-YAML mode, where the config file is the sole source of VIPs — with
// -kubernetes the reconcilers own the set and would be undone by this.
//
// It is best-effort per VIP: one VIP failing (say the Maglev table is full)
// does not stop the others, and the joined error names each failure. A VIP whose
// update fails can be left partially updated, but its recorded spec is not
// advanced, so the next reload sees it as changed and retries it. Operator
// weight overrides and drains survive, because UpsertVIP re-applies them.
func (d *Dataplane) ReloadVIPs(desired []config.VIP) (ReloadResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	current := make(map[string]config.VIP, len(d.services))
	for k, e := range d.services {
		current[k] = e.vipSpec
	}
	plan := planReload(current, desired)

	var errs []error
	res := ReloadResult{Unchanged: plan.unchanged}
	for _, k := range plan.removes {
		if err := d.removeVIPLocked(k); err != nil {
			errs = append(errs, fmt.Errorf("remove vip %s: %w", k, err))
			continue
		}
		res.Removed++
	}
	for _, v := range plan.upserts {
		if err := d.upsertVIPLocked(v); err != nil {
			errs = append(errs, err)
			continue
		}
		if _, existed := current[vipKeyString(v)]; existed {
			res.Updated++
		} else {
			res.Added++
		}
	}
	return res, errors.Join(errs...)
}

// tableMembersLocked returns, sorted, the backends entry's Maglev table is built over: those
// taking new flows (healthy and not draining). pick_backend() in the datapath only probes a few
// slots past the hashed one, so a table that still named unavailable backends would drop the flows
// whose whole probe window fell on them. With none available the table keeps every backend, and
// the health check in the datapath drops the flows.
func (d *Dataplane) tableMembersLocked(entry *serviceEntry) []string {
	all := make([]string, 0, len(entry.backendIDs))
	var eligible []string
	for name, id := range entry.backendIDs {
		all = append(all, name)
		if st := d.backendStates[id]; st != nil && st.health() == bpfmaps.HealthHealthy {
			eligible = append(eligible, name)
		}
	}
	if len(eligible) == 0 {
		eligible = all
	}
	sort.Strings(eligible) // deterministic BuildTable input across reconciles
	return eligible
}

func (d *Dataplane) tableMembersKeyLocked(entry *serviceEntry) string {
	return strings.Join(d.tableMembersLocked(entry), ",")
}

// maglevSizeLocked is the extent size class entry needs. It counts every backend, healthy or not,
// so a health change never moves a VIP to another extent.
func maglevSizeLocked(entry *serviceEntry, desired map[string]config.Backend) uint32 {
	var totalWeight uint64
	for name := range entry.backendIDs {
		totalWeight += uint64(maglev.NormalizeWeight(desired[name].Weight))
	}
	return maglevClassForWeight(len(entry.backendIDs), totalWeight)
}

// refreshTablesLocked rebuilds the table of every VIP listing backendID whose set of available
// backends changed. Rebuilding moves few flows beyond those of the backend that changed (Maglev),
// and established connections are pinned by the datapath's affinity map regardless.
func (d *Dataplane) refreshTablesLocked(backendID uint32) error {
	var errs []error
	for key, entry := range d.services {
		// An adopted VIP has no spec (so no weights) until a reconciler claims it; that upsert
		// rebuilds its table.
		if d.unclaimed[key] || !slices.Contains(slices.Collect(maps.Values(entry.backendIDs)), backendID) {
			continue
		}
		if entry.tableMembers == d.tableMembersKeyLocked(entry) {
			continue
		}
		if entry.extent.size == 0 {
			continue
		}
		// In place: only UpsertVIP moves a table, since it also points service_config at it.
		if err := d.rebuildMaglevLocked(entry, desiredBackends(entry.vip), false); err != nil {
			errs = append(errs, fmt.Errorf("vip %s: %w", key, err))
		}
	}
	return errors.Join(errs...)
}

// desiredBackends indexes vip's backends by name.
func desiredBackends(vip config.VIP) map[string]config.Backend {
	desired := make(map[string]config.Backend, len(vip.Backends))
	for _, b := range vip.Backends {
		desired[backendName(b)] = b
	}
	return desired
}

// rebuildMaglevLocked rebuilds entry's slice of maglev_table for its available backends and
// their weights. With mayMove, a VIP that has outgrown its extent gets a new one (see
// placeTableLocked): the table is written there first and the old extent freed only after, so a
// lookup sees either the old (offset, table) pair or the new one. The caller then has to point
// service_config at it. desired is this call's freshly-computed "addr:port" -> config.Backend
// map: weight is read from it rather than from any shared state, since the same backend can
// carry a different weight in a different VIP's table.
func (d *Dataplane) rebuildMaglevLocked(entry *serviceEntry, desired map[string]config.Backend, mayMove bool) error {
	if len(entry.backendIDs) == 0 {
		entry.table, entry.tableMembers = nil, "" // backend_count 0: nothing reads the table
		return nil
	}
	want := maglevSizeLocked(entry, desired)
	target, moved := entry.extent, false
	if mayMove {
		var err error
		if target, moved, err = d.placeTableLocked(entry, len(entry.backendIDs), want); err != nil {
			return err
		}
		if target.size < want {
			d.warn("the maglev table is full: this VIP has a smaller slice than it needs, so its flows are spread less evenly",
				"vip", vipKeyString(entry.vip), "slots", target.size, "wanted", want)
		}
	}
	if err := d.writeTableLocked(entry, target, moved, desired); err != nil {
		if moved {
			d.maglevAlloc.Free(target)
		}
		return err
	}
	return nil
}

// writeTableLocked builds entry's table over target and records it. fresh says target holds
// nothing this VIP wrote. On success an extent entry moved out of is freed.
func (d *Dataplane) writeTableLocked(entry *serviceEntry, target extent, fresh bool, desired map[string]config.Backend) error {
	names := d.tableMembersLocked(entry)
	members := strings.Join(names, ",")

	backends := make([]maglev.Backend, len(names))
	for i, name := range names {
		backends[i] = maglev.Backend{Name: name, Weight: desired[name].Weight}
	}
	table, err := maglev.BuildTable(int(target.size), maglev.FitWeights(backends, int(target.size)))
	if err != nil {
		return fmt.Errorf("build maglev table: %w", err)
	}

	// Only the slots that differ from what this VIP last wrote need a syscall.
	previous := entry.table
	if fresh || len(previous) != len(table) {
		previous = nil
	}
	written := make([]uint32, len(table))
	maglevMap := d.dp.Maps[bpfmaps.MapMaglevTable]
	for slot, nameIdx := range table {
		globalSlot := target.offset + uint32(slot)
		bid := entry.backendIDs[names[nameIdx]]
		written[slot] = bid
		if previous != nil && previous[slot] == bid {
			continue
		}
		if err := maglevMap.Update(&globalSlot, &bid, ebpf.UpdateAny); err != nil {
			entry.table, entry.tableMembers = nil, ""
			return fmt.Errorf("update maglev_table[%d]: %w", globalSlot, err)
		}
	}

	old := entry.extent
	entry.extent = target
	entry.table, entry.tableMembers = written, members
	if fresh && old.size > 0 && old.offset != target.offset {
		d.maglevAlloc.Free(old)
	}
	return nil
}

// acquireBackendLocked assigns (or reuses, if another VIP already
// references this addr:port) a backend_id, initializing its shared health
// state on first sight.
func (d *Dataplane) acquireBackendLocked(name string, b config.Backend) (uint32, error) {
	id, err := d.backendAlloc.Alloc(name)
	if err != nil {
		return 0, err
	}
	delete(d.orphans, name)
	st, exists := d.backendStates[id]
	if !exists {
		ip := net.ParseIP(b.Address)
		st = &backendState{address: b.Address, port: b.Port, isV4: ip != nil && ip.To4() != nil, probeHealthy: true}
		st.adminDraining = d.admin.pendingDrains[name]
		d.backendStates[id] = st
	}
	st.refCount++

	err = d.writeBackendInfoLocked(id, b)
	if err == nil {
		err = d.writeHealthLocked(id)
	}
	if err != nil {
		d.releaseBackendLocked(name, id)
		return 0, err
	}
	return id, nil
}

// writeBackendInfoLocked writes id's backend_map (or, for an IPv6
// backend, backend_map6) entry — address-family selection driven by b's
// own address, the same way vipMapWrite/vipMapDelete drive it from the
// VIP's address. Config.Validate() already rejects a backend whose family
// doesn't match its VIP's, so a given backend_id is written to exactly
// one of the two maps for its whole lifetime.
func (d *Dataplane) writeBackendInfoLocked(id uint32, b config.Backend) error {
	ip := net.ParseIP(b.Address)
	if ip == nil {
		return fmt.Errorf("backend %s: invalid address", b.Address)
	}
	var mac [6]byte
	st := d.backendStates[id]
	if b.MAC != "" {
		hw, err := net.ParseMAC(b.MAC)
		if err != nil {
			return fmt.Errorf("backend %s: %w", b.Address, err)
		}
		copy(mac[:], hw)
		if st != nil {
			st.mac, st.hasMAC = mac, true
		}
	} else if st != nil && st.hasMAC {
		mac = st.mac
	}
	if ip4 := ip.To4(); ip4 != nil {
		bi := bpfmaps.BackendInfo{Addr: ip4ToBE32(ip4), Port: htons(b.Port), Mac: mac}
		if err := d.dp.Maps[bpfmaps.MapBackend].Update(&id, &bi, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update backend_map[%d]: %w", id, err)
		}
		return nil
	}
	bi6 := bpfmaps.BackendInfo6{Addr: ip6To16(ip), Port: htons(b.Port), Mac: mac}
	if err := d.dp.Maps[bpfmaps.MapBackend6].Update(&id, &bi6, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update backend_map6[%d]: %w", id, err)
	}
	return nil
}

// releaseBackendLocked drops one VIP's reference to a backend; the
// backend_map(6)/backend_health_map entries and its ID are only actually
// freed once no VIP references it anymore (refCount reaches 0) — e.g. a
// backend shared by two VIPs, or one still draining in another VIP.
func (d *Dataplane) releaseBackendLocked(name string, id uint32) {
	st := d.backendStates[id]
	if st == nil {
		return
	}
	st.refCount--
	if st.refCount > 0 {
		return
	}
	delete(d.backendStates, id)
	if st.isV4 {
		_ = d.dp.Maps[bpfmaps.MapBackend].Delete(&id)
	} else {
		_ = d.dp.Maps[bpfmaps.MapBackend6].Delete(&id)
	}
	down := uint8(bpfmaps.HealthDown)
	_ = d.dp.Maps[bpfmaps.MapBackendHealth].Update(&id, &down, ebpf.UpdateAny) // ARRAY map: zero, can't delete
	d.backendAlloc.Release(name)
}

func (d *Dataplane) writeHealthLocked(id uint32) error {
	st := d.backendStates[id]
	if st == nil {
		return nil
	}
	v := st.health()
	return d.dp.Maps[bpfmaps.MapBackendHealth].Update(&id, &v, ebpf.UpdateAny)
}

// health is the backend_health_map value for st. A failed probe wins over draining.
func (st *backendState) health() uint8 {
	switch {
	case !st.probeHealthy:
		return bpfmaps.HealthDown
	case st.draining || st.adminDraining || st.ejected:
		return bpfmaps.HealthDraining
	}
	return bpfmaps.HealthHealthy
}

// applyHealthLocked publishes a health or drain change: first the health map, which takes effect
// at once, then the tables of the VIPs that list the backend.
func (d *Dataplane) applyHealthLocked(id uint32) error {
	if err := d.writeHealthLocked(id); err != nil {
		return err
	}
	for _, entry := range d.services {
		if slices.Contains(slices.Collect(maps.Values(entry.backendIDs)), id) {
			d.restoreEjectedLocked(entry)
		}
	}
	return d.refreshTablesLocked(id)
}

// RemoveVIP tears down a VIP entirely: vip_map entry, service_config_map
// slot (zeroed — it's an ARRAY map, entries can't be deleted), its maglev
// extent freed back to the allocator, and each of its backends released
// (see releaseBackendLocked — only actually removed once unreferenced by
// every VIP). key is the same "addr:port:proto" form UpsertVIP derives
// from a config.VIP internally.
func (d *Dataplane) RemoveVIP(key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.removeVIPLocked(key)
}

func (d *Dataplane) removeVIPLocked(key string) error {
	entry, ok := d.services[key]
	if !ok {
		return nil
	}

	for name, id := range entry.backendIDs {
		d.releaseBackendLocked(name, id)
	}
	for id := range entry.members {
		d.removeMemberLocked(entry, id)
	}

	delete(d.unclaimed, key)
	delete(d.admin.pendingWeights, key)
	_ = d.vipMapDelete(entry.vip)
	var zero bpfmaps.ServiceConfig
	_ = d.dp.Maps[bpfmaps.MapServiceConfig].Update(&entry.serviceID, &zero, ebpf.UpdateAny)
	_ = d.applyServiceRateLimitLocked(entry.serviceID, config.VIPRateLimit{}) // a freed ID must not keep the last VIP's limit
	d.resetDropStatsLocked(entry.serviceID)
	_ = d.applyAffinityTimeoutLocked(entry.serviceID, 0, nil)

	if entry.extent.size > 0 {
		d.maglevAlloc.Free(entry.extent)
	}
	d.serviceAlloc.Release(key)
	delete(d.services, key)
	d.saveAdminStateLocked()
	return nil
}

// SetBackendHealth is internal/healthcheck's OnChange callback: records the
// active-probe result for backendID and recomputes its 3-state
// backend_health_map value. A failed probe always wins over "draining" —
// never route to something that isn't actually answering.
func (d *Dataplane) SetBackendHealth(backendID uint32, healthy bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.backendStates[backendID]
	if st == nil {
		return nil // stale callback for an already-removed backend
	}
	st.probeHealthy = healthy
	return d.applyHealthLocked(backendID)
}

// SetBackendDraining is a Kubernetes reconciler's hook (v0.2+) for
// EndpointSlice terminating state: excludes backendID from *new* Maglev
// selection while leaving its already-established connections flowing.
func (d *Dataplane) SetBackendDraining(backendID uint32, draining bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.backendStates[backendID]
	if st == nil {
		return nil
	}
	st.draining = draining
	return d.applyHealthLocked(backendID)
}

// SetBackendDrainingByKey is internal/controller's EndpointSlice-driven
// hook: it resolves backendKey (BackendKey(b)) within vipKey's current
// backend set to a backend_id and applies the same draining transition as
// SetBackendDraining. A miss (VIP or backend not currently owned by this
// node — an event arriving after the corresponding RemoveVIP/backend
// removal already processed) is a silent no-op, not an error: reconcile
// order between Service and EndpointSlice events isn't guaranteed.
func (d *Dataplane) SetBackendDrainingByKey(vipKey, backendKey string, draining bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	entry, ok := d.services[vipKey]
	if !ok {
		return nil
	}
	id, ok := entry.backendIDs[backendKey]
	if !ok {
		return nil
	}
	st := d.backendStates[id]
	if st == nil {
		return nil
	}
	st.draining = draining
	return d.applyHealthLocked(id)
}

// SetBackendAdminDraining is the operator's drain (rivoractl drain/undrain):
// backendID stops receiving *new* flows while established ones keep flowing,
// exactly like a Kubernetes-driven drain but tracked independently of it (see
// backendState.adminDraining). A failed active probe still wins over draining.
// Returns ErrBackendNotFound if no VIP currently references backendID.
func (d *Dataplane) SetBackendAdminDraining(backendID uint32, draining bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.backendStates[backendID]
	if st == nil {
		return fmt.Errorf("backend %d: %w", backendID, ErrBackendNotFound)
	}
	st.adminDraining = draining
	if !draining {
		for _, entry := range d.services {
			for name, id := range entry.backendIDs {
				if id == backendID {
					delete(d.admin.pendingDrains, name)
				}
			}
		}
	}
	d.saveAdminStateLocked()
	return d.applyHealthLocked(backendID)
}

// SetBackendWeight overrides backendID's Maglev weight and rebuilds the
// affected VIP tables, returning how many VIPs were changed. vipKey scopes the
// change to one VIP ("addr:port:proto", as VIPKey builds it); empty applies it
// to every VIP that references the backend. weight 0 clears the override so the
// configured (or reconciler-supplied) weight applies again. The override
// survives UpsertVIP re-syncs until cleared or the backend leaves the VIP.
func (d *Dataplane) SetBackendWeight(backendID uint32, vipKey string, weight uint32) (int, error) {
	if weight > MaxBackendWeight {
		return 0, fmt.Errorf("weight %d exceeds maximum %d: %w", weight, MaxBackendWeight, ErrInvalidWeight)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if vipKey != "" {
		if _, ok := d.services[vipKey]; !ok {
			return 0, fmt.Errorf("vip %q: %w", vipKey, ErrVIPNotFound)
		}
	}

	// Collect targets first so a mid-loop rebuild error can't leave us
	// iterating a map we're mutating.
	type target struct {
		entry *serviceEntry
		name  string
	}
	var targets []target
	waiting := ""
	for key, entry := range d.services {
		if vipKey != "" && key != vipKey {
			continue
		}
		if d.unclaimed[key] {
			// Adopted at start-up and not yet reconciled: there is no spec to rebuild from.
			waiting = key
			continue
		}
		if entry.vipSpec.Address == "" {
			continue // its last update failed part-way; there is no spec to rebuild from
		}
		for name, id := range entry.backendIDs {
			if id == backendID {
				targets = append(targets, target{entry, name})
			}
		}
	}
	if len(targets) == 0 && waiting != "" {
		return 0, fmt.Errorf("vip %q was recovered at start-up and is not reconciled yet, try again shortly: %w", waiting, ErrVIPNotFound)
	}
	if len(targets) == 0 {
		return 0, fmt.Errorf("backend %d: %w", backendID, ErrBackendNotFound)
	}

	for _, t := range targets {
		if weight == 0 {
			delete(t.entry.weightOverrides, t.name)
		} else {
			if t.entry.weightOverrides == nil {
				t.entry.weightOverrides = map[string]uint32{}
			}
			t.entry.weightOverrides[t.name] = weight
		}
		if err := d.upsertVIPLocked(t.entry.vipSpec); err != nil {
			return 0, err
		}
	}
	return len(targets), nil
}

// Targets returns every backend across every VIP this node owns, deduped
// by ID (a backend shared by two VIPs is probed once, not twice) — the
// health checker's target set.
func (d *Dataplane) Targets() []struct {
	ID      uint32
	Address string
	Port    uint16
	Probe   config.ProbeSpec
} {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]struct {
		ID      uint32
		Address string
		Port    uint16
		Probe   config.ProbeSpec
	}, 0, len(d.backendStates))
	udpOnly := d.udpOnlyBackendsLocked()
	configured := d.configuredProbesLocked()
	for id, st := range d.backendStates {
		probe := configured[id]
		// With nothing configured, a backend that only UDP VIPs list is probed over
		// UDP: a TCP connect to a UDP port fails and would mark it down. One that a
		// TCP VIP lists too (DNS) keeps the TCP connect.
		if probe.Type == "" && probe.Port == 0 && udpOnly[id] {
			probe.Type = config.ProbeUDP
		}
		out = append(out, struct {
			ID      uint32
			Address string
			Port    uint16
			Probe   config.ProbeSpec
		}{ID: id, Address: st.address, Port: st.port, Probe: probe})
	}
	return out
}

// configuredProbesLocked returns each backend's healthCheck. A backend is probed once however
// many VIPs list it, so a VIP that sets none must not decide: otherwise a Service without a
// ServicePolicy would override the probe of one that has it. Where several set one (config
// validation keeps a static file's the same; two policies can differ), the VIP that sorts
// first wins, so the choice does not move between calls.
func (d *Dataplane) configuredProbesLocked() map[uint32]config.ProbeSpec {
	probes := map[uint32]config.ProbeSpec{}
	for _, key := range slices.Sorted(maps.Keys(d.services)) {
		entry := d.services[key]
		if entry.vip.HealthCheck == (config.ProbeSpec{}) {
			continue
		}
		for _, id := range entry.backendIDs {
			if _, taken := probes[id]; !taken {
				probes[id] = entry.vip.HealthCheck
			}
		}
	}
	return probes
}

// udpOnlyBackendsLocked returns the backends that at least one UDP VIP, and no
// TCP VIP, lists.
func (d *Dataplane) udpOnlyBackendsLocked() map[uint32]bool {
	udp := map[uint32]bool{}
	tcp := map[uint32]bool{}
	for _, entry := range d.services {
		set := tcp
		if entry.vip.Protocol == config.ProtoUDP {
			set = udp
		}
		for _, id := range entry.backendIDs {
			set[id] = true
		}
	}
	for id := range tcp {
		delete(udp, id)
	}
	return udp
}

// Statuses returns one Status per VIP this node owns, sorted by
// address:port for stable output.
func (d *Dataplane) Statuses() ([]Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	healthMap := d.dp.Maps[bpfmaps.MapBackendHealth]
	statsMap := d.dp.Maps[bpfmaps.MapStats]
	dropMap := d.dp.Maps[bpfmaps.MapDropStats] // nil for an object built before per-reason drops existed

	var globalDropped uint64
	if s, err := sumStats(statsMap, bpfmaps.StatsGlobalIdx); err == nil {
		globalDropped = s.Dropped
	}

	out := make([]Status, 0, len(d.services))
	for _, entry := range d.services {
		vip := entry.vip
		st := Status{
			VIPAddress:     vip.Address,
			VIPPort:        vip.Port,
			VIPPortEnd:     vip.PortEnd,
			BGPCommunities: vip.BGPCommunities,
			BGPPeers:       vip.BGPPeers,
			Protocol:       string(vip.Protocol),
			Mode:           string(vip.Mode),
			SourceNAT:      vip.SourceNAT,
			Interface:      d.cfg.Interface,
			StartedAt:      d.startedAt,
			Dropped:        globalDropped,
		}
		if dropMap != nil {
			if ds, err := sumDropStats(dropMap, entry.serviceID); err == nil {
				st.DroppedRateLimited = ds.ByReason[bpfmaps.DropRateLimited]
				st.DroppedNoBackend = ds.ByReason[bpfmaps.DropNoBackend]
				st.Unserved = ds.ByReason[bpfmaps.Unserved]
			}
		}
		weightByName := make(map[string]uint32, len(vip.Backends))
		for _, b := range vip.Backends {
			weightByName[backendName(b)] = maglev.NormalizeWeight(b.Weight)
		}
		for name, id := range entry.backendIDs {
			var healthy uint8
			_ = healthMap.Lookup(&id, &healthy)
			bs := BackendStatus{
				ID: id, Weight: weightByName[name],
				Healthy: healthy == bpfmaps.HealthHealthy, State: healthStateName(healthy),
			}
			if bst := d.backendStates[id]; bst != nil {
				bs.Address, bs.Port = bst.address, bst.port
				bs.AdminDraining = bst.adminDraining
				bs.Ejected = bst.ejected
			}
			if s, err := sumStats(statsMap, 1+id); err == nil {
				bs.Packets, bs.Bytes = s.Packets, s.Bytes
			}
			st.Packets += bs.Packets
			st.Bytes += bs.Bytes
			st.Backends = append(st.Backends, bs)
		}
		sort.Slice(st.Backends, func(i, j int) bool { return st.Backends[i].ID < st.Backends[j].ID })
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].VIPAddress != out[j].VIPAddress {
			return out[i].VIPAddress < out[j].VIPAddress
		}
		return out[i].VIPPort < out[j].VIPPort
	})
	return out, nil
}

// Status returns the single VIP's status for the common single-VIP case.
// With zero or multiple VIPs configured, callers (the /api/v1/status
// endpoint, `rivoractl status`) should use Statuses()/`rivoractl vips`
// instead — returning an error here rather than silently picking one VIP
// or a misleading aggregate.
func (d *Dataplane) Status() (Status, error) {
	all, err := d.Statuses()
	if err != nil {
		return Status{}, err
	}
	switch len(all) {
	case 0:
		return Status{}, fmt.Errorf("%w: no VIPs configured", ErrNotSingleVIP)
	case 1:
		return all[0], nil
	default:
		return Status{}, fmt.Errorf("%w: %d VIPs configured; use the vips list (rivoractl vips / /api/v1/vips) instead of status", ErrNotSingleVIP, len(all))
	}
}

// ErrNotSingleVIP marks a request for "the" VIP on a node that has none or several. It is not a
// server fault: the caller asked a single-VIP question of a node that cannot answer it, and the
// vips list (or Backends) answers it for any number.
var ErrNotSingleVIP = errors.New("this node does not have exactly one VIP")

// Backends returns the backends of every VIP, one row per (VIP, backend), ordered by VIP then ID.
// Unlike Status it works for any number of VIPs, including none.
func (d *Dataplane) Backends() ([]BackendStatus, error) {
	all, err := d.Statuses()
	if err != nil {
		return nil, err
	}
	return backendsOf(all), nil
}

// backendsOf flattens statuses into one row per (VIP, backend), labelled with the VIP.
func backendsOf(statuses []Status) []BackendStatus {
	rows := make([]BackendStatus, 0, len(statuses))
	for _, st := range statuses {
		for _, b := range st.Backends {
			b.VIP = st.VIPKey()
			rows = append(rows, b)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].VIP != rows[j].VIP {
			return rows[i].VIP < rows[j].VIP
		}
		return rows[i].ID < rows[j].ID
	})
	return rows
}

// VIPKey is the VIP's key in the "addr:port:proto" form (a range reads "addr:first-last:proto").
func (s Status) VIPKey() string {
	return fmt.Sprintf("%s:%s:%s", s.VIPAddress, s.PortLabel(), s.Protocol)
}

// affinityByte is the service_config value for a VIP's session affinity.
func affinityByte(a config.SessionAffinity) uint8 {
	if a.Effective() == config.AffinityClientIP {
		return bpfmaps.AffinityClientIP
	}
	return bpfmaps.AffinityNone
}

// healthStateName maps a backend_health_map value to the label the API and
// CLI show. Anything unrecognised reads as "down" — the safe interpretation,
// since the dataplane only routes new flows to HealthHealthy.
func healthStateName(v uint8) string {
	switch v {
	case bpfmaps.HealthHealthy:
		return "healthy"
	case bpfmaps.HealthDraining:
		return "draining"
	default:
		return "down"
	}
}

// sumDropStats reads service id's per-CPU drop counters and sums them.
func sumDropStats(m *ebpf.Map, id uint32) (bpfmaps.DropStats, error) {
	var perCPU []bpfmaps.DropStats
	if err := m.Lookup(&id, &perCPU); err != nil {
		return bpfmaps.DropStats{}, err
	}
	var total bpfmaps.DropStats
	for _, s := range perCPU {
		for i := range total.ByReason {
			total.ByReason[i] += s.ByReason[i]
		}
	}
	return total, nil
}

// resetDropStatsLocked zeroes service id's drop counters on every CPU. A
// PERCPU map takes one value per possible CPU on update. Best-effort, like the
// other teardown writes: a failure leaves stale counts, not a broken dataplane.
func (d *Dataplane) resetDropStatsLocked(id uint32) {
	m := d.dp.Maps[bpfmaps.MapDropStats]
	if m == nil {
		return
	}
	n, err := ebpf.PossibleCPU()
	if err != nil {
		n = runtime.NumCPU()
	}
	_ = m.Update(&id, make([]bpfmaps.DropStats, n), ebpf.UpdateAny)
}

func sumStats(m *ebpf.Map, idx uint32) (bpfmaps.LBStats, error) {
	var perCPU []bpfmaps.LBStats
	if err := m.Lookup(&idx, &perCPU); err != nil {
		return bpfmaps.LBStats{}, err
	}
	var total bpfmaps.LBStats
	for _, s := range perCPU {
		total.Packets += s.Packets
		total.Bytes += s.Bytes
		total.Dropped += s.Dropped
	}
	return total, nil
}

func vipKeyString(vip config.VIP) string {
	return fmt.Sprintf("%s:%s:%s", vip.Address, vip.PortLabel(), vip.Protocol)
}

func backendName(b config.Backend) string {
	return fmt.Sprintf("%s:%d", b.Address, b.Port)
}

// VIPKey and BackendKey are vipKeyString/backendName exported for callers
// outside this package (internal/controller's reconciler) that need to
// derive the same key RemoveVIP/SetBackendDrainingByKey expect, without
// duplicating the "addr:port[:proto]" format here and there.
func VIPKey(vip config.VIP) string       { return vipKeyString(vip) }
func BackendKey(b config.Backend) string { return backendName(b) }

// vipMapWrite writes vip's vip_map (or, for an IPv6 VIP, vip_map6) entry
// mapping its key to serviceID. Address-family selection is driven
// entirely by vip.Address itself — Config.Validate() already rejects a
// VIP whose backends don't share its own family, so nothing downstream
// needs to re-derive family from anywhere but the VIP's own address.
func (d *Dataplane) vipMapWrite(vip config.VIP, serviceID uint32) error {
	ip := net.ParseIP(vip.Address)
	if ip == nil {
		return fmt.Errorf("vip %s: invalid address", vip.Address)
	}
	proto := protoByte(vip.Protocol)
	if vip.IsRange() {
		return d.rangeMapWrite(ip, vip, proto, serviceID)
	}
	if ip4 := ip.To4(); ip4 != nil {
		vk := bpfmaps.VipKey{Addr: ip4ToBE32(ip4), Port: htons(vip.Port), Proto: proto}
		if err := d.dp.Maps[bpfmaps.MapVIP].Update(&vk, serviceID, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update vip_map: %w", err)
		}
		return nil
	}
	vk := bpfmaps.VipKey6{Addr: ip6To16(ip), Port: htons(vip.Port), Proto: proto}
	if err := d.dp.Maps[bpfmaps.MapVIP6].Update(&vk, serviceID, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update vip_map6: %w", err)
	}
	return nil
}

// vipMapDelete removes vip's vip_map/vip_map6 entry — vipMapWrite's
// delete-path counterpart. RemoveVIP's caller intentionally ignores this
// error (matching its existing best-effort teardown style for every other
// map it touches), so it isn't wrapped/logged here either.
func (d *Dataplane) vipMapDelete(vip config.VIP) error {
	ip := net.ParseIP(vip.Address)
	if ip == nil {
		return fmt.Errorf("vip %s: invalid address", vip.Address)
	}
	proto := protoByte(vip.Protocol)
	if vip.IsRange() {
		return d.rangeMapDelete(ip, vip, proto)
	}
	if ip4 := ip.To4(); ip4 != nil {
		vk := bpfmaps.VipKey{Addr: ip4ToBE32(ip4), Port: htons(vip.Port), Proto: proto}
		return d.dp.Maps[bpfmaps.MapVIP].Delete(&vk)
	}
	vk := bpfmaps.VipKey6{Addr: ip6To16(ip), Port: htons(vip.Port), Proto: proto}
	return d.dp.Maps[bpfmaps.MapVIP6].Delete(&vk)
}

func protoByte(p config.Protocol) uint8 {
	if p == config.ProtoUDP {
		return 17
	}
	return 6
}

// ip4ToBE32 converts an IPv4 address into the uint32 that, once cilium/ebpf
// serializes it in the host's native (little-endian) byte order for the BPF
// map, reproduces the address's raw network-order bytes — the same bytes
// iphdr->daddr holds on the wire. This is binary.LittleEndian, not
// BigEndian, precisely because the map encoding is little-endian: reading
// network-order bytes back with LittleEndian.Uint32 is what undoes it.
func ip4ToBE32(ip net.IP) uint32 { return binary.LittleEndian.Uint32(ip) }

// ip6To16 returns ip's raw 16 network-order bytes directly — unlike
// ip4ToBE32, no endian conversion is needed: the Go struct field is
// itself a [16]byte array (not a multi-byte integer cilium/ebpf would
// otherwise serialize host-endian), so the wire bytes and the map bytes
// are identical either way.
func ip6To16(ip net.IP) [16]byte {
	var out [16]byte
	copy(out[:], ip.To16())
	return out
}

// htons mirrors C's htons on a little-endian host: the byte-swapped value,
// once serialized little-endian by cilium/ebpf, reproduces the port's
// network-order bytes — matching what tcphdr/udphdr's source/dest hold.
func htons(port uint16) uint16 { return (port << 8) | (port >> 8) }

// MapUsage is one BPF table's live occupancy, for the conntrack gauges.
type MapUsage struct {
	Table    string `json:"table"`
	Entries  uint64 `json:"entries"`
	Capacity uint64 `json:"capacity"`
}

// conntrackTables are the LRU flow tables whose fill level matters: both are
// fixed-size, and once full the kernel evicts live flows — for
// connection_affinity_map that means a flow can silently be re-hashed onto a
// different backend. IPv6 siblings are reported separately.
var conntrackTables = []struct{ label, mapName string }{
	{"affinity", bpfmaps.MapConnectionAffinity},
	{"affinity6", bpfmaps.MapConnectionAffinity6},
	{"nat_reverse", bpfmaps.MapNATReverse},
	{"nat_reverse6", bpfmaps.MapNATReverse6},
}

// ConntrackUsage counts entries in each flow table. It walks the keys (one
// syscall each), so it is O(entries) — callers on a scrape path should cache
// the result rather than call it per request. It deliberately doesn't take
// d.mu: the map handles are fixed after load and the kernel serialises map
// access, so a slow walk must not stall reconciles or health updates.
// Tables missing from the loaded object (e.g. no NAT object) are skipped.
func (d *Dataplane) ConntrackUsage() []MapUsage {
	out := make([]MapUsage, 0, len(conntrackTables))
	for _, t := range conntrackTables {
		m := d.dp.Maps[t.mapName]
		if m == nil {
			continue
		}
		n, ok := countKeys(m)
		if !ok {
			continue
		}
		out = append(out, MapUsage{Table: t.label, Entries: n, Capacity: uint64(m.MaxEntries())})
	}
	return out
}

// countKeys walks m's keys with NextKeyBytes. On an LRU map under churn a key
// can vanish between calls, which makes the kernel restart the walk from the
// first key; bounding the loop at 2x capacity turns that (rare) livelock into
// a best-effort answer instead of a hung scrape. ok is false only on a real
// error, in which case the table is left out rather than reported as empty.
func countKeys(m *ebpf.Map) (n uint64, ok bool) {
	limit := uint64(m.MaxEntries()) * 2
	key, err := m.NextKeyBytes(nil) // nil key -> first key; nil result -> done
	for err == nil && key != nil && n < limit {
		n++
		key, err = m.NextKeyBytes(key)
	}
	return n, err == nil
}
