// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package healthcheck runs active probes against backends (a TCP connect, an
// HTTP/HTTPS GET whose status is checked, or a gRPC health check, cleartext or over TLS, or a UDP datagram) and reports up/down transitions once
// consecutive fail/success thresholds are crossed, so a single dropped probe
// doesn't flap a backend out of rotation.
package healthcheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/zyvorai/rivora/internal/config"
)

type Target struct {
	BackendID uint32
	Address   string
	Port      uint16
	// Probe says how to check this backend; the zero value is a TCP connect to
	// Port, which is what every target did before probes were configurable.
	Probe config.ProbeSpec
}

type state struct {
	healthy     bool
	consecutive int // consecutive results agreeing with the *opposite* of healthy

	// Scheduling, used by Run.
	interval time.Duration
	next     time.Time
	inflight bool
}

type Checker struct {
	Interval         time.Duration
	Timeout          time.Duration
	FailThreshold    int
	SuccessThreshold int
	OnChange         func(backendID uint32, healthy bool)

	mu      sync.Mutex
	states  map[uint32]*state
	targets []Target
	stop    chan struct{}
	wake    chan struct{} // the target set changed; Run reschedules
}

func New(interval, timeout time.Duration, failThreshold, successThreshold int, onChange func(uint32, bool)) *Checker {
	return &Checker{
		Interval:         interval,
		Timeout:          timeout,
		FailThreshold:    failThreshold,
		SuccessThreshold: successThreshold,
		OnChange:         onChange,
		states:           map[uint32]*state{},
		stop:             make(chan struct{}),
		wake:             make(chan struct{}, 1),
	}
}

// SetTargets replaces the checked backend set. Backends start healthy so
// v0.1 doesn't have to wait a full check interval before a fresh config
// serves any traffic; the first failed probe will take them out. A target is
// first probed one of its intervals after it is added.
func (c *Checker) SetTargets(targets []Target) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.targets = targets
	now := time.Now()
	seen := map[uint32]bool{}
	for _, t := range targets {
		seen[t.BackendID] = true
		interval := c.interval(t)
		s, ok := c.states[t.BackendID]
		if !ok {
			c.states[t.BackendID] = &state{healthy: true, interval: interval, next: now.Add(interval)}
			continue
		}
		if s.interval != interval {
			s.interval = interval
			// A shorter interval applies now rather than after the old one runs out.
			if due := now.Add(interval); due.Before(s.next) {
				s.next = due
			}
		}
	}
	for id := range c.states {
		if !seen[id] {
			delete(c.states, id)
		}
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// interval is how often t is probed: its own setting, else the checker's.
func (c *Checker) interval(t Target) time.Duration {
	if t.Probe.Interval > 0 {
		return t.Probe.Interval
	}
	if c.Interval > 0 {
		return c.Interval
	}
	return 3 * time.Second
}

func (c *Checker) IsHealthy(backendID uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.states[backendID]; ok {
		return s.healthy
	}
	return false
}

// Run probes each target on its own interval until Stop. A slow backend delays
// nobody else: a target whose previous probe is still running is skipped.
func (c *Checker) Run() {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-c.wake:
		case <-timer.C:
		}
		timer.Reset(c.startDue(time.Now()))
	}
}

func (c *Checker) Stop() { close(c.stop) }

// startDue starts a probe for every target that is due and returns how long
// until the next one is.
func (c *Checker) startDue(now time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	wait := time.Hour // nothing to probe; SetTargets wakes Run
	for _, t := range c.targets {
		s := c.states[t.BackendID]
		if s == nil {
			continue
		}
		if !now.Before(s.next) {
			s.next = now.Add(s.interval)
			if !s.inflight {
				s.inflight = true
				go func() {
					c.probeOne(t)
					c.mu.Lock()
					s.inflight = false
					c.mu.Unlock()
				}()
			}
		}
		if d := s.next.Sub(now); d < wait {
			wait = d
		}
	}
	return wait
}

func (c *Checker) probeOne(t Target) {
	timeout := c.Timeout
	if t.Probe.Timeout > 0 {
		timeout = t.Probe.Timeout
	}
	ok := probe(t, timeout)

	c.mu.Lock()
	s, exists := c.states[t.BackendID]
	if !exists {
		c.mu.Unlock()
		return
	}
	prevHealthy := s.healthy
	if ok == s.healthy {
		s.consecutive = 0
	} else {
		s.consecutive++
		threshold, override := c.FailThreshold, t.Probe.FailThreshold
		if ok {
			threshold, override = c.SuccessThreshold, t.Probe.SuccessThreshold
		}
		if override > 0 {
			threshold = override
		}
		if s.consecutive >= threshold {
			s.healthy = ok
			s.consecutive = 0
		}
	}
	changed := s.healthy != prevHealthy
	newHealthy := s.healthy
	c.mu.Unlock()

	if changed && c.OnChange != nil {
		c.OnChange(t.BackendID, newHealthy)
	}
}

// probe runs t's configured probe once and reports whether the backend passed.
func probe(t Target, timeout time.Duration) bool {
	spec := t.Probe.Effective()
	port := t.Port
	if spec.Port != 0 {
		port = spec.Port // health endpoint on its own port
	}
	switch spec.Type {
	case config.ProbeHTTP:
		return httpProbe(t.Address, port, spec, timeout)
	case config.ProbeHTTPS:
		return httpsProbe(t.Address, port, spec, timeout)
	case config.ProbeGRPC:
		return grpcProbe(t.Address, port, spec.Service, timeout)
	case config.ProbeGRPCS:
		return grpcsProbe(t.Address, port, spec, timeout)
	case config.ProbeUDP:
		return udpProbe(t.Address, port, spec.Send, spec.Expect, timeout)
	default:
		return tcpProbe(t.Address, port, timeout)
	}
}

// noRedirect never follows redirects: a 3xx is judged by expectStatus, like any
// other status.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// probeClient is shared by every plain HTTP probe. It never reuses a connection
// (each probe is a fresh connect, so a backend that has stopped accepting new
// connections is noticed) and ignores proxy environment variables (a health
// probe must reach the backend itself, not something in front of it).
var probeClient = &http.Client{
	CheckRedirect: noRedirect,
	Transport:     &http.Transport{DisableKeepAlives: true, Proxy: nil},
}

// httpProbe GETs spec.Path on addr:port over cleartext HTTP and passes iff the
// status is within spec's expected range. The whole exchange, connect to last
// byte read, is bounded by timeout, so a backend that accepts and then never
// answers fails the probe instead of hanging it.
func httpProbe(addr string, port uint16, spec config.ProbeSpec, timeout time.Duration) bool {
	return httpLikeProbe(probeClient, "http", addr, port, spec, timeout)
}

// httpsProbe is httpProbe over TLS. Certificate verification is skipped: probes
// dial by address (often an IP), and health endpoints commonly present
// self-signed or name-mismatched certificates. When spec.Host is set it is used
// as both the Host header and the TLS ServerName (SNI).
func httpsProbe(addr string, port uint16, spec config.ProbeSpec, timeout time.Duration) bool {
	transport := &http.Transport{
		DisableKeepAlives: true,
		Proxy:             nil,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // health probes dial by IP; certs rarely match
			MinVersion:         tls.VersionTLS12,
			ServerName:         spec.Host,
		},
	}
	client := &http.Client{CheckRedirect: noRedirect, Transport: transport}
	defer transport.CloseIdleConnections()
	return httpLikeProbe(client, "https", addr, port, spec, timeout)
}

func httpLikeProbe(client *http.Client, scheme, addr string, port uint16, spec config.ProbeSpec, timeout time.Duration) bool {
	lo, hi, err := spec.StatusRange()
	if err != nil {
		return false // config validation rejects this; never treat a broken spec as healthy
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// JoinHostPort brackets an IPv6 literal, as in tcpProbe.
	url := scheme + "://" + net.JoinHostPort(addr, fmt.Sprintf("%d", port)) + spec.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	if spec.Host != "" {
		req.Host = spec.Host
	}
	req.Header.Set("User-Agent", "rivora-healthcheck")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// Drain a little so the server sees a clean exchange; the body is irrelevant.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode >= lo && resp.StatusCode <= hi
}

// grpcProbe asks addr:port about service using the gRPC health checking
// protocol, over cleartext HTTP/2, and passes only on SERVING. An unknown
// service, a server without the health service, and a timeout all fail. Each
// probe is a fresh connection and ignores proxy environment variables, like the
// HTTP probes.
func grpcProbe(addr string, port uint16, service string, timeout time.Duration) bool {
	return grpcCheck(addr, port, service, timeout, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

// grpcsProbe is grpcProbe over TLS. Certificate verification is skipped, for the
// reasons given at httpsProbe; spec.Host, when set, is the SNI and :authority.
func grpcsProbe(addr string, port uint16, spec config.ProbeSpec, timeout time.Duration) bool {
	opts := []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // health probes dial by IP; certs rarely match
		MinVersion:         tls.VersionTLS12,
		ServerName:         spec.Host,
	}))}
	if spec.Host != "" {
		opts = append(opts, grpc.WithAuthority(spec.Host))
	}
	return grpcCheck(addr, port, spec.Service, timeout, opts...)
}

func grpcCheck(addr string, port uint16, service string, timeout time.Duration, opts ...grpc.DialOption) bool {
	conn, err := grpc.NewClient("passthrough:///"+net.JoinHostPort(addr, fmt.Sprintf("%d", port)),
		append(opts, grpc.WithNoProxy(), grpc.WithUserAgent("rivora-healthcheck"))...)
	if err != nil {
		return false
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{Service: service})
	return err == nil && resp.GetStatus() == healthpb.HealthCheckResponse_SERVING
}

// udpProbe sends one datagram from a connected socket, so that an ICMP error for
// it (port unreachable: nothing is listening) is reported on the socket. With
// expect empty, anything but an error passes, silence included; so a host that is
// off or drops packets passes too. With expect set, a reply containing it must
// arrive before the timeout.
func udpProbe(addr string, port uint16, send, expect string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(addr, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}
	if _, err := conn.Write([]byte(send)); err != nil {
		return false
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return expect == "" && errors.Is(err, os.ErrDeadlineExceeded)
		}
		if expect == "" || bytes.Contains(buf[:n], []byte(expect)) {
			return true
		}
	}
}

func tcpProbe(addr string, port uint16, timeout time.Duration) bool {
	// net.JoinHostPort, not a raw fmt.Sprintf("%s:%d", ...) — an IPv6
	// literal needs bracketing ("[fd00::1]:8080") or it's ambiguous with
	// the port separator; JoinHostPort handles both families correctly.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(addr, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
