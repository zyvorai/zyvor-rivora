// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package healthcheck

import (
	"crypto/tls"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/zyvorai/rivora/internal/config"
)

// selfSigned borrows httptest's self-signed certificate.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	return s.TLS.Certificates[0]
}

// serveGRPC starts a gRPC server on addr; register may add the health service.
func serveGRPC(t *testing.T, addr string, register func(*grpc.Server), opts ...grpc.ServerOption) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("listen %s: %v", addr, err)
	}
	srv := grpc.NewServer(opts...)
	register(srv)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func TestGRPCProbe(t *testing.T) {
	hs := health.NewServer() // "" is SERVING from the start
	hs.SetServingStatus("app", healthpb.HealthCheckResponse_NOT_SERVING)
	port := serveGRPC(t, "127.0.0.1:0", func(s *grpc.Server) { healthpb.RegisterHealthServer(s, hs) })

	for _, tc := range []struct {
		service string
		want    bool
	}{{"", true}, {"app", false}, {"nosuchservice", false}} {
		if got := grpcProbe("127.0.0.1", port, tc.service, time.Second); got != tc.want {
			t.Errorf("service %q: probe = %v, want %v", tc.service, got, tc.want)
		}
	}

	hs.SetServingStatus("app", healthpb.HealthCheckResponse_SERVING)
	spec := config.ProbeSpec{Type: config.ProbeGRPC, Service: "app", Port: port}
	// The probe port overrides the service port.
	if !probe(Target{Address: "127.0.0.1", Port: closedPort(t), Probe: spec}, time.Second) {
		t.Error("a SERVING service on the probe port should pass")
	}
}

func TestGRPCSProbe(t *testing.T) {
	cert := selfSigned(t)
	hs := health.NewServer()
	hs.SetServingStatus("app", healthpb.HealthCheckResponse_NOT_SERVING)
	var sni atomic.Value
	creds := credentials.NewTLS(&tls.Config{
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni.Store(h.ServerName)
			return &cert, nil
		},
	})
	port := serveGRPC(t, "127.0.0.1:0", func(s *grpc.Server) { healthpb.RegisterHealthServer(s, hs) }, grpc.Creds(creds))

	spec := config.ProbeSpec{Type: config.ProbeGRPCS}
	target := Target{Address: "127.0.0.1", Port: port, Probe: spec}
	if !probe(target, time.Second) {
		t.Error("a SERVING TLS server with a self-signed certificate should pass")
	}
	target.Probe.Service = "app"
	if probe(target, time.Second) {
		t.Error("NOT_SERVING must fail")
	}
	target.Probe.Service, target.Probe.Host = "", "app.internal"
	if !probe(target, time.Second) {
		t.Error("probe with host set should pass")
	}
	if got, _ := sni.Load().(string); got != "app.internal" {
		t.Errorf("SNI = %q, want app.internal", got)
	}
	// The cleartext probe cannot talk to a TLS server, which is why grpcs exists.
	if grpcProbe("127.0.0.1", port, "", time.Second) {
		t.Error("a cleartext probe of a TLS server must fail")
	}
}

func TestGRPCProbeIPv6(t *testing.T) {
	port := serveGRPC(t, "[::1]:0", func(s *grpc.Server) { healthpb.RegisterHealthServer(s, health.NewServer()) })
	if !grpcProbe("::1", port, "", time.Second) {
		t.Error("probe of an IPv6 literal failed")
	}
}

func TestGRPCProbeFailures(t *testing.T) {
	noHealth := serveGRPC(t, "127.0.0.1:0", func(*grpc.Server) {})
	if grpcProbe("127.0.0.1", noHealth, "", time.Second) {
		t.Error("a server without the health service must fail")
	}
	if grpcProbe("127.0.0.1", closedPort(t), "", time.Second) {
		t.Error("a closed port must fail")
	}
	// Accepts TCP, never speaks HTTP/2: the timeout has to end the probe.
	_, silent := listenOn(t)
	start := time.Now()
	if grpcProbe("127.0.0.1", silent, "", 300*time.Millisecond) {
		t.Error("a silent server must fail")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("probe took %s, want it bounded by the timeout", d)
	}
}
