// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Command grpchealthsrv is the backend of scripts/selftest-grpccheck.sh: a gRPC
// health server whose service "app" reports NOT_SERVING while a flag file
// exists, and whose service "ready" and overall status always report SERVING.
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9102", "address to listen on")
	failFile := flag.String("fail-file", "", "while this file exists, service \"app\" is NOT_SERVING")
	flag.Parse()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	hs := health.NewServer()
	hs.SetServingStatus("app", healthpb.HealthCheckResponse_SERVING)
	hs.SetServingStatus("ready", healthpb.HealthCheckResponse_SERVING)
	go func() {
		for range time.Tick(50 * time.Millisecond) {
			status := healthpb.HealthCheckResponse_SERVING
			if _, err := os.Stat(*failFile); err == nil {
				status = healthpb.HealthCheckResponse_NOT_SERVING
			}
			hs.SetServingStatus("app", status)
		}
	}()
	srv := grpc.NewServer()
	healthpb.RegisterHealthServer(srv, hs)
	log.Fatal(srv.Serve(ln))
}
