// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package controller

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/zyvorai/rivora/api/v1alpha1"
	"github.com/zyvorai/rivora/internal/config"
)

func TestCompilePolicyGRPCAndTiming(t *testing.T) {
	// From unstructured, as the dynamic client delivers it.
	var p v1alpha1.ServicePolicy
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(map[string]any{
		"spec": map[string]any{
			"targetRef": map[string]any{"name": "web"},
			"healthCheck": map[string]any{
				"type": "grpc", "service": "app", "interval": "500ms", "timeout": "250ms",
				"failThreshold": int64(5), "successThreshold": int64(1),
			},
		},
	}, &p); err != nil {
		t.Fatal(err)
	}
	sp, err := compilePolicy(&p)
	if err != nil {
		t.Fatal(err)
	}
	want := config.ProbeSpec{Type: config.ProbeGRPC, Service: "app", Interval: 500 * time.Millisecond,
		Timeout: 250 * time.Millisecond, FailThreshold: 5, SuccessThreshold: 1}
	if sp.probeSpec() != want {
		t.Errorf("probe = %+v, want %+v", sp.probeSpec(), want)
	}

	for _, bad := range []v1alpha1.HealthCheckPolicy{
		{Interval: "5"}, {Interval: "0s"}, {Interval: "1ms"}, {Timeout: "soon"}, {Timeout: "-1s"},
		{FailThreshold: -1}, {Service: "app"},
	} {
		p.Spec.HealthCheck = &bad
		if _, err := compilePolicy(&p); err == nil {
			t.Errorf("%+v: accepted", bad)
		}
	}
}
