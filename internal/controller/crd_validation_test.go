// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package controller

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	apiext "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"

	"github.com/zyvorai/rivora/api/v1alpha1"
)

// crdValidator runs the shipped CRD's schema, defaults and CEL rules the way the
// API server does.
func crdValidator(t *testing.T, file string) func(obj map[string]any) field.ErrorList {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/helm/rivora/crds/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(raw, &crd); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	internal := &apiext.JSONSchemaProps{}
	if err := apiextv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(
		crd.Spec.Versions[0].Schema.OpenAPIV3Schema, internal, nil); err != nil {
		t.Fatal(err)
	}
	structural, err := structuralschema.NewStructural(internal)
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if errs := structuralschema.ValidateStructural(nil, structural); len(errs) > 0 {
		t.Fatalf("%s is not a structural schema: %v", file, errs)
	}
	schema, _, err := validation.NewSchemaValidator(internal)
	if err != nil {
		t.Fatal(err)
	}
	rules := cel.NewValidator(structural, true, celconfig.PerCallLimit)
	return func(obj map[string]any) field.ErrorList {
		defaulting.Default(obj, structural)
		errs := validation.ValidateCustomResource(nil, obj, schema)
		if rules != nil {
			celErrs, _ := rules.Validate(context.Background(), nil, structural, obj, nil, celconfig.RuntimeCELCostBudget)
			errs = append(errs, celErrs...)
		}
		return errs
	}
}

// TestServicePolicyCRDMatchesController pins the CRD to compilePolicy: what the
// controller would refuse is refused at apply time, and what it accepts still applies.
func TestServicePolicyCRDMatchesController(t *testing.T) {
	validate := crdValidator(t, "servicepolicy-crd.yaml")
	type m = map[string]any
	hc := func(kv ...any) m {
		h := m{}
		for i := 0; i < len(kv); i += 2 {
			h[kv[i].(string)] = kv[i+1]
		}
		return m{"healthCheck": h}
	}
	var good, bad []m
	good = append(good, hc(), hc("interval", "", "timeout", "", "path", "", "host", "", "expectStatus", "", "service", ""))
	for _, d := range []string{"100ms", "5s", "1m30s", "1.5s", ".5s", "5.s", "+1s", "1h", "100000us", "100000µs", "100000μs", "100000000ns", "0s200ms"} {
		good = append(good, hc("interval", d), hc("timeout", d))
	}
	for _, d := range []string{"abc", "5", "0", "0s", "-5s", "99ms", "1d", "5 s", " 5s", "5s ", "10000000000h"} {
		bad = append(bad, hc("interval", d), hc("timeout", d))
	}
	for _, e := range []string{"200", "200-299", "100-599", " 200 - 299 ", "+200", "0200", "200-200"} {
		good = append(good, hc("type", "http", "expectStatus", e))
	}
	for _, e := range []string{"abc", "99", "600", "299-200", "200-", "-299", "200-299-300", "2xx", "200,204"} {
		bad = append(bad, hc("type", "http", "expectStatus", e))
	}
	good = append(good,
		hc("type", "tcp", "port", int64(8080)),
		hc("type", "http", "path", "/healthz?x=1", "host", "api.example.com:8443"),
		hc("type", "https", "path", "/", "host", "[2001:db8::1]"),
		hc("type", "grpc", "service", "my.Service"),
		hc("type", "grpcs", "service", "my.Service", "host", "app.internal"),
		hc("type", "udp"),
		hc("type", "udp", "send", "ping", "expect", "pong", "port", int64(53)),
		hc("interval", "5s"),
		m{"bgp": m{"communities": []any{"no-export", "0:0", "65535:65535", "00100:1"}, "peers": []any{"10.0.0.1", "2001:db8::1", "::ffff:10.0.0.1", "fe80::1%eth0"}}},
		m{"rateLimit": m{"perSourcePacketsPerSecond": int64(1), "burst": int64(1)}},
		m{"weights": m{"default": int64(1000), "nodes": m{"a": int64(1)}}},
	)
	bad = append(bad,
		hc("type", "icmp"),
		hc("send", "x"),
		hc("type", "tcp", "expect", "x"),
		hc("type", "udp", "path", "/x"),
		hc("type", "udp", "host", "a"),
		hc("type", "udp", "send", strings.Repeat("a", 1025)),
		hc("path", "/x"),
		hc("type", "tcp", "host", "a"),
		hc("type", "grpc", "expectStatus", "200"),
		hc("type", "grpc", "host", "a"),
		hc("type", "grpcs", "path", "/x"),
		hc("type", "grpcs", "host", "a/b"),
		hc("type", "http", "service", "x"),
		hc("service", "x"),
		hc("type", "http", "path", "healthz"),
		hc("type", "http", "path", "/a b"),
		hc("type", "http", "host", "a/b"),
		hc("failThreshold", int64(-1)),
		m{"bgp": m{"communities": []any{"65536:1"}}},
		m{"bgp": m{"communities": []any{"1:99999"}}},
		m{"bgp": m{"peers": []any{"router1"}}},
		m{"rateLimit": m{"perSourcePacketsPerSecond": int64(0), "burst": int64(1)}},
		m{"weights": m{"nodes": m{"a": int64(0)}}},
	)

	check := func(spec m, want bool) {
		t.Helper()
		spec["targetRef"] = m{"name": "web"}
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		obj := m{"apiVersion": "rivora.zyvor.dev/v1alpha1", "kind": "ServicePolicy",
			"metadata": m{"name": "p", "namespace": "default"}, "spec": spec}
		errs := validate(obj)
		var p v1alpha1.ServicePolicy
		if err := json.Unmarshal(raw, &p.Spec); err != nil {
			t.Fatal(err)
		}
		_, goErr := compilePolicy(&p)
		if want {
			if goErr != nil || len(errs) > 0 {
				t.Errorf("%s: want accepted; controller: %v; CRD: %v", raw, goErr, errs)
			}
		} else if len(errs) == 0 {
			t.Errorf("%s: the CRD accepts it; controller: %v", raw, goErr)
		}
	}
	for _, s := range good {
		check(s, true)
	}
	for _, s := range bad {
		check(s, false)
	}
}

// TestShippedExamplesPassCRDs keeps every documented object applicable.
func TestShippedExamplesPassCRDs(t *testing.T) {
	validators := map[string]func(map[string]any) field.ErrorList{
		"AddressPool":   crdValidator(t, "addresspool-crd.yaml"),
		"BGPPeer":       crdValidator(t, "bgppeer-crd.yaml"),
		"ServicePolicy": crdValidator(t, "servicepolicy-crd.yaml"),
	}
	files := []string{
		"../../deploy/helm/rivora/ci/addresspool-ipv6.yaml",
		"../../website/docs/kubernetes/crds.md",
		"../../website/docs/kubernetes/service-policy.md",
		"../../website/docs/operations/bgp.md",
	}
	seen := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		blocks := []string{string(raw)}
		if strings.HasSuffix(f, ".md") {
			blocks = nil
			for i, part := range strings.Split(string(raw), "```") {
				if body, ok := strings.CutPrefix(part, "yaml\n"); ok && i%2 == 1 {
					blocks = append(blocks, body)
				}
			}
		}
		for _, b := range blocks {
			for _, doc := range strings.Split(b, "\n---") {
				var obj map[string]any
				if err := yaml.Unmarshal([]byte(doc), &obj); err != nil || obj == nil {
					continue
				}
				kind, _ := obj["kind"].(string)
				if v := validators[kind]; v != nil {
					seen++
					if errs := v(obj); len(errs) > 0 {
						t.Errorf("%s: %s: %v", f, kind, errs)
					}
				}
			}
		}
	}
	if seen < 3 {
		t.Fatalf("only %d example objects found", seen)
	}
}

func TestBGPPeerCRDAddress(t *testing.T) {
	validate := crdValidator(t, "bgppeer-crd.yaml")
	for addr, want := range map[string]bool{
		"10.0.0.1": true, "2001:db8::1": true, "::ffff:10.0.0.1": true,
		"router1": false, "": false, "10.0.0.0/24": false,
	} {
		errs := validate(map[string]any{"apiVersion": "rivora.zyvor.dev/v1alpha1", "kind": "BGPPeer",
			"metadata": map[string]any{"name": "p"}, "spec": map[string]any{"address": addr, "asn": int64(65000)}})
		if got := len(errs) == 0; got != want {
			t.Errorf("address %q: accepted=%v, want %v (%v)", addr, got, want, errs)
		}
	}
}
