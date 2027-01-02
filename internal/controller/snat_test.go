// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package controller

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"

	"github.com/zyvorai/rivora/api/v1alpha1"
)

// Who decides sourceNAT: a Local Service never gets it, a ServicePolicy decides for the rest,
// and the node's default applies where no policy says.
func TestSourceNATPrecedence(t *testing.T) {
	yes, no := true, false
	policy := func(v *bool) *servicePolicy {
		p, err := compilePolicy(&v1alpha1.ServicePolicy{Spec: v1alpha1.ServicePolicySpec{
			TargetRef: v1alpha1.PolicyTargetRef{Name: "web"}, SourceNAT: v,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		name   string
		def    bool
		policy *servicePolicy
		local  bool
		want   bool
	}{
		{name: "off by default"},
		{name: "node default", def: true, want: true},
		{name: "policy turns it on", policy: policy(&yes), want: true},
		{name: "policy turns it off", def: true, policy: policy(&no)},
		{name: "policy that does not say", def: true, policy: policy(nil), want: true},
		{name: "Local beats the default", def: true, local: true},
		{name: "Local beats the policy", policy: policy(&yes), local: true},
	} {
		svc := lbService(corev1.ServicePort{Name: "http", Port: 80})
		if c.local {
			svc.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
		}
		ready := discoveryv1.Endpoint{Addresses: []string{"10.244.1.2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr(true)}}
		slices := []*discoveryv1.EndpointSlice{slice("http", 8080, ready)}
		got, err := buildDesiredVIPs(svc, slices, buildOptions{SourceNAT: c.def, Policy: c.policy})
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: %v %v", c.name, got, err)
		}
		if got[0].VIP.SourceNAT != c.want {
			t.Errorf("%s: SourceNAT = %v, want %v", c.name, got[0].VIP.SourceNAT, c.want)
		}
	}
}
