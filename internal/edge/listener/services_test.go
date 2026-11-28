// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

func TestServiceName(t *testing.T) {
	udp, tcp := galacticv1alpha1.EdgeListenerProtocolUDP, galacticv1alpha1.EdgeListenerProtocolTCP
	long := strings.Repeat("a", 100)
	tests := []struct {
		name     string
		listener string
		protocol galacticv1alpha1.EdgeListenerProtocol
		port     int32
		want     string
	}{
		{"Plain", publicListener, udp, 443, "public-udp-443"},
		{"OtherProtocol", publicListener, tcp, 443, "public-tcp-443"},
		{"Dotted", "public.example", udp, 443, ""},
		{"Long", long, udp, 65535, ""},
	}
	seen := map[string]bool{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ServiceName(tt.listener, tt.protocol, tt.port)
			if tt.want != "" && got != tt.want {
				t.Errorf("ServiceName(%q) = %q, want %q", tt.listener, got, tt.want)
			}
			if errs := validation.IsDNS1123Label(got); len(errs) > 0 {
				t.Errorf("ServiceName(%q) = %q is not a DNS-1123 label: %v", tt.listener, got, errs)
			}
			if !strings.Contains(got, "-"+string(tt.protocol)+"-") {
				t.Errorf("ServiceName(%q) = %q does not name its protocol", tt.listener, got)
			}
			if seen[got] {
				t.Errorf("ServiceName(%q) = %q is not unique", tt.listener, got)
			}
			seen[got] = true
		})
	}
	// Names that map to the same characters stay distinct.
	if ServiceName("a.b", udp, 443) == ServiceName("a-b", udp, 443) {
		t.Error("a dotted listener name collides with its hyphenated form")
	}
	if ServiceName(long+"x", udp, 443) == ServiceName(long+"y", udp, 443) {
		t.Error("two long listener names sharing a prefix collide")
	}
}

func TestDesiredServices(t *testing.T) {
	l := listenerAt(publicListener, 1, vip6, vip4)
	l.UID = "uid-public"
	svcs := desiredServices(&l, "vpc1")
	if len(svcs) != 2 {
		t.Fatalf("desiredServices = %d services, want one per port", len(svcs))
	}
	for i, s := range svcs {
		p := l.Spec.Ports[i]
		if s.Name != ServiceName(l.Name, p.Protocol, p.Port) || s.Namespace != l.Namespace {
			t.Errorf("service %d is %s/%s", i, s.Namespace, s.Name)
		}
		sp := s.Spec
		if sp.VPCRef != "vpc1" || !slices.Equal(sp.VIPAddresses, l.Spec.Addresses) ||
			string(sp.Protocol) != string(p.Protocol) || sp.Port != p.Port || sp.BackendPort != p.BackendPort ||
			sp.SessionAffinity != bgpv1alpha1.NetworkServiceSessionAffinityClientIPAndProtocol ||
			sp.EdgeListenerRef == nil || sp.EdgeListenerRef.Name != l.Name {
			t.Errorf("service %s spec = %+v", s.Name, sp)
		}
		// The first tcp port's backendPort, for the udp port too.
		hc := sp.HealthCheck
		if hc == nil || hc.Port != 8443 || hc.FailurePolicy != bgpv1alpha1.NetworkServiceHealthFailOpen {
			t.Errorf("service %s health check = %+v", s.Name, sp.HealthCheck)
		}
		if len(s.OwnerReferences) != 1 || s.OwnerReferences[0].UID != l.UID ||
			!ptr.Deref(s.OwnerReferences[0].Controller, false) {
			t.Errorf("service %s owners = %+v", s.Name, s.OwnerReferences)
		}
	}

	l.Spec.HealthPort = ptr.To[int32](9000)
	l.Spec.FailurePolicy = galacticv1alpha1.EdgeListenerFailClosed
	l.Spec.SessionAffinity = galacticv1alpha1.EdgeListenerSessionAffinityClientIP
	for _, s := range desiredServices(&l, "vpc1") {
		if hc := s.Spec.HealthCheck; hc.Port != 9000 || hc.FailurePolicy != bgpv1alpha1.NetworkServiceHealthFailClosed ||
			s.Spec.SessionAffinity != bgpv1alpha1.NetworkServiceSessionAffinityClientIP {
			t.Errorf("service %s with healthPort, FailClosed and ClientIP = %+v", s.Name, s.Spec)
		}
	}
}
