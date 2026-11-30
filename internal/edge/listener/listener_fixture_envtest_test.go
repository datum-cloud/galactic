// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/attachment"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
)

const (
	// publicListener is the name of the listener most tests make.
	publicListener = "public"

	nodeA      = "edge-1"
	nodeB      = "edge-2"
	ingressSvc = "ingress"
	// tenantNS is the namespace of every fixture tenant service.
	tenantNS    = "tenant"
	leaseHolder = "proc"
)

// webSelector is the backend selector of every fixture tenant service.
var webSelector = metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}

// listenerConfig is config with the cell's gateway VIP prefixes.
func (f *fixture) listenerConfig() Config {
	cfg := f.config()
	cfg.VIPPrefixes = vipPool
	cfg.MaxSkew = 2 * time.Second
	// Fixture leases record no duration and are never renewed.
	cfg.LeaseDuration = time.Hour
	// No gateway drains in the fixture.
	cfg.WithdrawDelay = time.Second
	return cfg
}

// readyVPC waits for providerName's ingress gVPC to have its identifier.
func (f *fixture) readyVPC() *cloudv1alpha1.VPC {
	f.t.Helper()
	var vpc *cloudv1alpha1.VPC
	eventually(f.t, "ingress gVPC "+IngressVPCName(providerName), func() bool {
		vpc = f.ingressVPC(providerName)
		return vpc != nil && vpc.Status.VPC != ""
	})
	return vpc
}

// newService creates an EdgeService in the gateway namespace granting
// providerName capabilities on vpc, changed by mutate when it is not nil.
func (f *fixture) newService(name string, vpc *cloudv1alpha1.VPC, capabilities []string,
	mutate func(*galacticv1alpha1.EdgeService)) *galacticv1alpha1.EdgeService {
	f.t.Helper()
	s := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: gatewayNS},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:  galacticv1alpha1.EdgeProviderReference{Name: providerName},
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: vpc.Name, UID: string(vpc.UID)},
			Capabilities: capabilities,
		},
	}
	if mutate != nil {
		mutate(s)
	}
	f.create(s)
	f.admitService(s, metav1.ConditionTrue)
	return s
}

// admitService sets s's Admitted condition, for its current generation, to
// status, as the EdgeService reconciler does.
func (f *fixture) admitService(s *galacticv1alpha1.EdgeService, status metav1.ConditionStatus) {
	f.t.Helper()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(s), s); err != nil {
			return err
		}
		s.Status.ObservedGeneration = s.Generation
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: attachment.ConditionServiceAdmitted,
			Status: status, Reason: "Admitted", ObservedGeneration: s.Generation})
		return f.admin.Status().Update(context.Background(), s)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// newListener creates listenerObject(name, service, addresses...).
func (f *fixture) newListener(name, service string, addresses ...string) {
	f.t.Helper()
	f.create(listenerObject(name, service, addresses...))
}

// listenerObject is a listener of providerName against service, serving
// addresses on UDP and TCP 443 from backend port 8443.
func listenerObject(name, service string, addresses ...string) *galacticv1alpha1.EdgeListener {
	return &galacticv1alpha1.EdgeListener{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: gatewayNS},
		Spec: galacticv1alpha1.EdgeListenerSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: providerName},
			ServiceRef:  galacticv1alpha1.EdgeListenerServiceReference{Namespace: gatewayNS, Name: service},
			Addresses:   addresses,
			Ports: []galacticv1alpha1.EdgeListenerPort{
				{Protocol: galacticv1alpha1.EdgeListenerProtocolUDP, Port: 443, BackendPort: 8443},
				{Protocol: galacticv1alpha1.EdgeListenerProtocolTCP, Port: 443, BackendPort: 8443},
			},
		},
	}
}

// listener reads the named listener, or nil.
func (f *fixture) listener(name string) *galacticv1alpha1.EdgeListener {
	f.t.Helper()
	var l galacticv1alpha1.EdgeListener
	if !f.get(client.ObjectKey{Namespace: gatewayNS, Name: name}, &l) {
		return nil
	}
	return &l
}

// expectCondition waits for the listener's condition typ to have status and
// reason.
func (f *fixture) expectCondition(name, typ string, status metav1.ConditionStatus, reason string) {
	f.t.Helper()
	var last string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		l := f.listener(name)
		if l != nil {
			if c := meta.FindStatusCondition(l.Status.Conditions, typ); c != nil {
				last = fmt.Sprintf("%s %s: %s", c.Status, c.Reason, c.Message)
				if c.Status == status && c.Reason == reason && c.ObservedGeneration == l.Generation &&
					l.Status.ObservedGeneration == l.Generation {
					return
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	f.t.Fatalf("listener %s %s: got %q, want %s %s", name, typ, last, status, reason)
}

// serving reports each backend of the listener publicListener by attachment name
// and whether it is serving.
func (f *fixture) serving() map[string]bool {
	f.t.Helper()
	out := map[string]bool{}
	for _, b := range f.listener(publicListener).Status.Backends {
		_, n, _ := strings.Cut(b.Attachment, "/")
		out[n] = b.Serving
	}
	return out
}

// nextSecond waits for the next second, so an object created afterwards is
// newer than every one created before: creation times have one-second
// resolution.
func nextSecond() {
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
}

// addrIn is the n-th address of p.
func addrIn(p netip.Prefix, n uint64) netip.Addr {
	b := p.Addr().As16()
	binary.BigEndian.PutUint64(b[8:], binary.BigEndian.Uint64(b[8:])+n)
	return netip.AddrFrom16(b)
}

// listenerBackend is one provider instance and its listener attachment.
type listenerBackend struct {
	inst *galacticv1alpha1.EdgeInstance
	att  *galacticv1alpha1.EdgeAttachment
}

// newBackend creates an instance on node holding its lease, and its
// attachment against svc as core and the node leave it once admitted,
// allocated, programmed and ready, with the n-th address of vpc's network.
func (f *fixture) newBackend(name string, svc *galacticv1alpha1.EdgeService, vpc *cloudv1alpha1.VPC, node string,
	n uint64) *listenerBackend {
	f.t.Helper()
	podUID := "pod-" + name
	inst := &galacticv1alpha1.EdgeInstance{
		ObjectMeta: metav1.ObjectMeta{Name: provider.InstanceName(podUID), Namespace: providerNS},
		Spec: galacticv1alpha1.EdgeInstanceSpec{ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: providerName},
			PodName: name, PodUID: podUID, NodeName: node, BootID: "boot"},
	}
	f.create(inst)
	if _, err := (provider.InstanceStore{Client: f.admin, Namespace: providerNS}).Create(context.Background(),
		claim.Record{Key: inst.Name, Holder: leaseHolder, Epoch: 1}); err != nil {
		f.t.Fatal(err)
	}
	return f.newAttachment(name, inst, svc, vpc, node, n, nil)
}

// newAttachment creates the attachment "ea-"+name of inst's pod against svc,
// changed by mutate when it is not nil, and gives it the status newBackend
// describes on node.
func (f *fixture) newAttachment(name string, inst *galacticv1alpha1.EdgeInstance, svc *galacticv1alpha1.EdgeService,
	vpc *cloudv1alpha1.VPC, node string, n uint64, mutate func(*galacticv1alpha1.EdgeAttachment)) *listenerBackend {
	f.t.Helper()
	b := &listenerBackend{inst: inst}
	b.att = &galacticv1alpha1.EdgeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "ea-" + name, Namespace: providerNS},
		Spec: galacticv1alpha1.EdgeAttachmentSpec{
			ProviderRef:     galacticv1alpha1.EdgeProviderReference{Name: providerName},
			ServiceRef:      galacticv1alpha1.EdgeServiceReference{Namespace: gatewayNS, Name: svc.Name, UID: string(svc.UID)},
			InstanceRef:     galacticv1alpha1.EdgeInstanceReference{Name: inst.Name},
			PodUID:          inst.Spec.PodUID,
			ContractVersion: "v1alpha1",
			Capabilities:    []galacticv1alpha1.EdgeCapability{{Name: SocketAccess, Version: "v1"}},
		},
	}
	if mutate != nil {
		mutate(b.att)
	}
	f.create(b.att)
	network := netip.MustParsePrefix(string(vpc.Spec.Networks[0]))
	f.attachmentStatus(b, func(s *galacticv1alpha1.EdgeAttachmentStatus) {
		s.NodeName, s.VPC, s.Address, s.HostLink = node, vpc.Status.VPC, addrIn(network, 0x100+n).String(), "eh"+name
		for _, c := range []string{galacticv1alpha1.EdgeAttachmentAdmitted, galacticv1alpha1.EdgeAttachmentAllocated,
			galacticv1alpha1.EdgeAttachmentProgrammed, galacticv1alpha1.EdgeAttachmentReady} {
			meta.SetStatusCondition(&s.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue, Reason: c})
		}
	})
	return b
}

// attachmentStatus changes b's attachment status with mutate.
func (f *fixture) attachmentStatus(b *listenerBackend, mutate func(*galacticv1alpha1.EdgeAttachmentStatus)) {
	f.t.Helper()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(b.att), b.att); err != nil {
			return err
		}
		mutate(&b.att.Status)
		return f.admin.Status().Update(context.Background(), b.att)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// setReady sets b's attachment's Ready condition to status, as its provider
// does.
func (f *fixture) setReady(b *listenerBackend, status metav1.ConditionStatus) {
	f.t.Helper()
	f.attachmentStatus(b, func(s *galacticv1alpha1.EdgeAttachmentStatus) {
		meta.SetStatusCondition(&s.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentReady,
			Status: status, Reason: "Test"})
	})
}

// startDrain drains b's attachment until deadline in one status write, as
// core does when its authority ends: Admitted False, Draining True and the
// drain deadline.
func (f *fixture) startDrain(b *listenerBackend, deadline time.Time) {
	f.t.Helper()
	f.attachmentStatus(b, func(s *galacticv1alpha1.EdgeAttachmentStatus) {
		s.DrainDeadline = &metav1.Time{Time: deadline}
		meta.SetStatusCondition(&s.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentAdmitted,
			Status: metav1.ConditionFalse, Reason: string(admission.GrantRevoked)})
		meta.SetStatusCondition(&s.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentDraining,
			Status: metav1.ConditionTrue, Reason: string(admission.GrantRevoked)})
	})
}

// renewLease renews b's instance lease, as its provider does, which stamps
// the Lease's renewal time.
func (f *fixture) renewLease(b *listenerBackend) {
	f.t.Helper()
	ctx := context.Background()
	store := provider.InstanceStore{Client: f.admin, Namespace: providerNS}
	for range 5 {
		cur, err := store.Get(ctx, b.inst.Name)
		if err != nil {
			f.t.Fatal(err)
		}
		cur.Sequence++
		if _, err = store.Update(ctx, cur); !errors.Is(err, claim.ErrConflict) {
			if err != nil {
				f.t.Fatal(err)
			}
			return
		}
	}
	f.t.Fatal("lease write kept conflicting")
}

// releaseLease releases b's instance lease, as its provider does on exit.
func (f *fixture) releaseLease(b *listenerBackend) {
	f.t.Helper()
	ctx := context.Background()
	store := provider.InstanceStore{Client: f.admin, Namespace: providerNS}
	for range 5 {
		cur, err := store.Get(ctx, b.inst.Name)
		if err != nil {
			f.t.Fatal(err)
		}
		cur.Released = true
		if _, err = store.Update(ctx, cur); !errors.Is(err, claim.ErrConflict) {
			if err != nil {
				f.t.Fatal(err)
			}
			return
		}
	}
	f.t.Fatal("lease write kept conflicting")
}

// gateway registers node as a gateway node.
func (f *fixture) gateway(node string) {
	f.create(&bgpv1alpha1.NetworkGateway{
		ObjectMeta: metav1.ObjectMeta{Name: node, Namespace: gatewayNS},
		Spec:       bgpv1alpha1.NetworkGatewaySpec{TargetRef: bgpv1alpha1.TargetRef{Kind: "Node", Name: node}},
	})
}

// setLocalDelivery sets whether node's gateway reports LocalDelivery, as the
// gateway does on its own status, and marks it Ready as a running gateway is.
func (f *fixture) setLocalDelivery(node string, on bool) {
	f.t.Helper()
	ctx := context.Background()
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var gw bgpv1alpha1.NetworkGateway
		if err := f.admin.Get(ctx, client.ObjectKey{Namespace: gatewayNS, Name: node}, &gw); err != nil {
			return err
		}
		gw.Status.LocalDelivery = on
		meta.SetStatusCondition(&gw.Status.Conditions, metav1.Condition{
			Type: bgpv1alpha1.ConditionTypeReady, Status: metav1.ConditionTrue, Reason: "Ready",
		})
		return f.admin.Status().Update(ctx, &gw)
	})
	if err != nil {
		f.t.Fatalf("set LocalDelivery=%t on NetworkGateway %s: %v", on, node, err)
	}
}

// acceptedListener starts the controllers and creates the accepted listener
// publicListener against an ingress service, returning the ingress gVPC and
// the service.
func (f *fixture) acceptedListener() (*cloudv1alpha1.VPC, *galacticv1alpha1.EdgeService) {
	f.t.Helper()
	f.start(f.listenerConfig())
	vpc := f.readyVPC()
	svc := f.newService(ingressSvc, vpc, []string{SocketAccess, PublicListener}, nil)
	f.newListener(publicListener, ingressSvc, vip6, vip4)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonAccepted)
	return vpc, svc
}
