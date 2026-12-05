// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

// SocketAccess is the capability the slot attachment requests.
const SocketAccess = "SocketAccess"

// ErrWrongSlot is returned for a slot EdgeService that is not this pod's:
// the provider attaches only to the service labelled with its own ordinal.
// Core does not enforce this; the provider refuses on its own side.
var ErrWrongSlot = errors.New("the slot EdgeService is not this pod's slot")

// ListenHealthFunc opens the TCP listener the gateway's health check probes,
// on address port in the VRF vrf.
type ListenHealthFunc func(ctx context.Context, vrf string, address netip.Addr, port uint16) (net.Listener, error)

// SlotConfig attaches the pod to its slot's listener. tailnet-control writes
// one ingress EdgeService and one UDP EdgeListener per slot, both named
// tailnet.SlotName(slot), in Namespace.
type SlotConfig struct {
	// Namespace holds the slot EdgeServices and EdgeListeners. Empty turns
	// the slot listener off: the provider then claims its shards whatever
	// a listener reports.
	Namespace string
	// Service names the EdgeService to attach to. Empty uses
	// tailnet.SlotName(Config.Slot). The provider refuses a service whose
	// slot label is not its own ordinal.
	Service string
	// HealthPort is the TCP port served on the slot attachment's address,
	// which the listener's healthPort names.
	HealthPort uint16
	// ListenHealth opens the health listener. Required with Namespace.
	ListenHealth ListenHealthFunc
}

func (c SlotConfig) enabled() bool { return c.Namespace != "" }

// slotState is the pod's slot attachment and what its listener reports.
// The fields are guarded by Provider.mu, except that reconcileSlot alone
// writes them, from the reconcile loop.
type slotState struct {
	svcUID  types.UID
	attUID  types.UID
	refusal string
	health  *healthBinding
	// serving is whether the slot listener reports this pod's attachment
	// as a serving backend: only then may the pod hold shards.
	serving bool
}

// healthBinding is one health listener on a programmed attachment.
type healthBinding struct {
	key string
	ln  net.Listener
}

func (b *healthBinding) close() { _ = b.ln.Close() }

// serveHealth accepts and closes connections, which is all a TCP health
// check reads.
func serveHealth(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}

func (p *Provider) slotServiceKey() types.NamespacedName {
	name := p.cfg.SlotListener.Service
	if name == "" {
		name = tailnet.SlotName(p.cfg.Slot)
	}
	return types.NamespacedName{Namespace: p.cfg.SlotListener.Namespace, Name: name}
}

func (p *Provider) slotAttachmentName() string {
	return provider.AttachmentName(string(p.slot.svcUID), p.cfg.Pod.UID)
}

// mayHoldShards reports whether the pod may claim and hold shards: always
// without a slot listener, and otherwise only while the listener reports
// this pod's attachment serving.
func (p *Provider) mayHoldShards() bool {
	if !p.cfg.SlotListener.enabled() {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.slot.serving
}

// setSlotRefusal records why the slot service or attachment is refused, ""
// for none, and reports whether that changed.
func (p *Provider) setSlotRefusal(why string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := p.slot.refusal != why
	p.slot.refusal = why
	return changed
}

// slotRefusal is why the slot service or attachment is refused, or "".
func (p *Provider) slotRefusal() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.slot.refusal
}

func (p *Provider) setSlotServing(serving bool, why string) {
	p.mu.Lock()
	changed := p.slot.serving != serving
	p.slot.serving = serving
	p.mu.Unlock()
	if changed {
		p.log.Info("slot listener backend changed", "serving", serving, "reason", why)
	}
}

// reconcileSlot keeps the pod's SocketAccess attachment to its slot's
// EdgeService, serves the health port on it once programmed, reports it
// Ready while that serves and the lease is held, and reads whether the
// slot's EdgeListener reports it serving.
func (p *Provider) reconcileSlot(ctx context.Context) error {
	key := p.slotServiceKey()
	var svc galacticv1alpha1.EdgeService
	err := p.cfg.Client.Get(ctx, key, &svc)
	switch {
	case apierrors.IsNotFound(err):
		p.unbindHealth("slot EdgeService missing")
		p.setSlotServing(false, "slot EdgeService missing")
		return fmt.Errorf("slot EdgeService %s not found", key)
	case err != nil:
		return err
	}
	if err := p.checkSlotService(&svc); err != nil {
		p.unbindHealth("slot EdgeService refused")
		p.setSlotServing(false, "slot EdgeService refused")
		if p.setSlotRefusal(err.Error()) {
			p.log.Error("slot EdgeService refused", "service", key, "error", err)
		}
		return err
	}
	if svc.UID != p.slot.svcUID {
		p.unbindHealth("slot EdgeService replaced")
		if p.slot.svcUID != "" {
			if err := p.deleteSlotAttachment(ctx); err != nil {
				return err
			}
		}
		p.slot.svcUID, p.slot.attUID = svc.UID, ""
		p.setSlotRefusal("")
	}
	att, err := p.ensureSlotAttachment(ctx)
	if err != nil {
		// An API error says nothing about the backend; keep the last
		// answer rather than releasing every shard on one failed read.
		return err
	}
	if att == nil {
		p.setSlotServing(false, "slot attachment not programmed")
		return nil
	}
	if err := p.bindHealth(ctx, att); err != nil {
		p.setReady(ctx, att, false, "DataPlaneFailed", err.Error())
		p.setSlotServing(false, "health port not served")
		return err
	}
	if p.currentLease() == nil {
		p.setReady(ctx, att, false, "AwaitingLease", "the slot attachment is Ready once the instance holds its lease")
	} else {
		p.setReady(ctx, att, true, "Serving", "the provider serves its slot")
	}
	serving, why, err := p.slotBackendServing(ctx, att)
	if err != nil {
		return err
	}
	p.setSlotServing(serving, why)
	return nil
}

// checkSlotService refuses a slot EdgeService of another provider, or of
// another slot than the pod's ordinal.
func (p *Provider) checkSlotService(svc *galacticv1alpha1.EdgeService) error {
	slot, ok := tailnet.SlotOf(svc)
	switch {
	case svc.Spec.ProviderRef.Name != p.cfg.Provider:
		return fmt.Errorf("slot EdgeService %s/%s grants provider %q", svc.Namespace, svc.Name,
			svc.Spec.ProviderRef.Name)
	case !ok || slot != p.cfg.Slot:
		return fmt.Errorf("%w: %s/%s is labelled %s=%q and this pod has ordinal %d", ErrWrongSlot, svc.Namespace,
			svc.Name, tailnet.SlotLabel, svc.Labels[tailnet.SlotLabel], p.cfg.Slot)
	case !svc.DeletionTimestamp.IsZero():
		return fmt.Errorf("slot EdgeService %s/%s is being deleted", svc.Namespace, svc.Name)
	}
	return nil
}

// ensureSlotAttachment reads the slot attachment, creating it when missing.
// It returns nil while the attachment is not programmed on this node.
func (p *Provider) ensureSlotAttachment(ctx context.Context) (*galacticv1alpha1.EdgeAttachment, error) {
	name := p.slotAttachmentName()
	var att galacticv1alpha1.EdgeAttachment
	err := p.cfg.Client.Get(ctx, client.ObjectKey{Namespace: p.cfg.Pod.Namespace, Name: name}, &att)
	if apierrors.IsNotFound(err) {
		p.unbindHealth("slot attachment missing")
		p.setSlotServing(false, "slot attachment missing")
		key := p.slotServiceKey()
		created, err := provider.CreateAttachment(ctx, p.cfg.Client, &galacticv1alpha1.EdgeAttachment{
			ObjectMeta: metav1.ObjectMeta{Namespace: p.cfg.Pod.Namespace, Name: name},
			Spec: galacticv1alpha1.EdgeAttachmentSpec{
				ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: p.cfg.Provider},
				ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: key.Namespace, Name: key.Name,
					UID: string(p.slot.svcUID)},
				InstanceRef:     galacticv1alpha1.EdgeInstanceReference{Name: p.inst.Name},
				PodUID:          p.cfg.Pod.UID,
				ContractVersion: ContractVersion,
				Capabilities:    []galacticv1alpha1.EdgeCapability{{Name: SocketAccess, Version: capabilityVersion}},
			},
		})
		if err != nil {
			return nil, fmt.Errorf("request slot attachment %s: %w", name, err)
		}
		p.slot.attUID = created.UID
		p.log.Info("slot attachment requested", "attachment", name, "service", key)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := att.Spec
	if s.PodUID != p.cfg.Pod.UID || s.ProviderRef.Name != p.cfg.Provider || s.ServiceRef.UID != string(p.slot.svcUID) ||
		s.InstanceRef.Name != p.inst.Name {
		p.unbindHealth("slot attachment name taken")
		p.setSlotServing(false, "slot attachment name taken")
		return nil, fmt.Errorf("%w: EdgeAttachment %s names pod %q and service %q", provider.ErrNameTaken, att.Name,
			s.PodUID, s.ServiceRef.UID)
	}
	if p.slot.attUID != att.UID {
		p.unbindHealth("slot attachment replaced")
		p.slot.attUID = att.UID
	}
	if c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentAdmitted); c != nil &&
		c.Status == metav1.ConditionFalse {
		p.unbindHealth("slot attachment refused")
		if p.setSlotRefusal(c.Reason) {
			p.log.Warn("slot attachment refused", "attachment", att.Name, "reason", c.Reason, "message", c.Message)
		}
		return nil, nil
	}
	p.setSlotRefusal("")
	if att.DeletionTimestamp != nil ||
		!meta.IsStatusConditionTrue(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentProgrammed) {
		p.unbindHealth("slot attachment not programmed")
		p.setReady(ctx, &att, false, "NotProgrammed", "waiting for galactic-edge to program the attachment")
		return nil, nil
	}
	return &att, nil
}

// bindHealth serves the health port on the attachment's address in its pod
// VRF, keeping a binding that still matches.
func (p *Provider) bindHealth(ctx context.Context, att *galacticv1alpha1.EdgeAttachment) error {
	addr, err := netip.ParseAddr(att.Status.Address)
	switch {
	case att.Status.NodeName != p.cfg.Pod.Node:
		return fmt.Errorf("the slot attachment is on node %q, not this pod's", att.Status.NodeName)
	case att.Status.PodVRF == "":
		return errors.New("the slot attachment is programmed without a pod VRF")
	case err != nil:
		return fmt.Errorf("slot attachment address %q: %w", att.Status.Address, err)
	}
	key := att.Status.PodVRF + "/" + addr.String()
	if p.slot.health != nil && p.slot.health.key == key {
		return nil
	}
	p.unbindHealth("slot attachment reprogrammed")
	ln, err := p.cfg.SlotListener.ListenHealth(ctx, att.Status.PodVRF, addr, p.cfg.SlotListener.HealthPort)
	if err != nil {
		return fmt.Errorf("listen on the health port: %w", err)
	}
	go serveHealth(ln)
	p.mu.Lock()
	p.slot.health = &healthBinding{key: key, ln: ln}
	p.mu.Unlock()
	p.log.Info("serving the slot health port", "vrf", att.Status.PodVRF, "address", addr,
		"port", p.cfg.SlotListener.HealthPort)
	return nil
}

func (p *Provider) unbindHealth(reason string) {
	p.mu.Lock()
	b := p.slot.health
	p.slot.health = nil
	p.mu.Unlock()
	if b != nil {
		b.close()
		p.log.Info("slot health port closed", "reason", reason)
	}
}

// slotBackendServing reports whether the slot's EdgeListener lists att as
// a serving backend, and why not when it does not.
func (p *Provider) slotBackendServing(ctx context.Context, att *galacticv1alpha1.EdgeAttachment) (bool, string,
	error) {
	key := p.slotServiceKey()
	var l galacticv1alpha1.EdgeListener
	err := p.cfg.Client.Get(ctx, key, &l)
	switch {
	case apierrors.IsNotFound(err):
		return false, "slot EdgeListener missing", nil
	case err != nil:
		return false, "", err
	case l.Spec.ServiceRef.Namespace != key.Namespace || l.Spec.ServiceRef.Name != key.Name:
		return false, "slot EdgeListener names another service", nil
	}
	want := att.Namespace + "/" + att.Name
	for _, b := range l.Status.Backends {
		if b.Attachment != want || (b.UID != "" && b.UID != string(att.UID)) {
			continue
		}
		if b.Serving {
			return true, "serving", nil
		}
		break
	}
	why := "this pod's backend is not serving"
	if c := meta.FindStatusCondition(l.Status.Conditions, galacticv1alpha1.EdgeListenerProgrammed); c != nil &&
		c.Status == metav1.ConditionFalse {
		why += ": " + c.Reason
	}
	return false, why, nil
}

// stopSlot reports the slot attachment not Ready and closes the health
// port, so the gateway sends the pod no new flows.
func (p *Provider) stopSlot(ctx context.Context) {
	if !p.cfg.SlotListener.enabled() {
		return
	}
	p.setSlotServing(false, "shutting down")
	if p.slot.svcUID != "" && p.inst != nil {
		var att galacticv1alpha1.EdgeAttachment
		if err := p.cfg.Client.Get(ctx, client.ObjectKey{Namespace: p.cfg.Pod.Namespace,
			Name: p.slotAttachmentName()}, &att); err == nil && att.UID == p.slot.attUID && att.DeletionTimestamp == nil {
			p.setReady(ctx, &att, false, "ShuttingDown", "the provider is shutting down")
		}
	}
	p.unbindHealth("shutting down")
}

// deleteSlotAttachment deletes the pod's attachment to the slot service
// last resolved, with its UID as a precondition.
func (p *Provider) deleteSlotAttachment(ctx context.Context) error {
	if p.slot.svcUID == "" {
		return nil
	}
	att := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: p.cfg.Pod.Namespace,
		Name: p.slotAttachmentName()}}
	var opts []client.DeleteOption
	if p.slot.attUID != "" {
		uid := p.slot.attUID
		opts = append(opts, client.Preconditions{UID: &uid})
	}
	err := p.cfg.Client.Delete(ctx, att, opts...)
	if apierrors.IsConflict(err) || client.IgnoreNotFound(err) == nil {
		return nil
	}
	return fmt.Errorf("delete slot attachment %s: %w", att.Name, err)
}
