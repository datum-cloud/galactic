package serviceplan

import (
	"net/netip"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cloud "go.datum.net/galactic/api/cloud/v1alpha1"
	network "go.datum.net/galactic/api/network/v1alpha1"
	edge "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/pkg/edgelink"
)

type EdgeInputs struct {
	Services    []edge.EdgeService
	Attachments []edge.EdgeAttachment
}

func consumerAlias(consumer *cloud.VPCAttachment, isEdge bool) string {
	if !isEdge {
		return ""
	}
	return edgelink.AliasPrefix + consumer.Status.VPC + "." + string(consumer.UID)
}

const packetAccess = "PacketAccess"

func edgeConsumers(policy *network.ServiceRoutePolicy, endpoint *network.ServiceEndpoint,
	identity string, now time.Time, inputs []EdgeInputs,
) []*cloud.VPCAttachment {
	vpc := policy.Spec.ConsumerVPCRef
	if len(policy.Spec.EdgeServiceRefs) == 0 || identity == "" || vpc == nil || vpc.Name == "" || vpc.UID == "" ||
		policy.Spec.Frontend == nil || policy.Spec.Authorization == nil {
		return nil
	}
	frontend, err := netip.ParseAddr(policy.Spec.Frontend.Address)
	if err != nil || !frontend.Is6() || frontend.Is4In6() {
		return nil
	}
	if _, err := servicePorts(policy, endpoint); err != nil {
		return nil
	}
	pins := map[edge.EdgeServiceReference]bool{}
	for _, ref := range policy.Spec.EdgeServiceRefs {
		if ref.Namespace == policy.Namespace && ref.Name != "" && ref.UID != "" {
			pins[edge.EdgeServiceReference(ref)] = true
		}
	}
	services := map[edge.EdgeServiceReference]*edge.EdgeService{}
	for _, snapshot := range inputs {
		for index := range snapshot.Services {
			svc := &snapshot.Services[index]
			key := edge.EdgeServiceReference{Namespace: svc.Namespace, Name: svc.Name, UID: string(svc.UID)}
			if pins[key] && eligibleEdgeService(svc, vpc, now) {
				services[key] = svc
			}
		}
	}
	var result []*cloud.VPCAttachment
	for _, snapshot := range inputs {
		for index := range snapshot.Attachments {
			att := &snapshot.Attachments[index]
			svc := services[att.Spec.ServiceRef]
			if svc != nil && eligibleEdgeAttachment(att, svc, identity) {
				result = append(result, edgeConsumerAttachment(att, svc, identity))
			}
		}
	}
	return sortedAttachments(result)
}

func eligibleEdgeService(svc *edge.EdgeService, vpc *network.ServiceRouteVPCReference, now time.Time) bool {
	caps := svc.Spec.Capabilities
	return svc.DeletionTimestamp == nil && (svc.Spec.ValidUntil == nil || svc.Spec.ValidUntil.After(now)) &&
		svc.Spec.VPCRef.Name == vpc.Name && svc.Spec.VPCRef.UID == vpc.UID && svc.Spec.ProviderRef.Name != "" &&
		slices.Contains(caps, packetAccess) && slices.Contains(caps, "PrefixReachability") &&
		!slices.Contains(caps, "PublicListener") &&
		svc.Status.ObservedGeneration == svc.Generation && meta.IsStatusConditionTrue(svc.Status.Conditions, "Admitted") &&
		meta.IsStatusConditionTrue(svc.Status.Conditions, "TrafficPolicyResolved")
}

func eligibleEdgeAttachment(att *edge.EdgeAttachment, svc *edge.EdgeService, identity string) bool {
	handle, _ := edgelink.Handle(string(att.UID))
	if att.UID == "" || att.Namespace == "" || att.Spec.PodUID == "" || att.Spec.ContractVersion != "v1alpha1" ||
		att.Name != "ea-"+att.Spec.PodUID+"-"+att.Spec.ServiceRef.UID ||
		att.Spec.InstanceRef.Name != "ei-"+att.Spec.PodUID ||
		att.Spec.PacketDevice == nil || att.Status.PacketDevice != "gt"+handle ||
		att.Spec.ProviderRef != svc.Spec.ProviderRef ||
		!slices.Contains(att.Spec.Capabilities, edge.EdgeCapability{Name: packetAccess, Version: "v1"}) ||
		att.Status.VPC != identity || att.Status.NodeName == "" ||
		att.Status.HostLink != edgelink.HostName(identity, string(att.UID)) {
		return false
	}
	cond := att.Status.Conditions
	if att.DeletionTimestamp != nil || att.Status.DrainDeadline != nil ||
		meta.IsStatusConditionTrue(cond, "Draining") ||
		meta.IsStatusConditionTrue(cond, "Released") {
		return false
	}
	for _, required := range []string{"Admitted", "Allocated", "Programmed", "Ready"} {
		if !meta.IsStatusConditionTrue(cond, required) {
			return false
		}
	}
	addr, err := netip.ParseAddr(att.Status.Address)
	pool, poolErr := netip.ParsePrefix(svc.Spec.ClientPool)
	allocation := edge.EdgeAllocation{
		Address:       att.Status.Address,
		Attachment:    att.Namespace + "/" + att.Name,
		AttachmentUID: string(att.UID),
	}
	return err == nil && addr.Is6() && !addr.Is4In6() && poolErr == nil && pool.Contains(addr) &&
		slices.Contains(svc.Status.Allocations, allocation)
}

func edgeConsumerAttachment(
	att *edge.EdgeAttachment,
	svc *edge.EdgeService,
	identity string,
) *cloud.VPCAttachment {
	return &cloud.VPCAttachment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  svc.Namespace,
			Name:       "edge:" + att.Namespace + "/" + att.Name,
			UID:        att.UID,
			Generation: att.Generation,
		},
		Spec: cloud.VPCAttachmentSpec{VPC: cloud.VPCRef{Name: svc.Spec.VPCRef.Name}},
		Status: cloud.VPCAttachmentStatus{
			VPC:           identity,
			Node:          att.Status.NodeName,
			HostInterface: att.Status.HostLink,
			PodSubnet:     netip.MustParseAddr(att.Status.Address).String() + "/128",
			VPCAttachment: string(att.UID),
		},
	}
}
