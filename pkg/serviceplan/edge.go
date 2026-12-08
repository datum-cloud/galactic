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

func edgeAlias(consumer *cloud.VPCAttachment) string {
	return edgelink.AliasPrefix + consumer.Status.VPC + "." + string(consumer.UID)
}

func edgeConsumers(policy *network.ServiceRoutePolicy, endpoint *network.ServiceEndpoint, identity string, now time.Time, inputs []EdgeInputs) []*cloud.VPCAttachment {
	vpc := policy.Spec.ConsumerVPCRef
	if len(policy.Spec.EdgeServiceRefs) == 0 || identity == "" || vpc == nil || vpc.Name == "" || vpc.UID == "" || policy.Spec.Frontend == nil || policy.Spec.Authorization == nil || endpoint.Spec.Port != 53 || (endpoint.Spec.Protocol != "tcp" && endpoint.Spec.Protocol != "udp") {
		return nil
	}
	frontend, err := netip.ParseAddr(policy.Spec.Frontend.Address)
	if err != nil || !frontend.Is6() || frontend.Is4In6() {
		return nil
	}
	pins := map[edge.EdgeServiceReference]bool{}
	for _, ref := range policy.Spec.EdgeServiceRefs {
		if ref.Namespace == policy.Namespace && ref.Name != "" && ref.UID != "" {
			pins[edge.EdgeServiceReference(ref)] = true
		}
	}
	services := map[edge.EdgeServiceReference]*edge.EdgeService{}
	var result []*cloud.VPCAttachment
	for _, snapshot := range inputs {
		for index := range snapshot.Services {
			svc := &snapshot.Services[index]
			if !slices.Contains(svc.Spec.Capabilities, "PrefixReachability") || slices.Contains(svc.Spec.Capabilities, "PublicListener") ||
				(svc.Spec.ValidUntil != nil && !svc.Spec.ValidUntil.After(now)) {
				continue
			}
			key := edge.EdgeServiceReference{Namespace: svc.Namespace, Name: svc.Name, UID: string(svc.UID)}
			if pins[key] && svc.DeletionTimestamp == nil && svc.Spec.VPCRef.Name == vpc.Name && svc.Spec.VPCRef.UID == vpc.UID && svc.Spec.ProviderRef.Name != "" && slices.Contains(svc.Spec.Capabilities, "PacketAccess") && svc.Status.ObservedGeneration == svc.Generation && meta.IsStatusConditionTrue(svc.Status.Conditions, "Admitted") && meta.IsStatusConditionTrue(svc.Status.Conditions, "TrafficPolicyResolved") {
				services[key] = svc
			}
		}
	}
	for _, snapshot := range inputs {
		for index := range snapshot.Attachments {
			att := &snapshot.Attachments[index]
			handle, _ := edgelink.Handle(string(att.UID))
			if att.Spec.ContractVersion != "v1alpha1" || att.Name != "ea-"+att.Spec.PodUID+"-"+att.Spec.ServiceRef.UID ||
				att.Spec.InstanceRef.Name != "ei-"+att.Spec.PodUID || att.Status.PacketDevice != "gt"+handle {
				continue
			}
			svc := services[att.Spec.ServiceRef]
			if svc == nil || att.UID == "" || att.Namespace == "" || att.Name == "" || att.DeletionTimestamp != nil || att.Status.DrainDeadline != nil || att.Spec.PodUID == "" || att.Spec.PacketDevice == nil || att.Status.PacketDevice == "" || att.Spec.ProviderRef != svc.Spec.ProviderRef || !slices.Contains(att.Spec.Capabilities, edge.EdgeCapability{Name: "PacketAccess", Version: "v1"}) || att.Status.VPC != identity || att.Status.NodeName == "" || att.Status.HostLink != edgelink.HostName(identity, string(att.UID)) {
				continue
			}
			cond := att.Status.Conditions
			if !meta.IsStatusConditionTrue(cond, "Admitted") || !meta.IsStatusConditionTrue(cond, "Allocated") || !meta.IsStatusConditionTrue(cond, "Programmed") || !meta.IsStatusConditionTrue(cond, "Ready") || meta.IsStatusConditionTrue(cond, "Draining") || meta.IsStatusConditionTrue(cond, "Released") {
				continue
			}
			addr, err := netip.ParseAddr(att.Status.Address)
			pool, poolErr := netip.ParsePrefix(svc.Spec.ClientPool)
			if err != nil || !addr.Is6() || addr.Is4In6() || poolErr != nil || !pool.Contains(addr) || !slices.Contains(svc.Status.Allocations, edge.EdgeAllocation{Address: att.Status.Address, Attachment: att.Namespace + "/" + att.Name, AttachmentUID: string(att.UID)}) {
				continue
			}
			result = append(result, &cloud.VPCAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: svc.Namespace, Name: "edge:" + att.Namespace + "/" + att.Name, UID: att.UID, Generation: att.Generation}, Spec: cloud.VPCAttachmentSpec{VPC: cloud.VPCRef{Name: vpc.Name}}, Status: cloud.VPCAttachmentStatus{VPC: identity, Node: att.Status.NodeName, HostInterface: att.Status.HostLink, PodSubnet: addr.String() + "/128", VPCAttachment: string(att.UID)}})
		}
	}
	return sortedAttachments(result)
}
