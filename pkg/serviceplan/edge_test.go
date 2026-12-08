package serviceplan

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	cloud "go.datum.net/galactic/api/cloud/v1alpha1"
	network "go.datum.net/galactic/api/network/v1alpha1"
	edge "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/pkg/edgelink"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func gatewayFixture() (*network.ServiceRoutePolicy, *network.ServiceEndpoint, EdgeInputs) {
	policy, endpoint := testPolicyAndEndpoint(network.ServiceEndpointDeliveryModePreferNodeLocal)
	pin := network.ServiceRouteEdgeServiceReference{Namespace: policy.Namespace, Name: "gateway", UID: "grant-uid"}
	policy.Spec.EdgeServiceRefs = []network.ServiceRouteEdgeServiceReference{pin}
	policy.Spec.Authorization = &network.ServiceRouteAuthorization{Persistent: true}
	policy.Spec.ConsumerVPCRef = &network.ServiceRouteVPCReference{Name: "tenant", UID: "tenant-uid"}
	policy.Spec.Frontend = &network.ServiceRouteFrontend{Address: "fd00:aa::53"}
	provider := edge.EdgeProviderReference{Name: "masque"}
	addr := "fd00:7::4"
	const attName = "ea-pod-grant-uid"
	conditions := func(names ...string) []metav1.Condition {
		var all []metav1.Condition
		for _, name := range names {
			all = append(all, metav1.Condition{Type: name, Status: metav1.ConditionTrue, ObservedGeneration: 1})
		}
		return all
	}
	svc := edge.EdgeService{ObjectMeta: metav1.ObjectMeta{Namespace: pin.Namespace, Name: pin.Name, UID: "grant-uid", Generation: 1}, Spec: edge.EdgeServiceSpec{ProviderRef: provider, VPCRef: edge.EdgeVPCReference{Name: "tenant", UID: "tenant-uid"}, Capabilities: []string{"PacketAccess", "PrefixReachability"}, ClientPool: "fd00:7::/112"}, Status: edge.EdgeServiceStatus{ObservedGeneration: 1, Conditions: conditions("Admitted", "TrafficPolicyResolved"), Allocations: []edge.EdgeAllocation{{Address: addr, Attachment: "providers/" + attName, AttachmentUID: "attachment-uid"}}}}
	handle, _ := edgelink.Handle("attachment-uid")
	att := edge.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: "providers", Name: attName, UID: "attachment-uid", Generation: 1}, Spec: edge.EdgeAttachmentSpec{InstanceRef: edge.EdgeInstanceReference{Name: "ei-pod"}, PodUID: "pod", ProviderRef: provider, ServiceRef: edge.EdgeServiceReference(pin), ContractVersion: "v1alpha1", Capabilities: []edge.EdgeCapability{{Name: "PacketAccess", Version: "v1"}}, PacketDevice: &edge.EdgePacketDevice{}}, Status: edge.EdgeAttachmentStatus{VPC: "abc", Address: addr, NodeName: "edge-node", HostLink: edgelink.HostName("abc", "attachment-uid"), PacketDevice: "gt" + handle, Conditions: conditions("Allocated", "Admitted", "Programmed", "Ready")}}
	return policy, endpoint, EdgeInputs{Services: []edge.EdgeService{svc}, Attachments: []edge.EdgeAttachment{att}}
}

func TestGatewayDNSProgramming(t *testing.T) {
	policy, endpoint, inputs := gatewayFixture()
	consumer := inputs.Attachments[0]
	producer := readyAttachment("svc", "dns", "producer-uid", "edge-node", "producer0", testLabels(testProducerLabel, "yes"))
	attachments := []*cloud.VPCAttachment{producer}
	options := CompileOptions{ConsumerVPCIdentity: "abc", Edge: inputs}
	sid := func(*cloud.VPCAttachment) (net.IP, error) { return net.ParseIP("fd00::1"), nil }
	for _, protocol := range []network.NetworkServiceProtocol{"udp", "tcp"} {
		endpoint.Spec.Protocol = protocol
		producer.Status.Node = "edge-node"
		local, err := CompileWithOptions(policy, endpoint, attachments, "edge-node", sid, options)
		if err != nil || len(local) != 1 || local[0].Kind != RouteIntentLocal || local[0].ConsumerNextHop.String() != consumer.Status.Address || local[0].ConsumerDevice != consumer.Status.HostLink {
			t.Fatalf("%s local: %+v %v", protocol, local, err)
		}
		producer.Status.Node = "resolver-node"
		request, err := CompileWithOptions(policy, endpoint, attachments, "edge-node", sid, options)
		if err != nil || len(request) != 1 || request[0].Kind != RouteIntentRemoteConsumer {
			t.Fatalf("remote consumer: %+v %v", request, err)
		}
		reply, err := CompileWithOptions(policy, endpoint, attachments, "resolver-node", sid, options)
		if err != nil || len(reply) != 1 || reply[0].Kind != RouteIntentRemoteProducer || reply[0].GrantID != request[0].GrantID {
			t.Fatalf("remote producer: %+v %v", reply, err)
		}
		plan, err := ProgrammingPlan(policy, endpoint, attachments, "abc", inputs)
		if err != nil || !slices.Equal(plan.Nodes, []string{"edge-node", "resolver-node"}) {
			t.Fatalf("plan: %+v %v", plan, err)
		}
		inputs.Attachments[0].Status.NodeName = "replacement-node"
		replacement, err := ProgrammingPlan(policy, endpoint, attachments, "abc", inputs)
		if err != nil || replacement.InputDigest == plan.InputDigest {
			t.Fatalf("unchanged replacement digest: %v", err)
		}
		inputs.Attachments[0].Status.NodeName = "edge-node"
	}
}

func TestGatewayDNSWithdrawsIneligibleConsumers(t *testing.T) {
	cases := map[string]func(*network.ServiceRoutePolicy, *EdgeInputs){"no opt-in": func(p *network.ServiceRoutePolicy, _ *EdgeInputs) { p.Spec.EdgeServiceRefs = nil }, "other project": func(p *network.ServiceRoutePolicy, _ *EdgeInputs) { p.Namespace = "other" }, "new service UID": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Services[0].UID = "replacement" }, "new VPC UID": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Services[0].Spec.VPCRef.UID = "other" }, "provider mismatch": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments[0].Spec.ProviderRef.Name = "other" }, "socket only": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments[0].Spec.Capabilities = nil }, "unprogrammed": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments[0].Status.Conditions = nil }, "draining": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
		e.Attachments[0].Status.Conditions = append(e.Attachments[0].Status.Conditions, metav1.Condition{Type: "Draining", Status: metav1.ConditionTrue})
	}, "misbound host link": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments[0].Status.HostLink = "workload0" }, "reallocated address": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
		e.Services[0].Status.Allocations[0].AttachmentUID = "new"
	}, "removed attachment": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments = nil }}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			policy, endpoint, inputs := gatewayFixture()
			modify(policy, &inputs)
			producer := readyAttachment("svc", "dns", "producer-uid", "edge-node", "producer0", testLabels(testProducerLabel, "yes"))
			attachments := []*cloud.VPCAttachment{producer}
			intents, err := CompileWithOptions(policy, endpoint, attachments, "edge-node", nil, CompileOptions{ConsumerVPCIdentity: "abc", Edge: inputs})
			if err != nil || len(intents) != 0 {
				t.Fatalf("granted: %+v %v", intents, err)
			}
			_, err = ProgrammingPlanAt(policy, endpoint, attachments, "abc", time.Now(), inputs)
			if !errors.Is(err, ErrNoEligibleConsumers) {
				t.Fatalf("readiness: %v", err)
			}
		})
	}
}
