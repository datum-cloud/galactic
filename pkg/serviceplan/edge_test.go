package serviceplan

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cloud "go.datum.net/galactic/api/cloud/v1alpha1"
	network "go.datum.net/galactic/api/network/v1alpha1"
	edge "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/pkg/edgelink"
)

const testEdgeNode = "edge-node"

const testEdgeIdentity = "abc"

func gatewayFixture() (*network.ServiceRoutePolicy, *network.ServiceEndpoint, EdgeInputs) {
	policy, endpoint := testPolicyAndEndpoint(network.ServiceEndpointDeliveryModePreferNodeLocal)
	pin := network.ServiceRouteEdgeServiceReference{
		Namespace: policy.Namespace,
		Name:      "gateway",
		UID:       "grant-uid",
	}
	policy.Spec.EdgeServiceRefs = []network.ServiceRouteEdgeServiceReference{pin}
	policy.Spec.Authorization = &network.ServiceRouteAuthorization{Persistent: true}
	policy.Spec.ConsumerVPCRef = &network.ServiceRouteVPCReference{Name: eligibilityNamespace, UID: "tenant-uid"}
	policy.Spec.Frontend = &network.ServiceRouteFrontend{Address: "fd00:aa::1"}
	provider := edge.EdgeProviderReference{Name: "packet-provider"}
	addr := "fd00:7::4"
	const attName = "ea-pod-grant-uid"
	conditions := func(names ...string) []metav1.Condition {
		all := make([]metav1.Condition, 0, len(names))
		for _, name := range names {
			all = append(all, metav1.Condition{Type: name, Status: metav1.ConditionTrue, ObservedGeneration: 1})
		}
		return all
	}
	svc := edge.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Namespace: pin.Namespace, Name: pin.Name, UID: "grant-uid", Generation: 1},
		Spec: edge.EdgeServiceSpec{
			ProviderRef:  provider,
			VPCRef:       edge.EdgeVPCReference{Name: eligibilityNamespace, UID: "tenant-uid"},
			Capabilities: []string{packetAccess, "PrefixReachability"},
			ClientPool:   "fd00:7::/112",
		},
		Status: edge.EdgeServiceStatus{
			ObservedGeneration: 1,
			Conditions:         conditions("Admitted", "TrafficPolicyResolved"),
			Allocations: []edge.EdgeAllocation{
				{Address: addr, Attachment: "providers/" + attName, AttachmentUID: "attachment-uid"},
			},
		},
	}
	handle, _ := edgelink.Handle("attachment-uid")
	att := edge.EdgeAttachment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  "providers",
			Name:       attName,
			UID:        "attachment-uid",
			Generation: 1,
		},
		Spec: edge.EdgeAttachmentSpec{
			InstanceRef:     edge.EdgeInstanceReference{Name: "ei-pod"},
			PodUID:          "pod",
			ProviderRef:     provider,
			ServiceRef:      edge.EdgeServiceReference(pin),
			ContractVersion: "v1alpha1",
			Capabilities:    []edge.EdgeCapability{{Name: packetAccess, Version: "v1"}},
			PacketDevice:    &edge.EdgePacketDevice{},
		},
		Status: edge.EdgeAttachmentStatus{
			VPC:          testEdgeIdentity,
			Address:      addr,
			NodeName:     testEdgeNode,
			HostLink:     edgelink.HostName(testEdgeIdentity, "attachment-uid"),
			PacketDevice: "gt" + handle,
			Conditions:   conditions("Allocated", "Admitted", "Programmed", "Ready"),
		},
	}
	return policy, endpoint, EdgeInputs{
		Services:    []edge.EdgeService{svc},
		Attachments: []edge.EdgeAttachment{att},
	}
}

func TestPacketEdgeProgramming(t *testing.T) {
	policy, endpoint, inputs := gatewayFixture()
	consumer := inputs.Attachments[0]
	producer := readyAttachment(
		"svc",
		"backend",
		"producer-uid",
		testEdgeNode,
		"producer0",
		testLabels(testProducerLabel, "yes"),
	)
	attachments := []*cloud.VPCAttachment{producer}
	options := CompileOptions{ConsumerVPCIdentity: testEdgeIdentity, Edge: inputs}
	sid := func(*cloud.VPCAttachment) (net.IP, error) { return net.ParseIP("fd00::1"), nil }
	protocols := []network.NetworkServiceProtocol{network.NetworkServiceProtocolUDP, network.NetworkServiceProtocolTCP}
	for _, protocol := range protocols {
		endpoint.Spec.Protocol = protocol
		endpoint.Spec.Port = 8443
		policy.Spec.ProtocolPorts = []network.ServiceRouteProtocolPort{
			{Protocol: protocol, Port: endpoint.Spec.Port},
		}
		producer.Status.Node = testEdgeNode
		local, err := CompileWithOptions(policy, endpoint, attachments, testEdgeNode, sid, options)
		if err != nil || len(local) != 1 || !slices.Equal(local[0].Ports, policy.Spec.ProtocolPorts) ||
			local[0].Kind != RouteIntentLocal ||
			local[0].ConsumerNextHop.String() != consumer.Status.Address ||
			local[0].ConsumerDevice != consumer.Status.HostLink {
			t.Fatalf("%s local: %+v %v", protocol, local, err)
		}
		producer.Status.Node = "backend-node"
		request, err := CompileWithOptions(policy, endpoint, attachments, testEdgeNode, sid, options)
		if err != nil || len(request) != 1 || request[0].Kind != RouteIntentRemoteConsumer {
			t.Fatalf("remote consumer: %+v %v", request, err)
		}
		reply, err := CompileWithOptions(policy, endpoint, attachments, "backend-node", sid, options)
		if err != nil || len(reply) != 1 || reply[0].Kind != RouteIntentRemoteProducer ||
			reply[0].GrantID != request[0].GrantID {
			t.Fatalf("remote producer: %+v %v", reply, err)
		}
		plan, err := ProgrammingPlan(policy, endpoint, attachments, testEdgeIdentity, inputs)
		if err != nil || !slices.Equal(plan.Nodes, []string{"backend-node", testEdgeNode}) {
			t.Fatalf("plan: %+v %v", plan, err)
		}
		inputs.Attachments[0].Status.NodeName = "replacement-node"
		replacement, err := ProgrammingPlan(policy, endpoint, attachments, testEdgeIdentity, inputs)
		if err != nil || replacement.InputDigest == plan.InputDigest {
			t.Fatalf("unchanged replacement digest: %v", err)
		}
		inputs.Attachments[0].Status.NodeName = testEdgeNode
	}
}

func TestPacketEdgeRejectsUndeclaredTuple(t *testing.T) {
	policy, endpoint, inputs := gatewayFixture()
	endpoint.Spec.Port = 8443
	producer := readyAttachment(
		"svc",
		"backend",
		"producer-uid",
		testEdgeNode,
		"producer0",
		testLabels(testProducerLabel, "yes"),
	)
	attachments := []*cloud.VPCAttachment{producer}
	for _, tuple := range []network.ServiceRouteProtocolPort{
		{Protocol: network.NetworkServiceProtocolUDP, Port: 8444},
		{Protocol: network.NetworkServiceProtocolTCP, Port: 8443},
		{Protocol: network.NetworkServiceProtocolUDP, Port: 0},
	} {
		policy.Spec.ProtocolPorts = []network.ServiceRouteProtocolPort{tuple}
		intents, err := CompileWithOptions(
			policy,
			endpoint,
			attachments,
			testEdgeNode,
			nil,
			CompileOptions{ConsumerVPCIdentity: testEdgeIdentity, Edge: inputs},
		)
		if err == nil || len(intents) != 0 {
			t.Fatalf("granted %+v: %+v", tuple, intents)
		}
		if _, err := ProgrammingPlan(policy, endpoint, attachments, testEdgeIdentity, inputs); err == nil {
			t.Fatalf("acknowledged %+v", tuple)
		}
	}
}

func TestPacketEdgeWithdrawsIneligibleConsumers(t *testing.T) {
	cases := map[string]func(*network.ServiceRoutePolicy, *EdgeInputs){
		"no opt-in":       func(p *network.ServiceRoutePolicy, _ *EdgeInputs) { p.Spec.EdgeServiceRefs = nil },
		"other project":   func(p *network.ServiceRoutePolicy, _ *EdgeInputs) { p.Namespace = "other-project" },
		"new service UID": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Services[0].UID = "replacement" },
		"new VPC UID":     func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Services[0].Spec.VPCRef.UID = "other-vpc" },
		"provider mismatch": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
			e.Attachments[0].Spec.ProviderRef.Name = "other-provider"
		},
		"wrong attachment VPC with correct host link": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
			e.Attachments[0].Status.VPC = "wrong-identity"
		},
		"public listener": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
			e.Services[0].Spec.Capabilities = append(e.Services[0].Spec.Capabilities, "PublicListener")
		},
		"socket only":  func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments[0].Spec.Capabilities = nil },
		"unprogrammed": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments[0].Status.Conditions = nil },
		"draining": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
			e.Attachments[0].Status.Conditions = append(
				e.Attachments[0].Status.Conditions,
				metav1.Condition{Type: "Draining", Status: metav1.ConditionTrue},
			)
		},
		"misbound host link": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
			e.Attachments[0].Status.HostLink = "workload0"
		},
		"reallocated address": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) {
			e.Services[0].Status.Allocations[0].AttachmentUID = "new"
		},
		"removed attachment": func(_ *network.ServiceRoutePolicy, e *EdgeInputs) { e.Attachments = nil },
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			policy, endpoint, inputs := gatewayFixture()
			modify(policy, &inputs)
			producer := readyAttachment(
				"svc",
				"backend",
				"producer-uid",
				testEdgeNode,
				"producer0",
				testLabels(testProducerLabel, "yes"),
			)
			attachments := []*cloud.VPCAttachment{producer}
			intents, err := CompileWithOptions(
				policy,
				endpoint,
				attachments,
				testEdgeNode,
				nil,
				CompileOptions{ConsumerVPCIdentity: testEdgeIdentity, Edge: inputs},
			)
			if err != nil || len(intents) != 0 {
				t.Fatalf("granted: %+v %v", intents, err)
			}
			_, err = ProgrammingPlanAt(policy, endpoint, attachments, testEdgeIdentity, time.Now(), inputs)
			if !errors.Is(err, ErrNoEligibleConsumers) {
				t.Fatalf("readiness: %v", err)
			}
		})
	}
}
