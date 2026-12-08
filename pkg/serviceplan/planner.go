// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package serviceplan decides how a ServiceRoutePolicy's consumers reach its
// ServiceEndpoint's producers: which producer, or set of producers, serves each
// consumer, and which nodes must program each half of that path. Galactic's
// routers compile their node-local route intents with it, and ProgrammingPlan
// gives other controllers the same answer, so a controller that waits for a
// service path to be programmed waits for the same nodes the routers program.
//
// The plan for a Spread endpoint depends on producer health. Pass every
// endpoint through WithProducerReports first, with the
// ServiceEndpointProducerReports of the endpoint's namespace, so the plan reads
// the same reports the routers do; it returns other endpoints unchanged.
//
// The route intents Compile returns are exported because the routers'
// datapath consumes them. Controllers outside Galactic should depend only on
// ProgrammingPlan and the producer report helpers.
package serviceplan

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"slices"
	"sort"
	"time"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// RouteIntentKind says which half of a service path a RouteIntent installs.
type RouteIntentKind string

const (
	// RouteIntentLocal sends a consumer to one producer on its own node.
	RouteIntentLocal RouteIntentKind = "Local"
	// RouteIntentLocalSet sends a consumer to the producer set on its own
	// node.
	RouteIntentLocalSet RouteIntentKind = "LocalSet"
	// RouteIntentRemoteConsumer is the consumer's node's half of a path to a
	// producer on another node.
	RouteIntentRemoteConsumer RouteIntentKind = "RemoteConsumer"
	// RouteIntentRemoteProducer is the producer's node's half of a path from
	// a consumer on another node.
	RouteIntentRemoteProducer RouteIntentKind = "RemoteProducer"
)

// ServiceGrantID identifies the grant that authorizes one remote
// consumer-producer pair.
type ServiceGrantID [16]byte

// RouteIntent is one node's half of an attachment-scoped service path.
type RouteIntent struct {
	Attachment              types.NamespacedName
	ProducerAttachment      types.NamespacedName
	Kind                    RouteIntentKind
	Service                 *net.IPNet
	Frontend                *net.IPNet
	ConsumerDevice          string
	ConsumerEdgeAlias       string
	ServiceDevice           string
	ConsumerNextHop         net.IP
	ServiceNextHop          net.IP
	ServiceSID              net.IP
	ConsumerSID             net.IP
	GrantID                 ServiceGrantID
	AuthorizationValidUntil time.Time
	Ports                   []networkv1alpha1.ServiceRouteProtocolPort
	// Producers holds every producer on the consumer's node for a
	// RouteIntentLocalSet intent, ordered by attachment name. It is empty for
	// every other kind.
	Producers []ProducerTarget
}

// UnresolvedNextHop reports whether the intent delivers to a consumer
// attachment but has no next hop for it, because the attachment's PodSubnet
// is missing or of the other address family. Such a path forwards to the
// destination address instead, which leaves IPv4 services and attachments
// with several subnets unreachable.
func (intent RouteIntent) UnresolvedNextHop() bool {
	return intent.Kind != RouteIntentRemoteProducer && intent.ConsumerNextHop == nil
}

// IntentSlot identifies one intent among a node's intents for a policy. A node
// holds at most one intent for a consumer's own half, but may hold several
// producer halves for it, one per producer that accepts the consumer.
type IntentSlot struct {
	Attachment types.NamespacedName
	// Producer is the producer attachment of a RouteIntentRemoteProducer
	// intent, and empty for every other kind.
	Producer types.NamespacedName
}

// Slot returns the slot intent occupies.
func (intent RouteIntent) Slot() IntentSlot {
	slot := IntentSlot{Attachment: intent.Attachment}
	if intent.Kind == RouteIntentRemoteProducer {
		slot.Producer = intent.ProducerAttachment
	}
	return slot
}

// ProducerTarget is one member of a LocalSet intent's producer set.
type ProducerTarget struct {
	Attachment types.NamespacedName
	Device     string
	NextHop    net.IP
	// Draining keeps the producer's existing flows and replies but gives it
	// no new flow.
	Draining bool
	// HealthSince is when the producer's node reached its current health
	// decision, or zero when it reports none. A producer whose interface was
	// recreated after this decision is held from new flows until its node
	// decides again, since the decision was about the interface's predecessor.
	HealthSince time.Time
}

// SIDResolver returns the SRv6 SID that reaches an attachment's VPC on its node.
type SIDResolver func(*cloudv1alpha1.VPCAttachment) (net.IP, error)

// DependencyNotReadyError reports a valid policy whose node-local routing
// dependencies are not ready yet. It is distinct from a policy validation
// failure because every Galactic node reconciles the same status object while
// only participating nodes need to resolve a given attachment SID.
type DependencyNotReadyError struct{ Err error }

func (e *DependencyNotReadyError) Error() string { return e.Err.Error() }
func (e *DependencyNotReadyError) Unwrap() error { return e.Err }

// SpreadPairing chooses the remote producer that a Spread endpoint's consumer
// is sent to when the consumer's node has no producer, or none that is
// usable (see selectProducers).
type SpreadPairing string

const (
	// SpreadPairingFirst sends every such consumer to the first producer by
	// namespace and name.
	SpreadPairingFirst SpreadPairing = "first"
	// SpreadPairingRendezvous spreads such consumers across the producers by
	// rendezvous hashing of the consumer's and each producer's UID.
	SpreadPairingRendezvous SpreadPairing = "rendezvous"
)

// spreadPairings lists every pairing a producer's node accepts a remote
// consumer under, whichever one the consumer's node uses.
var spreadPairings = []SpreadPairing{SpreadPairingFirst, SpreadPairingRendezvous}

// ParseSpreadPairing returns the pairing named by value. An empty value is
// SpreadPairingFirst.
func ParseSpreadPairing(value string) (SpreadPairing, error) {
	switch pairing := SpreadPairing(value); pairing {
	case "":
		return SpreadPairingFirst, nil
	case SpreadPairingFirst, SpreadPairingRendezvous:
		return pairing, nil
	default:
		return "", fmt.Errorf("unknown Spread pairing %q, want %q or %q",
			value, SpreadPairingFirst, SpreadPairingRendezvous)
	}
}

// CompileOptions carries the optional inputs of CompileWithOptions.
type CompileOptions struct {
	Edge EdgeInputs
	// ConsumerVPCIdentity, when set, requires selected consumer attachments to
	// carry the live provider VPC's allocated status identity.
	ConsumerVPCIdentity string
	// SpreadPairing is the pairing this node's consumers use. Empty means
	// SpreadPairingFirst. A producer's node accepts a consumer under every
	// pairing, so nodes using different pairings still interoperate.
	SpreadPairing SpreadPairing
}

// Compile deterministically picks the ready producers for every selected
// consumer and emits only intent halves owned by localNode. A Single endpoint
// gets one producer per consumer; a Spread endpoint gets every producer on the
// consumer's node as one LocalSet intent, or one remote producer when
// DeliveryMode allows it and its node has none, or none that is usable while
// another node has an eligible producer.
func Compile(policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint,
	attachments []*cloudv1alpha1.VPCAttachment, localNode string, resolveSID SIDResolver,
) ([]RouteIntent, error) {
	return CompileWithOptions(policy, endpoint, attachments, localNode, resolveSID, CompileOptions{})
}

// CompileForConsumerVPC compiles a policy while requiring selected consumer
// attachments to carry the live provider VPC's allocated status identity.
func CompileForConsumerVPC(policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint,
	attachments []*cloudv1alpha1.VPCAttachment, localNode string, resolveSID SIDResolver, consumerVPCIdentity string,
) ([]RouteIntent, error) {
	return CompileWithOptions(policy, endpoint, attachments, localNode, resolveSID,
		CompileOptions{ConsumerVPCIdentity: consumerVPCIdentity})
}

// CompileWithOptions is Compile with the optional inputs in options.
func CompileWithOptions(policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint,
	attachments []*cloudv1alpha1.VPCAttachment, localNode string, resolveSID SIDResolver, options CompileOptions,
) ([]RouteIntent, error) {
	pairing, err := ParseSpreadPairing(string(options.SpreadPairing))
	if err != nil {
		return nil, err
	}
	return compile(
		policy,
		endpoint,
		attachments,
		localNode,
		resolveSID,
		options.ConsumerVPCIdentity,
		pairing,
		options.Edge,
	)
}

func compile(
	policy *networkv1alpha1.ServiceRoutePolicy,
	endpoint *networkv1alpha1.ServiceEndpoint,
	attachments []*cloudv1alpha1.VPCAttachment,
	localNode string,
	resolveSID SIDResolver,
	consumerVPCIdentity string,
	pairing SpreadPairing,
	edge EdgeInputs,
) ([]RouteIntent, error) {
	if policy == nil || endpoint == nil {
		return nil, errors.New("service route policy and endpoint are required")
	}
	if policy.Spec.Region != "" && endpoint.Spec.Region != "" && policy.Spec.Region != endpoint.Spec.Region {
		return nil, fmt.Errorf("policy region %q does not match endpoint region %q", policy.Spec.Region, endpoint.Spec.Region)
	}
	consumerSelector, err := metav1.LabelSelectorAsSelector(&policy.Spec.AttachmentSelector)
	if err != nil {
		return nil, fmt.Errorf("compile consumer attachment selector: %w", err)
	}
	service, err := hostPrefix(endpoint.Spec.Address)
	if err != nil {
		return nil, fmt.Errorf("parse service endpoint address: %w", err)
	}
	frontend := cloneIPNet(service)
	if policy.Spec.Frontend != nil {
		frontend, err = hostPrefix(policy.Spec.Frontend.Address)
		if err != nil {
			return nil, fmt.Errorf("parse service frontend address: %w", err)
		}
		if (frontend.IP.To4() == nil) != (service.IP.To4() == nil) {
			return nil, errors.New("service frontend and endpoint address families must match")
		}
	}
	ports, err := servicePorts(policy, endpoint)
	if err != nil {
		return nil, err
	}
	producers, err := producerCandidates(endpoint, attachments)
	if err != nil {
		return nil, err
	}
	if err := validateProducerTopology(endpoint, producers); err != nil {
		return nil, err
	}
	now := time.Now()
	health := producersHealth(endpoint, producers, now)
	healthSince := producersHealthSince(endpoint, producers, now)

	consumers := readyAttachments(attachments)
	edges := edgeConsumers(policy, endpoint, consumerVPCIdentity, now, []EdgeInputs{edge})
	workloads := len(consumers)
	consumers = append(consumers, edges...)
	intents := make([]RouteIntent, 0, len(consumers))
	for index, consumer := range consumers {
		if consumer.Status.HostInterface == "" ||
			!selectedConsumer(consumer, consumerSelector, index >= workloads) {
			continue
		}
		if !consumerMatchesVPC(policy, consumer, consumerVPCIdentity) {
			continue
		}
		local, producer := selectProducers(endpoint, consumer, producers, health, pairing)
		consumerKey := types.NamespacedName{Namespace: consumer.Namespace, Name: consumer.Name}
		alias := consumerAlias(consumer, index >= workloads)
		if len(local) != 0 {
			if consumer.Status.Node == localNode {
				intents = append(intents, RouteIntent{
					Attachment: consumerKey, Kind: RouteIntentLocalSet,
					Service:  cloneIPNet(service),
					Frontend: cloneIPNet(frontend), ConsumerDevice: consumer.Status.HostInterface,
					Ports:           clonePorts(ports),
					ConsumerNextHop: attachmentNextHop(consumer, service.IP), ConsumerEdgeAlias: alias,
					Producers: producerTargets(local, health, healthSince, service.IP),
				})
			}
			continue
		}
		if producer == nil {
			continue
		}
		producerKey := types.NamespacedName{Namespace: producer.Namespace, Name: producer.Name}
		if producer.Status.Node == consumer.Status.Node {
			if consumer.Status.Node == localNode {
				intents = append(intents, RouteIntent{
					Attachment: consumerKey, ProducerAttachment: producerKey, Kind: RouteIntentLocal,
					Service: cloneIPNet(service), Frontend: cloneIPNet(frontend), ConsumerDevice: consumer.Status.HostInterface,
					ServiceDevice: producer.Status.HostInterface, Ports: clonePorts(ports), ConsumerEdgeAlias: alias,
					ConsumerNextHop: attachmentNextHop(consumer, service.IP), ServiceNextHop: attachmentNextHop(producer, service.IP),
				})
			}
			continue
		}
		if resolveSID == nil {
			return nil, errors.New("remote service routing requires a SID resolver")
		}
		grantID, err := serviceGrantID(policy, endpoint, consumer, producer, ports)
		if err != nil {
			return nil, err
		}
		if consumer.Status.Node == localNode {
			serviceSID, err := resolveSID(producer)
			if err != nil {
				return nil, &DependencyNotReadyError{Err: fmt.Errorf(
					"resolve producer attachment %s SID: %w", producerKey, err)}
			}
			intents = append(intents, RouteIntent{
				Attachment: consumerKey, ProducerAttachment: producerKey, Kind: RouteIntentRemoteConsumer,
				Service: cloneIPNet(service), Frontend: cloneIPNet(frontend), ConsumerDevice: consumer.Status.HostInterface,
				ServiceSID: cloneIP(serviceSID), GrantID: grantID, Ports: clonePorts(ports),
				ConsumerNextHop: attachmentNextHop(consumer, service.IP), ConsumerEdgeAlias: alias,
			})
		}
		halves, err := producerHalves(policy, endpoint, consumer,
			acceptedProducers(endpoint, consumer, producers, health, producer), localNode, resolveSID,
			RouteIntent{Service: service, Frontend: frontend, Ports: ports})
		if err != nil {
			return nil, err
		}
		intents = append(intents, halves...)
	}
	setIntentAuthorization(policy, intents)
	sort.Slice(intents, func(i, j int) bool {
		if intents[i].Attachment != intents[j].Attachment {
			return intents[i].Attachment.String() < intents[j].Attachment.String()
		}
		if intents[i].Kind != intents[j].Kind {
			return intents[i].Kind < intents[j].Kind
		}
		return intents[i].ProducerAttachment.String() < intents[j].ProducerAttachment.String()
	})
	return intents, nil
}

// attachmentNextHop returns the guest address for a routed attachment subnet.
func attachmentNextHop(attachment *cloudv1alpha1.VPCAttachment, service net.IP) net.IP {
	ip, _, err := net.ParseCIDR(attachment.Status.PodSubnet)
	if err != nil || (ip.To4() == nil) != (service.To4() == nil) {
		return nil
	}
	return ip
}

// validateProducerTopology refuses a Single endpoint with two ready producers
// in one node and VPC, which its one-target route cannot tell apart, and a
// Spread endpoint with more producers on one node than a producer set holds.
func validateProducerTopology(endpoint *networkv1alpha1.ServiceEndpoint,
	producers []*cloudv1alpha1.VPCAttachment,
) error {
	if spread(endpoint) {
		perNode := make(map[string]int, len(producers))
		for _, producer := range producers {
			perNode[producer.Status.Node]++
			if perNode[producer.Status.Node] > networkv1alpha1.ServiceEndpointMaxProducersPerNode {
				return fmt.Errorf("service endpoint %s/%s selects more than %d ready producer attachments on node %q",
					endpoint.Namespace, endpoint.Name, networkv1alpha1.ServiceEndpointMaxProducersPerNode,
					producer.Status.Node)
			}
		}
		return nil
	}
	type producerLocation struct {
		node string
		vpc  string
	}
	seen := make(map[producerLocation]*cloudv1alpha1.VPCAttachment, len(producers))
	for _, producer := range producers {
		location := producerLocation{node: producer.Status.Node, vpc: producer.Status.VPC}
		if first, ok := seen[location]; ok {
			firstKey := types.NamespacedName{Namespace: first.Namespace, Name: first.Name}
			producerKey := types.NamespacedName{Namespace: producer.Namespace, Name: producer.Name}
			endpointKey := types.NamespacedName{Namespace: endpoint.Namespace, Name: endpoint.Name}
			return fmt.Errorf(
				"service endpoint %s selects multiple ready producer attachments %s and %s on node %q in VPC %q; "+
					"the direct endpoint dataplane cannot distinguish them",
				endpointKey, firstKey, producerKey, location.node, location.vpc,
			)
		}
		seen[location] = producer
	}
	return nil
}

// Producers returns the endpoint's ready producer attachments, ordered by
// namespace and name.
func Producers(endpoint *networkv1alpha1.ServiceEndpoint,
	attachments []*cloudv1alpha1.VPCAttachment,
) ([]*cloudv1alpha1.VPCAttachment, error) {
	return producerCandidates(endpoint, attachments)
}

func producerCandidates(endpoint *networkv1alpha1.ServiceEndpoint,
	attachments []*cloudv1alpha1.VPCAttachment,
) ([]*cloudv1alpha1.VPCAttachment, error) {
	if (endpoint.Spec.AttachmentRef == nil) == (endpoint.Spec.AttachmentSelector == nil) {
		return nil, fmt.Errorf(
			"service endpoint %s must set exactly one of attachmentRef or attachmentSelector", endpoint.Name,
		)
	}
	ready := readyAttachments(attachments)
	if endpoint.Spec.AttachmentRef != nil {
		key := types.NamespacedName{Namespace: endpoint.Spec.AttachmentRef.Namespace, Name: endpoint.Spec.AttachmentRef.Name}
		for _, attachment := range ready {
			if (types.NamespacedName{Namespace: attachment.Namespace, Name: attachment.Name}) == key &&
				attachment.Status.HostInterface != "" {
				return []*cloudv1alpha1.VPCAttachment{attachment}, nil
			}
		}
		return nil, nil
	}
	selector, err := metav1.LabelSelectorAsSelector(endpoint.Spec.AttachmentSelector)
	if err != nil {
		return nil, fmt.Errorf("compile service attachment selector: %w", err)
	}
	producers := make([]*cloudv1alpha1.VPCAttachment, 0, len(ready))
	for _, attachment := range ready {
		if attachment.Status.HostInterface != "" && selector.Matches(labels.Set(attachment.Labels)) {
			producers = append(producers, attachment)
		}
	}
	return producers, nil
}

func readyAttachments(attachments []*cloudv1alpha1.VPCAttachment) []*cloudv1alpha1.VPCAttachment {
	ready := make([]*cloudv1alpha1.VPCAttachment, 0, len(attachments))
	for _, attachment := range attachments {
		if attachment == nil || attachment.DeletionTimestamp != nil ||
			attachment.Status.ObservedGeneration != attachment.Generation ||
			attachment.Status.Node == "" || attachment.Status.VPC == "" || attachment.Status.VPCAttachment == "" ||
			!apimeta.IsStatusConditionTrue(attachment.Status.Conditions, cloudv1alpha1.ConditionTypeReady) ||
			!apimeta.IsStatusConditionTrue(attachment.Status.Conditions, cloudv1alpha1.ConditionTypeProgrammed) {
			continue
		}
		ready = append(ready, attachment)
	}
	sort.Slice(ready, func(i, j int) bool {
		return types.NamespacedName{Namespace: ready[i].Namespace, Name: ready[i].Name}.String() <
			types.NamespacedName{Namespace: ready[j].Namespace, Name: ready[j].Name}.String()
	})
	return ready
}

func spread(endpoint *networkv1alpha1.ServiceEndpoint) bool {
	return endpoint.Spec.Distribution == networkv1alpha1.ServiceEndpointDistributionSpread
}

// selectProducers returns, for a Spread endpoint, every producer on
// consumer's node as local. Otherwise it returns the one producer the consumer
// is sent to, or nil. A Spread endpoint's consumer is sent to a remote
// producer, the one spreadRemoteProducer picks under pairing, when DeliveryMode
// is PreferNodeLocal and its node has no producer, or none that is usable (see
// localUnusable) while another node's producer is eligible. Every node decides
// this from the same reports, so the consumer's node, the producer's node and
// ProgrammingPlan agree on the remote producer.
func selectProducers(endpoint *networkv1alpha1.ServiceEndpoint, consumer *cloudv1alpha1.VPCAttachment,
	producers []*cloudv1alpha1.VPCAttachment, health map[types.UID]producerHealth, pairing SpreadPairing,
) (local []*cloudv1alpha1.VPCAttachment, remote *cloudv1alpha1.VPCAttachment) {
	if spread(endpoint) {
		eligibleRemote := false
		for _, producer := range producers {
			if producer.Status.Node == consumer.Status.Node {
				local = append(local, producer)
			} else if health[producer.UID].eligible() {
				eligibleRemote = true
			}
		}
		if endpoint.Spec.DeliveryMode != networkv1alpha1.ServiceEndpointDeliveryModePreferNodeLocal {
			return local, nil
		}
		if len(local) != 0 && (!eligibleRemote || !localUnusable(local, health)) {
			return local, nil
		}
		return nil, spreadRemoteProducer(consumer, producers, health, pairing)
	}
	return nil, chooseProducer(endpoint.Spec.DeliveryMode, consumer.Status.Node, producers)
}

// spreadRemoteProducer returns the remote producer of a Spread endpoint's
// consumer, or nil when there is none. It considers only producers on other
// nodes than the consumer's: one on its own node is never a remote producer,
// even while the consumer leaves its node's producers for want of a usable one.
// It picks among those whose node currently reports them Healthy or Unknown, or
// has never reported them; failing that, among those whose report expired,
// since their node may be down; failing that, among all of them.
// SpreadPairingFirst picks the first by namespace and name.
// SpreadPairingRendezvous picks by rendezvous hashing of the consumer's UID
// with each candidate's UID (see rendezvousKey), so a producer joining or
// leaving a candidate set moves only the consumers it gains or loses.
func spreadRemoteProducer(consumer *cloudv1alpha1.VPCAttachment, producers []*cloudv1alpha1.VPCAttachment,
	health map[types.UID]producerHealth, pairing SpreadPairing,
) *cloudv1alpha1.VPCAttachment {
	pick := firstProducer
	if pairing == SpreadPairingRendezvous {
		pick = rendezvousProducer
	}
	remote := make([]*cloudv1alpha1.VPCAttachment, 0, len(producers))
	for _, producer := range producers {
		if producer.Status.Node != consumer.Status.Node {
			remote = append(remote, producer)
		}
	}
	producers = remote
	for _, include := range []func(*cloudv1alpha1.VPCAttachment) bool{
		func(p *cloudv1alpha1.VPCAttachment) bool { return health[p.UID].eligible() },
		func(p *cloudv1alpha1.VPCAttachment) bool { return health[p.UID] == producerReportExpired },
	} {
		if producer := pick(consumer, producers, include); producer != nil {
			return producer
		}
	}
	return pick(consumer, producers, func(*cloudv1alpha1.VPCAttachment) bool { return true })
}

// acceptedProducers returns the producers whose node installs a producer half
// for consumer, whose own node sends it to chosen. For a Spread endpoint those
// are the producers every pairing picks, so the consumer's traffic is accepted
// while its node and the producer's node use different pairings, as during a
// rolling upgrade or a change of the pairing setting. Otherwise it is chosen
// alone.
func acceptedProducers(endpoint *networkv1alpha1.ServiceEndpoint, consumer *cloudv1alpha1.VPCAttachment,
	producers []*cloudv1alpha1.VPCAttachment, health map[types.UID]producerHealth,
	chosen *cloudv1alpha1.VPCAttachment,
) []*cloudv1alpha1.VPCAttachment {
	accepted := []*cloudv1alpha1.VPCAttachment{chosen}
	if !spread(endpoint) {
		return accepted
	}
	for _, pairing := range spreadPairings {
		if producer := spreadRemoteProducer(consumer, producers, health, pairing); producer != nil &&
			!slices.Contains(accepted, producer) {
			accepted = append(accepted, producer)
		}
	}
	return accepted
}

// producerHalves returns the RemoteProducer intents that localNode installs for
// consumer, one for each of the accepted producers on localNode. Route
// carries the service, frontend and ports of the intents.
func producerHalves(policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint,
	consumer *cloudv1alpha1.VPCAttachment, accepted []*cloudv1alpha1.VPCAttachment, localNode string,
	resolveSID SIDResolver, route RouteIntent,
) ([]RouteIntent, error) {
	var halves []RouteIntent
	consumerKey := types.NamespacedName{Namespace: consumer.Namespace, Name: consumer.Name}
	for _, producer := range accepted {
		if producer.Status.Node != localNode {
			continue
		}
		grantID, err := serviceGrantID(policy, endpoint, consumer, producer, route.Ports)
		if err != nil {
			return nil, err
		}
		consumerSID, err := resolveSID(consumer)
		if err != nil {
			return nil, &DependencyNotReadyError{Err: fmt.Errorf(
				"resolve consumer attachment %s SID: %w", consumerKey, err)}
		}
		halves = append(halves, RouteIntent{
			Attachment:         consumerKey,
			ProducerAttachment: types.NamespacedName{Namespace: producer.Namespace, Name: producer.Name},
			Kind:               RouteIntentRemoteProducer,
			Service:            cloneIPNet(route.Service),
			Frontend:           cloneIPNet(route.Frontend),
			ServiceDevice:      producer.Status.HostInterface,
			ConsumerSID:        cloneIP(consumerSID),
			GrantID:            grantID,
			Ports:              clonePorts(route.Ports),
			ServiceNextHop:     attachmentNextHop(producer, route.Service.IP),
		})
	}
	return halves, nil
}

// firstProducer returns the first producer accepted by include, or nil.
func firstProducer(_ *cloudv1alpha1.VPCAttachment, producers []*cloudv1alpha1.VPCAttachment,
	include func(*cloudv1alpha1.VPCAttachment) bool,
) *cloudv1alpha1.VPCAttachment {
	for _, producer := range producers {
		if include(producer) {
			return producer
		}
	}
	return nil
}

// rendezvousProducer returns the producer accepted by include with the highest
// score for consumer, or nil when include accepts none. Producers are sorted
// by name, so equal scores resolve the same way on every node.
func rendezvousProducer(consumer *cloudv1alpha1.VPCAttachment, producers []*cloudv1alpha1.VPCAttachment,
	include func(*cloudv1alpha1.VPCAttachment) bool,
) *cloudv1alpha1.VPCAttachment {
	var best *cloudv1alpha1.VPCAttachment
	var bestScore uint64
	for _, producer := range producers {
		if !include(producer) {
			continue
		}
		hash := fnv.New64a()
		_, _ = hash.Write([]byte(rendezvousKey(consumer)))
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(rendezvousKey(producer)))
		if score := mix64(hash.Sum64()); best == nil || score > bestScore {
			best, bestScore = producer, score
		}
	}
	return best
}

// rendezvousKey identifies attachment for rendezvous hashing: its UID, or its
// namespace and name when it has none.
func rendezvousKey(attachment *cloudv1alpha1.VPCAttachment) string {
	if attachment.UID != "" {
		return string(attachment.UID)
	}
	return attachment.Namespace + "/" + attachment.Name
}

// mix64 is the SplitMix64 finalizer. FNV-1a alone leaves inputs that differ
// only in their last bytes with correlated high bits, which would bias the
// rendezvous comparison.
func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

func chooseProducer(mode networkv1alpha1.ServiceEndpointDeliveryMode, consumerNode string,
	producers []*cloudv1alpha1.VPCAttachment,
) *cloudv1alpha1.VPCAttachment {
	for _, producer := range producers {
		if producer.Status.Node == consumerNode {
			return producer
		}
	}
	if mode == networkv1alpha1.ServiceEndpointDeliveryModePreferNodeLocal && len(producers) != 0 {
		return producers[0]
	}
	return nil
}

// producerHealth is what a Spread endpoint's status.producers says of one
// producer.
type producerHealth int

const (
	// producerUnknown: its node currently reports it Unknown, or has no entry
	// for it, as before its first probe result.
	producerUnknown producerHealth = iota
	// producerHealthy: its node currently reports it Healthy.
	producerHealthy
	// producerReportExpired: its node stopped renewing its entry.
	producerReportExpired
	// producerUnhealthy: its node currently reports it Unhealthy.
	producerUnhealthy
)

// eligible reports whether a producer of this health may be chosen for new
// flows ahead of producers whose report expired or says Unhealthy.
func (h producerHealth) eligible() bool {
	return h == producerUnknown || h == producerHealthy
}

// localUnusable reports whether a node's producers give a consumer nothing to
// rely on: at least one is currently reported Unhealthy and the rest have no
// current result yet, as when a replacement producer starts while the one it
// replaces fails. A Healthy producer, or one whose report expired, makes them
// usable. Producers with no result at all, as right after a router restart,
// are usable too, since nothing says they fail.
func localUnusable(producers []*cloudv1alpha1.VPCAttachment, health map[types.UID]producerHealth) bool {
	unhealthy := false
	for _, producer := range producers {
		switch health[producer.UID] {
		case producerUnhealthy:
			unhealthy = true
		case producerUnknown:
		default:
			return false
		}
	}
	return unhealthy
}

// allUnhealthy reports whether every one of producers is currently reported
// Unhealthy.
func allUnhealthy(producers []*cloudv1alpha1.VPCAttachment, health map[types.UID]producerHealth) bool {
	for _, producer := range producers {
		if health[producer.UID] != producerUnhealthy {
			return false
		}
	}
	return true
}

// producerEntryKey identifies a producer entry by the producer and the node
// that wrote it.
type producerEntryKey struct {
	namespace, name, node string
}

// WithProducerReports returns a copy of endpoint whose status.producers holds
// every entry the planner reads: the entries of reports, a namespace's
// ServiceEndpointProducerReports, that describe endpoint by name and UID, and
// the entries of endpoint's own status.producers, which galactic-routers that
// predate reports write. Where both hold an entry for the same producer and
// node, the one renewed later is kept, the report's on a tie, so a node rolled
// back to such a router is read from what it writes now. The copy is never
// written back.
func WithProducerReports(endpoint *networkv1alpha1.ServiceEndpoint,
	reports []networkv1alpha1.ServiceEndpointProducerReport,
) *networkv1alpha1.ServiceEndpoint {
	view := endpoint.DeepCopy()
	if !spread(endpoint) {
		return view
	}
	var keys []producerEntryKey
	chosen := make(map[producerEntryKey]networkv1alpha1.ServiceEndpointProducerStatus)
	offer := func(entry networkv1alpha1.ServiceEndpointProducerStatus) {
		key := producerEntryKey{entry.Namespace, entry.Name, entry.Node}
		held, ok := chosen[key]
		if !ok {
			keys = append(keys, key)
		} else if entry.RenewTime == nil || (held.RenewTime != nil && !entry.RenewTime.After(held.RenewTime.Time)) {
			return
		}
		chosen[key] = *entry.DeepCopy()
	}
	for i := range reports {
		report := &reports[i]
		if report.Namespace != endpoint.Namespace || report.Spec.EndpointName != endpoint.Name ||
			report.Spec.EndpointUID != endpoint.UID {
			continue
		}
		for _, entry := range report.Spec.Producers {
			if entry.Node == report.Spec.Node {
				offer(entry)
			}
		}
	}
	for _, entry := range endpoint.Status.Producers {
		offer(entry)
	}
	view.Status.Producers = nil
	for _, key := range keys {
		view.Status.Producers = append(view.Status.Producers, chosen[key])
	}
	return view
}

// producersHealth classifies a Spread endpoint's producers by the status entry
// their own node wrote for that same attachment, as of now. A producer with
// no such entry is eligible.
func producersHealth(endpoint *networkv1alpha1.ServiceEndpoint,
	producers []*cloudv1alpha1.VPCAttachment, now time.Time,
) map[types.UID]producerHealth {
	if !spread(endpoint) {
		return nil
	}
	reported := make(map[producerEntryKey]networkv1alpha1.ServiceEndpointProducerStatus,
		len(endpoint.Status.Producers))
	for _, entry := range endpoint.Status.Producers {
		reported[producerEntryKey{entry.Namespace, entry.Name, entry.Node}] = entry
	}
	health := make(map[types.UID]producerHealth, len(producers))
	for _, producer := range producers {
		entry, ok := reported[producerEntryKey{producer.Namespace, producer.Name, producer.Status.Node}]
		switch {
		case !ok || entry.AttachmentUID != producer.UID:
		case !ProducerReportCurrent(entry, now):
			health[producer.UID] = producerReportExpired
		case entry.State == networkv1alpha1.BackendHealthUnhealthy:
			health[producer.UID] = producerUnhealthy
		case entry.State == networkv1alpha1.BackendHealthHealthy:
			health[producer.UID] = producerHealthy
		}
	}
	return health
}

// producersHealthSince returns when each Spread producer's node reached the
// decision producersHealth classifies it by, for the producers whose node
// currently reports one.
func producersHealthSince(endpoint *networkv1alpha1.ServiceEndpoint,
	producers []*cloudv1alpha1.VPCAttachment, now time.Time,
) map[types.UID]time.Time {
	if !spread(endpoint) {
		return nil
	}
	since := make(map[types.UID]time.Time, len(producers))
	for _, producer := range producers {
		for _, entry := range endpoint.Status.Producers {
			if entry.Namespace == producer.Namespace && entry.Name == producer.Name &&
				entry.Node == producer.Status.Node && entry.AttachmentUID == producer.UID &&
				ProducerReportCurrent(entry, now) {
				since[producer.UID] = entry.LastTransitionTime.Time
			}
		}
	}
	return since
}

// ProducerReportCurrent reports whether entry was renewed within
// ServiceEndpointProducerReportLifetime before now.
func ProducerReportCurrent(entry networkv1alpha1.ServiceEndpointProducerStatus, now time.Time) bool {
	return entry.RenewTime != nil &&
		now.Before(entry.RenewTime.Add(networkv1alpha1.ServiceEndpointProducerReportLifetime))
}

// NextProducerReportExpiry returns how long until the first current entry of
// endpoint's status.producers expires, and false when none is current.
func NextProducerReportExpiry(endpoint *networkv1alpha1.ServiceEndpoint, now time.Time) (time.Duration, bool) {
	var next time.Duration
	found := false
	for _, entry := range endpoint.Status.Producers {
		if !ProducerReportCurrent(entry, now) {
			continue
		}
		left := entry.RenewTime.Add(networkv1alpha1.ServiceEndpointProducerReportLifetime).Sub(now)
		if !found || left < next {
			next, found = left, true
		}
	}
	return next, found
}

// producerTargets builds a LocalSet intent's members. Producers currently
// reported Unhealthy drain, unless every one of them is: then all stay
// eligible, since an empty set would drop every new flow. While any of them is
// currently reported Healthy, those with no current result yet, reported
// Unknown or not reported at all, drain too, so a new producer takes new flows
// only once its health check passes. An expired report drains nothing.
func producerTargets(local []*cloudv1alpha1.VPCAttachment, health map[types.UID]producerHealth,
	healthSince map[types.UID]time.Time, service net.IP,
) []ProducerTarget {
	everyUnhealthy := allUnhealthy(local, health)
	anyHealthy := false
	for _, producer := range local {
		if health[producer.UID] == producerHealthy {
			anyHealthy = true
			break
		}
	}
	targets := make([]ProducerTarget, 0, len(local))
	for _, producer := range local {
		state := health[producer.UID]
		targets = append(targets, ProducerTarget{
			Attachment: types.NamespacedName{Namespace: producer.Namespace, Name: producer.Name},
			Device:     producer.Status.HostInterface,
			NextHop:    attachmentNextHop(producer, service),
			Draining: (state == producerUnhealthy && !everyUnhealthy) ||
				(state == producerUnknown && anyHealthy),
			HealthSince: healthSince[producer.UID],
		})
	}
	return targets
}

func servicePorts(policy *networkv1alpha1.ServiceRoutePolicy,
	endpoint *networkv1alpha1.ServiceEndpoint,
) ([]networkv1alpha1.ServiceRouteProtocolPort, error) {
	if (endpoint.Spec.Protocol != networkv1alpha1.NetworkServiceProtocolTCP &&
		endpoint.Spec.Protocol != networkv1alpha1.NetworkServiceProtocolUDP) ||
		endpoint.Spec.Port < 1 || endpoint.Spec.Port > 65535 {
		return nil, errors.New("endpoint requires an exact TCP or UDP port")
	}
	ports := clonePorts(policy.Spec.ProtocolPorts)
	if len(ports) == 0 {
		ports = []networkv1alpha1.ServiceRouteProtocolPort{{Protocol: endpoint.Spec.Protocol, Port: endpoint.Spec.Port}}
	} else {
		for _, port := range ports {
			if port.Protocol != endpoint.Spec.Protocol || port.Port != endpoint.Spec.Port {
				return nil, fmt.Errorf("policy protocolPorts must be a subset of endpoint %s/%d",
					endpoint.Spec.Protocol, endpoint.Spec.Port)
			}
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Protocol != ports[j].Protocol {
			return ports[i].Protocol < ports[j].Protocol
		}
		return ports[i].Port < ports[j].Port
	})
	return ports, nil
}

func serviceGrantID(policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint,
	consumer, producer *cloudv1alpha1.VPCAttachment, ports []networkv1alpha1.ServiceRouteProtocolPort,
) (ServiceGrantID, error) {
	if policy.UID == "" || endpoint.UID == "" || consumer.UID == "" || producer.UID == "" {
		return ServiceGrantID{}, errors.New("remote service grant requires policy, endpoint, consumer, and producer UIDs")
	}
	h := sha256.New()
	for _, uid := range []types.UID{policy.UID, consumer.UID, endpoint.UID, producer.UID} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(uid)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(uid))
	}
	// Preserve direct-policy grant identifiers across mixed-version router fleets.
	if policy.Spec.Frontend != nil || policy.Spec.ConsumerVPCRef != nil || policy.Spec.Authorization != nil {
		_, _ = fmt.Fprintf(h, "|%d|%d|%d|%d|",
			policy.Generation, endpoint.Generation, consumer.Generation, producer.Generation)
		_, _ = h.Write([]byte(endpoint.Spec.Address))
		if policy.Spec.Frontend != nil {
			_, _ = h.Write([]byte(policy.Spec.Frontend.Address))
		}
		if policy.Spec.ConsumerVPCRef != nil {
			_, _ = h.Write([]byte(policy.Spec.ConsumerVPCRef.Name))
			_, _ = h.Write([]byte(policy.Spec.ConsumerVPCRef.UID))
		}
	}
	for _, port := range ports {
		_, _ = h.Write([]byte(port.Protocol))
		var encoded [4]byte
		binary.BigEndian.PutUint32(encoded[:], uint32(port.Port))
		_, _ = h.Write(encoded[:])
	}
	var id ServiceGrantID
	copy(id[:], h.Sum(nil))
	return id, nil
}

func hostPrefix(address string) (*net.IPNet, error) {
	ip := net.ParseIP(address)
	if ip == nil {
		return nil, fmt.Errorf("%q is not an IP address", address)
	}
	if ip.To4() != nil {
		return &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}, nil
}

func cloneIPNet(in *net.IPNet) *net.IPNet {
	return &net.IPNet{IP: cloneIP(in.IP), Mask: append(net.IPMask(nil), in.Mask...)}
}

func cloneIP(in net.IP) net.IP { return append(net.IP(nil), in...) }

func clonePorts(in []networkv1alpha1.ServiceRouteProtocolPort) []networkv1alpha1.ServiceRouteProtocolPort {
	return append([]networkv1alpha1.ServiceRouteProtocolPort(nil), in...)
}

func consumerMatchesVPC(policy *networkv1alpha1.ServiceRoutePolicy,
	consumer *cloudv1alpha1.VPCAttachment, identity string,
) bool {
	if ref := policy.Spec.ConsumerVPCRef; ref != nil &&
		(consumer.Namespace != policy.Namespace || consumer.Spec.VPC.Name != ref.Name) {
		return false
	}
	return identity == "" || consumer.Status.VPC == identity
}

func setIntentAuthorization(policy *networkv1alpha1.ServiceRoutePolicy, intents []RouteIntent) {
	if policy.Spec.Frontend == nil || policy.Spec.Authorization == nil || policy.Spec.Authorization.Persistent {
		return
	}
	for i := range intents {
		intents[i].AuthorizationValidUntil = policy.Spec.Authorization.ValidUntil.Time
	}
}
