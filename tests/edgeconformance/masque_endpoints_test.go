// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeconformance_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
	"go.datum.net/galactic/pkg/masquegrant"
)

// The two managed endpoints the suite registers on the provider's one
// listener: their MASQUEEndpoint names and hostnames. Neither is the
// provider's legacy authority, which managed registration may not claim.
const (
	endpointA = "lab-a"
	endpointB = "lab-b"
	hostA     = "a.endpoints.lab.test"
	hostB     = "b.endpoints.lab.test"
	// endpointRole names the Role granting the provider named reads of the
	// endpoints' Secrets and fences, as trusted provisioning does
	// (docs/edge/masque-service.md, Registration and delivery contract).
	endpointRole = "masque-endpoints-lab"
	// providerAccount is the provider pods' ServiceAccount in config/masque.
	providerAccount = "masque-provider"
	// certRevisionAnnotation is the annotation a delivered endpoint Secret
	// carries its leaf certificate's SHA-256 in.
	certRevisionAnnotation = "masque.galactic.datumapis.com/certificate-revision"
	// streamWindow is how long the rows that change an endpoint keep their
	// requests open.
	streamWindow = 40 * time.Second
	// grantLifetime is the endpoint connectors' credential lifetime, the
	// authority's maximum, which grant create defaults to.
	grantLifetime = 24 * time.Hour
)

// endpointSecrets are every TLS Secret name a run may deliver, which the
// provider's Role names in advance.
var endpointSecrets = []string{"lab-a-tls-1", "lab-a-tls-2", "lab-b-tls-1", "lab-b-tls-2"}

// managed is the managed-endpoint suite: the MASQUE service with two
// provider instances serving both endpoints.
type managed struct {
	*service
	// pods are the provider pods on dfw-worker2 and dfw-worker3.
	pods [2]*corev1.Pod
	// a[i] and b[i] are the connectors the suite runs through pods[i]:
	// granted on endpoint A in VPC 10 and on endpoint B in VPC 20. A
	// connector has one forwarding instance at a time, and moving it to
	// another makes the authority replace its authorization first, so each
	// instance gets its own. cA20 is granted on endpoint A in VPC 20, for the
	// first instance.
	a, b [2]*svcConnector
	cA20 *svcConnector
}

// TestMASQUEManagedEndpoints runs the shipped provider in managed-endpoint
// mode with two instances, one on each dfw edge node, and two MASQUEEndpoint
// registrations on their shared listener, each with its own certificate.
// It covers each hostname presenting its own certificate by SNI and refusing
// the other hostname's grants over HTTP/3 and HTTP/2; two CONNECT-IP
// requests to two VPCs on one HTTP/3 connection, each reaching only its own
// VPC, with revoking one grant ending only its request; status reporting
// each instance's applied revisions separately, so a stalled instance shows;
// and a certificate replacement and a disable reaching every instance, the
// endpoint's requests draining, and the disabled hostname refusing new
// handshakes while the other keeps serving. Run it with
// task verify:masque-endpoints.
func TestMASQUEManagedEndpoints(t *testing.T) {
	l := getLab(t)
	t.Cleanup(func() { l.writeSummary(t) })
	m := &managed{service: &service{l: l, ca: newTestCA(t, "masque service CA"),
		otherCA: newTestCA(t, "masque other CA"), links: map[string]string{}, unrelated: map[string]types.UID{},
		providerOverlay: "provider-managed"}}
	m.beforeProvider = m.register
	if os.Getenv("EDGE_CONFORMANCE_KEEP") == "" {
		t.Cleanup(func() { m.teardownManaged(t) })
	}
	if !t.Run("setup", m.setupManaged) {
		t.FailNow()
	}
	m.row(t, "per-hostname-certificates", m.rowCertificates)
	m.row(t, "one-connection-two-vpcs", m.rowMultiplexed)
	m.row(t, "stale-instance-visible", m.rowStaleInstance)
	m.row(t, "certificate-rotation", m.rowRotation)
	m.row(t, "endpoint-disable", m.rowDisableEndpoint)
}

func (m *managed) setupManaged(t *testing.T) {
	defer func() {
		if t.Failed() {
			m.saveState(t)
		}
	}()
	m.setup(t)
	m.pods[0] = m.pod
	m.pods[1] = m.waitReady(t, "masque-provider", edgeNode2, "")
	for i, p := range m.pods {
		m.l.record(t, fmt.Sprintf("provider instance %d", i+1), p.Spec.NodeName)
	}
	m.waitStatus(t, endpointA, m.endpoint(t, endpointA).Spec, m.pods[:]...)
	m.waitStatus(t, endpointB, m.endpoint(t, endpointB).Spec, m.pods[:]...)
	for i, p := range m.pods {
		m.waitEndpointConnected(t, p, hostA, m.a[i], "h3")
		m.waitEndpointConnected(t, p, hostB, m.b[i], "h3")
	}
}

// saveState saves the service's pods, their logs and the registrations with
// the test's artifacts.
func (m *managed) saveState(t *testing.T) {
	const get = "get"
	for name, args := range map[string][]string{
		"objects.txt":         {get, "pods,masqueendpoints,edgeinstances,leases,configmaps,secrets", "-o", "wide"},
		"masqueendpoints.txt": {get, "masqueendpoints", "-o", "yaml"},
		"pods.txt":            {"describe", "pods"},
		"events.txt":          {get, "events", "--sort-by=.lastTimestamp"},
	} {
		out, err := m.l.kubectl(append([]string{"-n", svcNS}, args...)...)
		if err != nil {
			out += err.Error()
		}
		m.l.save(t, name, []byte(out))
	}
	var pods corev1.PodList
	if err := m.l.c.List(context.Background(), &pods, client.InNamespace(svcNS)); err != nil {
		return
	}
	for _, p := range pods.Items {
		if logs, err := m.l.kubectl("-n", svcNS, "logs", p.Name, "--all-containers"); err == nil {
			m.l.save(t, p.Name+".log", []byte(logs))
		}
	}
}

// register runs in setup before the provider starts: it grants the
// provider its named reads, delivers both endpoints' certificates,
// registers both endpoints, waits for the authority to accept their fences
// and grants the suite's endpoint connectors.
func (m *managed) register(t *testing.T) {
	l, ctx := m.l, context.Background()
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: svcNS, Name: endpointRole},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: endpointSecrets,
				Verbs: []string{"get"}},
			{APIGroups: []string{""}, Resources: []string{"configmaps"},
				ResourceNames: []string{endpoints.FenceName(hostA), endpoints.FenceName(hostB)}, Verbs: []string{"get"}},
		}}
	binding := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: svcNS, Name: endpointRole},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: endpointRole},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: svcNS, Name: providerAccount}}}
	for _, obj := range []client.Object{role, binding} {
		if err := l.c.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	for _, ep := range []struct{ name, host, secret string }{
		{endpointA, hostA, "lab-a-tls-1"}, {endpointB, hostB, "lab-b-tls-1"},
	} {
		rev := m.deliver(t, ep.secret, ep.host)
		e := &galacticv1alpha1.MASQUEEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: svcNS, Name: ep.name},
			Spec: galacticv1alpha1.MASQUEEndpointSpec{Hostname: ep.host, Provider: svcProvider, Revision: 1,
				CertificateRef: galacticv1alpha1.MASQUEEndpointCertificateReference{Name: ep.secret, Revision: rev},
				Enabled:        true}}
		if err := l.c.Create(ctx, e); err != nil {
			t.Fatal(err)
		}
		m.waitFence(t, ep.name)
		l.record(t, "endpoint "+ep.name+" certificate revision", rev)
	}
	for i := range m.pods {
		m.a[i] = m.endpointGrant(t, fmt.Sprintf("a10-%d", i+1), endpointA, svcTenant10, 0x5c10+i)
		m.b[i] = m.endpointGrant(t, fmt.Sprintf("b20-%d", i+1), endpointB, svcTenant20, 0x5d20+i)
	}
	m.cA20 = m.endpointGrant(t, "a20", endpointA, svcTenant20, 0x5c20)
}

// deliver issues a certificate for host from the suite's CA, stores it as
// the TLS Secret name with its revision annotation, and returns the
// revision: the lowercase hex SHA-256 of its leaf DER.
func (m *managed) deliver(t *testing.T, name, host string) string {
	t.Helper()
	certPEM, keyPEM := m.ca.issue(t, host)
	block, _ := pem.Decode(certPEM)
	sum := sha256.Sum256(block.Bytes)
	rev := hex.EncodeToString(sum[:])
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: svcNS, Name: name,
		Annotations: map[string]string{certRevisionAnnotation: rev}}, Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM}}
	if err := m.l.c.Create(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	return rev
}

// endpoint reads the registration name.
func (m *managed) endpoint(t *testing.T, name string) *galacticv1alpha1.MASQUEEndpoint {
	t.Helper()
	var e galacticv1alpha1.MASQUEEndpoint
	if err := m.l.c.Get(context.Background(), client.ObjectKey{Namespace: svcNS, Name: name}, &e); err != nil {
		t.Fatal(err)
	}
	return &e
}

// update applies mutate to registration name's spec at the next revision and
// waits for the authority to accept it. It returns the new spec.
func (m *managed) update(t *testing.T, name string,
	mutate func(*galacticv1alpha1.MASQUEEndpointSpec)) galacticv1alpha1.MASQUEEndpointSpec {
	t.Helper()
	var spec galacticv1alpha1.MASQUEEndpointSpec
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		e := m.endpoint(t, name)
		e.Spec.Revision++
		mutate(&e.Spec)
		spec = e.Spec
		return m.l.c.Update(context.Background(), e)
	}); err != nil {
		t.Fatal(err)
	}
	m.waitFence(t, name)
	return spec
}

// waitFence waits until the authority's durable fence for registration
// name records its current spec, name and incarnation: until grants and
// the provider accept that revision.
func (m *managed) waitFence(t *testing.T, name string) {
	t.Helper()
	eventually(t, time.Minute, time.Second, "fence of "+name+" accepted", func() (bool, error) {
		e := m.endpoint(t, name)
		var config corev1.ConfigMap
		err := m.l.c.Get(context.Background(), client.ObjectKey{Namespace: svcNS,
			Name: endpoints.FenceName(e.Spec.Hostname)}, &config)
		if apierrors.IsNotFound(err) {
			return false, err
		}
		if err != nil {
			return false, err
		}
		var f endpoints.Fence
		if err := json.Unmarshal([]byte(config.Data["fence.json"]), &f); err != nil {
			return false, err
		}
		return f.Name == e.Name && f.ObjectUID == string(e.UID) && f.Spec == e.Spec && !f.Removed, nil
	})
}

// endpointGrant grants a connector on registration ep in tn's VPC through
// pkg/masquegrant, the broker API Connect uses, with the same routes and
// traffic policies as the service suite's grants.
func (m *managed) endpointGrant(t *testing.T, name, ep string, tn tenant, echo int) *svcConnector {
	t.Helper()
	issued, err := masquegrant.New(m.l.c, svcNS, svcCell).Create(context.Background(), masquegrant.CreateRequest{
		EndpointRef: &masquegrant.EndpointRef{Namespace: svcNS, Name: ep},
		VPC:         masquegrant.VPCRef{Namespace: tn.vpcNamespace, Name: tn.vpc},
		Lifetime:    grantLifetime,
		Routes: []netip.Prefix{netip.MustParsePrefix("fd20:" + tn.vpc + "::/32"),
			netip.MustParsePrefix(remoteHost + "/128")},
		TrafficPolicy: &galacticv1alpha1.TrafficPolicyBindingSpec{
			IngressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: labIngress},
			EgressPolicyRef:  &galacticv1alpha1.LocalPolicyReference{Name: labEgress}},
	})
	if err != nil {
		t.Fatalf("grant %s on %s: %v", name, ep, err)
	}
	c := &svcConnector{name: name, tn: tn, vpcUID: m.l.vpcUID(t, tn), echo: echo,
		issued: issuedGrant{Connector: issued.Connector, Credential: issued.Credential, Prefix: issued.Prefix.String(),
			Expires: issued.Expires}}
	m.l.record(t, "connector "+name+" /96 on "+ep, c.issued.Prefix)
	return c
}

// revoke disables connector c's grant through pkg/masquegrant and returns
// when it did.
func (m *managed) revoke(t *testing.T, c *svcConnector) time.Time {
	t.Helper()
	if err := masquegrant.New(m.l.c, svcNS, svcCell).Disable(context.Background(), c.issued.Connector); err != nil {
		t.Fatal(err)
	}
	return time.Now()
}

// endpointArgs are the probe's arguments for one request of c to host on
// pod over transport, sending packetSize-byte echo requests to dsts for d.
func endpointArgs(pod *corev1.Pod, host string, c *svcConnector, transport string, d time.Duration,
	dsts ...string) []string {
	srv := cipServer{pod: pod, port: svcPort, authority: host + ":443", ca: svcCA}
	return append(srv.args(c.issued.Credential, c.vpc(), c.echo, d, dsts), "-transport", transport,
		"-size", strconv.Itoa(packetSize))
}

// endpointOnce runs one second-long request of c to host on pod and returns
// its events, with extra probe arguments.
func endpointOnce(pod *corev1.Pod, host string, c *svcConnector, transport string, dst string,
	extra ...string) ([]event, error) {
	return runProbe(pod.Spec.NodeName, append(endpointArgs(pod, host, c, transport, time.Second, dst), extra...))
}

// endpointStart starts a request of c to host on pod for d.
func (m *managed) endpointStart(t *testing.T, label string, pod *corev1.Pod, host string, c *svcConnector,
	transport string, d time.Duration, dsts ...string) *probeRun {
	t.Helper()
	p, err := startProbe(pod.Spec.NodeName, 1, label, endpointArgs(pod, host, c, transport, d, dsts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// waitEndpointConnected waits until c is admitted on host at pod over
// transport and its tenant's workload on pod's node answers through it.
func (m *managed) waitEndpointConnected(t *testing.T, pod *corev1.Pod, host string, c *svcConnector,
	transport string) {
	t.Helper()
	dst := m.l.workloadOn(t, c.tn, pod.Spec.NodeName).addr
	eventually(t, 2*time.Minute, 2*time.Second, fmt.Sprintf("%s answered on %s at %s over %s", c.name, host,
		pod.Spec.NodeName, transport), func() (bool, error) {
		evs, err := endpointOnce(pod, host, c, transport, dst)
		if err != nil {
			return false, err
		}
		return len(echoes(evs, dst)) > 0, fmt.Errorf("status %d", status(evs))
	})
	m.attachment(t, pod, c)
}

// leaf returns the server leaf certificate hash a request reported.
func leaf(evs []event) string {
	for _, e := range evs {
		if e.Leaf != "" {
			return e.Leaf
		}
	}
	return ""
}

// stream returns the events of one request of a two-request probe: 0 for
// the first, 2 for the second.
func stream(evs []event, n int) []event {
	var out []event
	for _, e := range evs {
		if e.Stream == n {
			out = append(out, e)
		}
	}
	return out
}

// ended returns when a request of window d ended, and whether the server
// ended it: more than a second before the window it was answered at closed.
// A request the probe closes ends after its window.
func ended(evs []event, d time.Duration) (time.Duration, bool) {
	var start, end time.Duration
	for _, e := range evs {
		if e.Status != 0 && start == 0 {
			start = e.T
		}
		if e.End {
			end = e.T
		}
	}
	return end, start != 0 && end != 0 && end < start+d-time.Second
}

// rowCertificates checks, on each instance and over each transport, that
// each hostname presents its own certificate and forwards its own grant;
// that a grant of one hostname is refused with 403 on the other, which
// still presents its own certificate; and that a request whose :authority
// names one hostname over a TLS connection to the other is refused with
// 421.
func (m *managed) rowCertificates(t *testing.T) {
	a, b := m.endpoint(t, endpointA).Spec, m.endpoint(t, endpointB).Spec
	for i, pod := range m.pods {
		ca, cb := m.a[i], m.b[i]
		for _, transport := range []string{"h3", "h2"} {
			where := pod.Spec.NodeName + " " + transport
			for _, tc := range []struct {
				host string
				c    *svcConnector
				want string
			}{{hostA, ca, a.CertificateRef.Revision}, {hostB, cb, b.CertificateRef.Revision}} {
				dst := m.l.workloadOn(t, tc.c.tn, pod.Spec.NodeName).addr
				m.waitEndpointConnected(t, pod, tc.host, tc.c, transport)
				evs, err := endpointOnce(pod, tc.host, tc.c, transport, dst)
				if err != nil {
					t.Fatal(err)
				}
				m.l.record(t, fmt.Sprintf("%s on %s: status, certificate", tc.host, where),
					fmt.Sprintf("%d %s", status(evs), leaf(evs)))
				if status(evs) != 200 || leaf(evs) != tc.want || len(echoes(evs, dst)) == 0 {
					t.Errorf("%s on %s: status %d, certificate %s, %d replies; want 200, %s and replies", tc.host,
						where, status(evs), leaf(evs), len(echoes(evs, dst)), tc.want)
				}
			}
			for _, tc := range []struct {
				host string
				c    *svcConnector
				want string
			}{{hostB, ca, b.CertificateRef.Revision}, {hostA, cb, a.CertificateRef.Revision}} {
				dst := m.l.workloadOn(t, tc.c.tn, pod.Spec.NodeName).addr
				evs, err := endpointOnce(pod, tc.host, tc.c, transport, dst)
				if err != nil {
					t.Fatal(err)
				}
				m.l.record(t, fmt.Sprintf("%s's grant on %s on %s", tc.c.name, tc.host, where), status(evs))
				if status(evs) != 403 || leaf(evs) != tc.want || len(echoes(evs, dst)) > 0 {
					t.Errorf("%s's grant on %s on %s: status %d, certificate %s, %d replies; want 403, %s, none",
						tc.c.name, tc.host, where, status(evs), leaf(evs), len(echoes(evs, dst)), tc.want)
				}
			}
			dst := m.l.workloadOn(t, cb.tn, pod.Spec.NodeName).addr
			evs, err := endpointOnce(pod, hostB, cb, transport, dst, "-sni", hostA)
			if err != nil {
				t.Fatal(err)
			}
			m.l.record(t, "authority "+hostB+" over SNI "+hostA+" on "+where, status(evs))
			if status(evs) != 421 || leaf(evs) != a.CertificateRef.Revision || len(echoes(evs, dst)) > 0 {
				t.Errorf("authority %s over SNI %s on %s: status %d, certificate %s; want 421 and %s's", hostB,
					hostA, where, status(evs), leaf(evs), hostA)
			}
		}
	}
}

// rowMultiplexed opens two CONNECT-IP requests on one HTTP/3 connection to
// endpoint A on the first instance: VPC 10's connector and VPC 20's, each
// pinging its own VPC's workload and the other VPC's. Each reaches only its
// own VPC. Revoking VPC 20's grant mid-window ends that request within
// refreshBound while VPC 10's runs its whole window without a gap.
func (m *managed) rowMultiplexed(t *testing.T) {
	l, pod, c10 := m.l, m.pods[0], m.a[0]
	m.waitEndpointConnected(t, pod, hostA, c10, "h3")
	m.waitEndpointConnected(t, pod, hostA, m.cA20, "h3")
	w10 := l.workloadOn(t, svcTenant10, pod.Spec.NodeName).addr
	w20 := l.workloadOn(t, svcTenant20, pod.Spec.NodeName).addr
	d := 30 * time.Second
	args := append(endpointArgs(pod, hostA, c10, "h3", d, w10, w20), "-token2", m.cA20.issued.Credential,
		"-vpc2", m.cA20.vpc(), "-to2", w20+","+w10, "-id2", strconv.Itoa(m.cA20.echo))
	p, err := startProbe(pod.Spec.NodeName, 1, "two-vpcs", args...)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Second)
	revoked := wallToBoot(m.revoke(t, m.cA20))
	evs := p.wait(l, t)
	s1, s2 := stream(evs, 0), stream(evs, 2)

	requireSessionFor(t, "VPC 10's request", s1, d, 2, c10.issued.Prefix)
	r10, stray10 := echoes(s1, w10), echoes(s1, w20)
	l.record(t, "VPC 10's request", fmt.Sprintf("%d/%d from VPC 10, %d from VPC 20, largest gap %v", len(r10),
		sentCount(s1)/2, len(stray10), largestGap(r10)))
	if len(r10) < sentCount(s1)/2*9/10 || largestGap(r10) > time.Second || len(stray10) > 0 {
		t.Errorf("VPC 10's request: %d of %d answered with a %v gap, %d from VPC 20", len(r10), sentCount(s1)/2,
			largestGap(r10), len(stray10))
	}
	if status(s2) != 200 || proto(s1) != "h3" {
		t.Fatalf("VPC 20's request on the shared connection: status %d, connection %q", status(s2), proto(s1))
	}
	r20, stray20 := echoes(s2, w20), echoes(s2, w10)
	if len(r20) == 0 {
		t.Fatal("VPC 20's request never forwarded")
	}
	last := r20[len(r20)-1].T - revoked
	end, early := ended(s2, d)
	l.record(t, "VPC 20's request", fmt.Sprintf(
		"%d from VPC 20, %d from VPC 10, last reply %v and end %v after revocation",
		len(r20), len(stray20), last, end-revoked))
	if len(stray20) > 0 {
		t.Errorf("VPC 20's request received %d replies from VPC 10", len(stray20))
	}
	if last > refreshBound || !early || end-revoked > refreshBound+time.Second {
		t.Errorf("VPC 20's request forwarded %v and ended %v (early %v) after its grant was revoked, bound %v",
			last, end-revoked, early, refreshBound)
	}
	if _, early := ended(s1, d); early {
		t.Error("revoking VPC 20's grant ended VPC 10's request on the same connection")
	}
}

// instances reads registration name's status as a map by instance name.
func (m *managed) instances(t *testing.T, name string) map[string]galacticv1alpha1.MASQUEEndpointInstanceStatus {
	t.Helper()
	out := map[string]galacticv1alpha1.MASQUEEndpointInstanceStatus{}
	for _, s := range m.endpoint(t, name).Status.Instances {
		out[s.InstanceName] = s
	}
	return out
}

// acknowledges reports whether st reports spec: the exact observed
// revision, Applied with the applied revision and certificate for an enabled
// spec, Disabled with forwarding stopped for a disabled one.
func acknowledges(st galacticv1alpha1.MASQUEEndpointInstanceStatus, spec galacticv1alpha1.MASQUEEndpointSpec) bool {
	if st.ObservedRevision != spec.Revision {
		return false
	}
	if !spec.Enabled {
		return st.State == "Disabled" && st.ForwardingStopped
	}
	return st.State == "Applied" && !st.ForwardingStopped && st.AppliedRevision == spec.Revision &&
		st.AppliedCertificateRevision == spec.CertificateRef.Revision
}

// leaseExpired reports whether the Lease's renewal plus its duration has
// passed.
func leaseExpired(le *coordinationv1.Lease) bool {
	if le.Spec.RenewTime == nil || le.Spec.LeaseDurationSeconds == nil {
		return true
	}
	return time.Now().After(le.Spec.RenewTime.Add(time.Duration(*le.Spec.LeaseDurationSeconds) * time.Second))
}

// live reports whether st was written by an instance that is alive: its
// acknowledgment is strictly after the EdgeInstance's creation and the
// same-name Lease's acquireTime, and the Lease has not expired. The status
// carries no renewed heartbeat, so liveness is the Lease's
// (docs/edge/masque-service.md, Activation, readiness and revocation).
func (m *managed) live(t *testing.T, st galacticv1alpha1.MASQUEEndpointInstanceStatus) bool {
	t.Helper()
	var ei galacticv1alpha1.EdgeInstance
	var le coordinationv1.Lease
	key := client.ObjectKey{Namespace: svcNS, Name: st.InstanceName}
	if err := m.l.c.Get(context.Background(), key, &ei); err != nil {
		return false
	}
	if err := m.l.c.Get(context.Background(), key, &le); err != nil || le.Spec.AcquireTime == nil {
		return false
	}
	return st.LastHeartbeatTime.After(ei.CreationTimestamp.Time) && st.LastHeartbeatTime.After(le.Spec.AcquireTime.Time) &&
		!leaseExpired(&le)
}

// acknowledged reports whether st acknowledges spec and its instance is
// live.
func (m *managed) acknowledged(t *testing.T, st galacticv1alpha1.MASQUEEndpointInstanceStatus,
	spec galacticv1alpha1.MASQUEEndpointSpec) bool {
	t.Helper()
	return acknowledges(st, spec) && m.live(t, st)
}

// waitStatus waits until every pod's instance acknowledges spec on
// registration name.
func (m *managed) waitStatus(t *testing.T, name string, spec galacticv1alpha1.MASQUEEndpointSpec,
	pods ...*corev1.Pod) {
	t.Helper()
	eventually(t, 2*time.Minute, 500*time.Millisecond, fmt.Sprintf("%s revision %d acknowledged by %d instances",
		name, spec.Revision, len(pods)), func() (bool, error) {
		sts := m.instances(t, name)
		for _, p := range pods {
			if st, ok := sts["ei-"+string(p.UID)]; !ok || !m.acknowledged(t, st, spec) {
				return false, fmt.Errorf("instance on %s: %+v", p.Spec.NodeName, st)
			}
		}
		return true, nil
	})
	m.l.record(t, fmt.Sprintf("%s revision %d status", name, spec.Revision), m.endpoint(t, name).Status.Instances)
}

// ackWindow bounds when an instance decided to acknowledge a spec: no
// earlier than lo and no later than hi.
type ackWindow struct{ lo, hi time.Time }

// drain is how a request's end orders against its instance's
// acknowledgment.
type drain int

const (
	// drainedBefore: the request ended before the acknowledgment could
	// have been decided.
	drainedBefore drain = iota
	// drainUnordered: the request ended inside the acknowledgment window,
	// so the evidence does not order the two.
	drainUnordered
	// drainedAfter: the request was still open at the end of its window,
	// or ended after the acknowledgment had certainly been decided.
	drainedAfter
)

// drainOrder orders a request that ended at end (early when it ended
// before its window ran out) against an acknowledgment decided in [lo, hi].
// Only an end before lo proves the request drained first.
func drainOrder(early bool, end, lo, hi time.Duration) drain {
	switch {
	case !early || end > hi:
		return drainedAfter
	case end >= lo:
		return drainUnordered
	default:
		return drainedBefore
	}
}

// watchAcks watches registration name from its current version, runs
// change, and returns the spec change returned with, per pod, the window
// of the first status write in which that pod's instance acknowledges it.
// The watch delivers every write in order, so a later heartbeat refresh
// cannot stand in for the first acknowledgment. The provider stamps the
// heartbeat when it decides, truncated to the second (metav1.Time has no
// finer precision), and cannot decide before change began. So the decision
// lies between the later of the heartbeat and changed, and the earlier of
// the heartbeat plus a second and the watch's delivery of the write.
func (m *managed) watchAcks(t *testing.T, name string, changed time.Time,
	change func() galacticv1alpha1.MASQUEEndpointSpec, pods ...*corev1.Pod) (
	galacticv1alpha1.MASQUEEndpointSpec, []ackWindow) {
	t.Helper()
	wc, err := client.NewWithWatch(m.l.rest, client.Options{Scheme: m.l.scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w, err := wc.Watch(ctx, &galacticv1alpha1.MASQUEEndpointList{}, &client.ListOptions{Namespace: svcNS,
		Raw: &metav1.ListOptions{FieldSelector: "metadata.name=" + name,
			ResourceVersion: m.endpoint(t, name).ResourceVersion}})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	type delivery struct {
		at time.Time
		e  *galacticv1alpha1.MASQUEEndpoint
	}
	// Stamp each write as it arrives, while change and the loop below run.
	deliveries := make(chan delivery, 256)
	go func() {
		defer close(deliveries)
		for ev := range w.ResultChan() {
			e, ok := ev.Object.(*galacticv1alpha1.MASQUEEndpoint)
			if !ok {
				continue
			}
			select {
			case deliveries <- delivery{time.Now(), e}:
			case <-ctx.Done():
				return
			}
		}
	}()
	spec := change()
	acks := make([]ackWindow, len(pods))
	for left := len(pods); left > 0; {
		d, ok := <-deliveries
		if !ok {
			t.Fatalf("watch of %s ended before %d instances acknowledged revision %d", name, left, spec.Revision)
		}
		for _, st := range d.e.Status.Instances {
			for i, p := range pods {
				if !acks[i].hi.IsZero() || st.InstanceName != "ei-"+string(p.UID) || !m.acknowledged(t, st, spec) {
					continue
				}
				hb := st.LastHeartbeatTime.Time
				acks[i] = ackWindow{lo: hb, hi: hb.Add(time.Second)}
				if changed.After(hb) {
					acks[i].lo = changed
				}
				if d.at.Before(acks[i].hi) {
					acks[i].hi = d.at
				}
				left--
			}
		}
	}
	m.l.record(t, fmt.Sprintf("%s revision %d status", name, spec.Revision), m.endpoint(t, name).Status.Instances)
	return spec, acks
}

// rowStaleInstance stops the second instance's process with SIGSTOP,
// replaces endpoint B's certificate, and checks that status shows the
// first instance at the new revision and certificate while the second's
// entry keeps the old ones with its Lease expired. After
// SIGCONT both report the new revision.
func (m *managed) rowStaleInstance(t *testing.T) {
	l, stale := m.l, m.pods[1]
	old := m.endpoint(t, endpointB).Spec
	m.waitStatus(t, endpointB, old, m.pods[:]...)
	if err := signal(stale.Spec.NodeName, svcNS, stale.Name, "masque-provider", "STOP"); err != nil {
		t.Fatal(err)
	}
	resumed := false
	resume := func() {
		if !resumed {
			resumed = true
			if err := signal(stale.Spec.NodeName, svcNS, stale.Name, "masque-provider", "CONT"); err != nil {
				t.Error(err)
			}
		}
	}
	defer resume()
	rev := m.deliver(t, "lab-b-tls-2", hostB)
	spec := m.update(t, endpointB, func(s *galacticv1alpha1.MASQUEEndpointSpec) {
		s.CertificateRef = galacticv1alpha1.MASQUEEndpointCertificateReference{Name: "lab-b-tls-2", Revision: rev}
	})
	m.waitStatus(t, endpointB, spec, m.pods[0])
	// The stopped process stops renewing its Lease, which expires once its
	// renewal plus its duration has passed.
	eventually(t, 2*time.Minute, time.Second, "the stopped instance's Lease to expire", func() (bool, error) {
		var le coordinationv1.Lease
		if err := l.c.Get(context.Background(), client.ObjectKey{Namespace: svcNS,
			Name: "ei-" + string(stale.UID)}, &le); err != nil {
			return false, err
		}
		return leaseExpired(&le), nil
	})
	sts := m.instances(t, endpointB)
	fresh, frozen := sts["ei-"+string(m.pods[0].UID)], sts["ei-"+string(stale.UID)]
	l.record(t, "status with the second instance stopped", []galacticv1alpha1.MASQUEEndpointInstanceStatus{fresh, frozen})
	if !m.acknowledged(t, fresh, spec) {
		t.Errorf("the running instance's entry %+v does not acknowledge revision %d", fresh, spec.Revision)
	}
	if frozen.InstanceName == "" || frozen.AppliedRevision != old.Revision ||
		frozen.AppliedCertificateRevision != old.CertificateRef.Revision ||
		m.live(t, frozen) || m.acknowledged(t, frozen, spec) {
		t.Errorf("the stopped instance's entry %+v does not show it stale at revision %d", frozen, old.Revision)
	}
	resume()
	m.pods[1] = m.waitReady(t, "masque-provider", edgeNode2, "")
	m.waitStatus(t, endpointB, spec, m.pods[:]...)
	m.waitEndpointConnected(t, m.pods[1], hostB, m.b[1], "h3")
}

// rowRotation replaces endpoint A's certificate while an A connector
// forwards through each instance and a B connector through the first. Both
// instances acknowledge the new revision and certificate, A's requests
// drain, B's runs its whole window untouched, and new requests to A present
// the new certificate with the connectors' existing grants.
func (m *managed) rowRotation(t *testing.T) {
	l := m.l
	spec := m.changeWhileForwarding(t, "rotation", func() galacticv1alpha1.MASQUEEndpointSpec {
		rev := m.deliver(t, "lab-a-tls-2", hostA)
		return m.update(t, endpointA, func(s *galacticv1alpha1.MASQUEEndpointSpec) {
			s.CertificateRef = galacticv1alpha1.MASQUEEndpointCertificateReference{Name: "lab-a-tls-2", Revision: rev}
		})
	})
	for i, pod := range m.pods {
		for _, transport := range []string{"h3", "h2"} {
			m.waitEndpointConnected(t, pod, hostA, m.a[i], transport)
			dst := l.workloadOn(t, m.a[i].tn, pod.Spec.NodeName).addr
			evs, err := endpointOnce(pod, hostA, m.a[i], transport, dst)
			if err != nil {
				t.Fatal(err)
			}
			if status(evs) != 200 || leaf(evs) != spec.CertificateRef.Revision {
				t.Errorf("%s on %s over %s after rotation: status %d, certificate %s; want 200 and %s", hostA,
					pod.Spec.NodeName, transport, status(evs), leaf(evs), spec.CertificateRef.Revision)
			}
		}
	}
}

// rowDisableEndpoint disables endpoint A while an A connector forwards
// through each instance and a B connector through the first. Both
// instances acknowledge Disabled with forwarding stopped only after A's
// requests ended, B's runs its whole window untouched, and afterwards a
// handshake for A fails on both instances and transports while B still
// serves there.
func (m *managed) rowDisableEndpoint(t *testing.T) {
	l := m.l
	m.changeWhileForwarding(t, "disable", func() galacticv1alpha1.MASQUEEndpointSpec {
		return m.update(t, endpointA, func(s *galacticv1alpha1.MASQUEEndpointSpec) { s.Enabled = false })
	})
	for i, pod := range m.pods {
		for _, transport := range []string{"h3", "h2"} {
			where := pod.Spec.NodeName + " " + transport
			dst := l.workloadOn(t, m.a[i].tn, pod.Spec.NodeName).addr
			evs, err := endpointOnce(pod, hostA, m.a[i], transport, dst)
			l.record(t, "disabled "+hostA+" on "+where, fmt.Sprintf("status %d, error %v", status(evs), err))
			if err == nil || !strings.Contains(err.Error(), "dial ") || len(echoes(evs, dst)) > 0 {
				t.Errorf("disabled %s on %s: status %d, %d replies, error %v; want a failed handshake", hostA, where,
					status(evs), len(echoes(evs, dst)), err)
			}
			// B's connector may have idled past its authorization; the
			// authority answers 503 until it has replaced it (row).
			m.waitEndpointConnected(t, pod, hostB, m.b[i], transport)
			bdst := l.workloadOn(t, m.b[i].tn, pod.Spec.NodeName).addr
			evs, err = endpointOnce(pod, hostB, m.b[i], transport, bdst)
			if err != nil || status(evs) != 200 || len(echoes(evs, bdst)) == 0 {
				t.Errorf("%s on %s after %s was disabled: status %d, %d replies, error %v; want 200 and replies",
					hostB, where, hostA, status(evs), len(echoes(evs, bdst)), err)
			}
		}
	}
}

// changeWhileForwarding runs an A connector through each instance and a B
// connector through the first for streamWindow, applies change to endpoint A 5 s in
// and waits for both instances to acknowledge the new spec. Each A request
// must end within the window and no later than its own instance's
// acknowledgment window. A subtest per instance passes only when the
// request ended before that window began, which proves it drained first;
// an end inside the window cannot be ordered against the acknowledgment
// and skips as inconclusive rather than passing. B's request must run the
// whole window untouched. It returns the new spec.
func (m *managed) changeWhileForwarding(t *testing.T, label string,
	change func() galacticv1alpha1.MASQUEEndpointSpec) galacticv1alpha1.MASQUEEndpointSpec {
	t.Helper()
	l := m.l
	as := make([]*probeRun, 0, len(m.pods))
	adsts := make([]string, 0, len(m.pods))
	for i, pod := range m.pods {
		m.waitEndpointConnected(t, pod, hostA, m.a[i], "h3")
	}
	m.waitEndpointConnected(t, m.pods[0], hostB, m.b[0], "h3")
	for i, pod := range m.pods {
		dst := l.workloadOn(t, m.a[i].tn, pod.Spec.NodeName).addr
		as = append(as, m.endpointStart(t, fmt.Sprintf("%s-a-%d", label, i+1), pod, hostA, m.a[i], "h3",
			streamWindow, dst))
		adsts = append(adsts, dst)
	}
	bdst := l.workloadOn(t, m.b[0].tn, m.pods[0].Spec.NodeName).addr
	pb := m.endpointStart(t, label+"-b", m.pods[0], hostB, m.b[0], "h3", streamWindow, bdst)
	time.Sleep(5 * time.Second)
	changedWall := time.Now()
	changed := wallToBoot(changedWall)
	spec, acks := m.watchAcks(t, endpointA, changedWall, change, m.pods[:]...)
	for i, p := range as {
		evs := p.wait(l, t)
		rs := echoes(evs, adsts[i])
		end, early := ended(evs, streamWindow)
		where := m.pods[i].Spec.NodeName
		lo, hi := wallToBoot(acks[i].lo), wallToBoot(acks[i].hi)
		l.record(t, fmt.Sprintf("%s acknowledged by the instance on %s between", label, where),
			fmt.Sprintf("%v and %v", lo-changed, hi-changed))
		if status(evs) != 200 || len(rs) == 0 {
			t.Errorf("%s's request on %s before the %s: status %d, %d replies", hostA, where, label, status(evs),
				len(rs))
			continue
		}
		last := rs[len(rs)-1].T
		l.record(t, fmt.Sprintf("%s's request on %s: last reply and end after the %s", hostA, where, label),
			fmt.Sprintf("%v %v", last-changed, end-changed))
		t.Run("drained-before-ack-"+where, func(t *testing.T) {
			switch drainOrder(early, end, lo, hi) {
			case drainedAfter:
				t.Errorf("%s's request on %s did not drain before the %s was acknowledged: end %v (early %v), "+
					"last reply %v, acknowledged by %v after the change", hostA, where, label, end-changed, early,
					last-changed, hi-changed)
			case drainUnordered:
				t.Skipf("inconclusive: %s's request on %s ended %v after the %s, inside its instance's "+
					"acknowledgment window [%v, %v]; the order is not established", hostA, where, end-changed, label,
					lo-changed, hi-changed)
			case drainedBefore:
			}
		})
	}
	evs := pb.wait(l, t)
	requireSessionFor(t, hostB+"'s request", evs, streamWindow, 1, m.b[0].issued.Prefix)
	rs := echoes(evs, bdst)
	l.record(t, label+": "+hostB+"'s request", fmt.Sprintf("%d/%d, largest gap %v", len(rs), sentCount(evs),
		largestGap(rs)))
	if len(rs) < sentCount(evs)*9/10 || largestGap(rs) > time.Second {
		t.Errorf("%s's request during the %s of %s: %d of %d answered with a %v gap", hostB, label, hostA, len(rs),
			sentCount(evs), largestGap(rs))
	}
	return spec
}

// teardownManaged records the second instance's attachments for the link
// check and runs the service teardown, which deletes the namespace and with
// it the registrations, Secrets and fences.
func (m *managed) teardownManaged(t *testing.T) {
	conns := []*svcConnector{m.a[0], m.a[1], m.b[0], m.b[1], m.cA20}
	for _, pod := range m.pods {
		if pod == nil {
			continue
		}
		for _, c := range conns {
			if c != nil {
				m.attachment(t, pod, c)
			}
		}
	}
	m.teardown(t)
	var fences corev1.ConfigMapList
	if err := m.l.c.List(context.Background(), &fences, client.InNamespace(svcNS),
		client.HasLabels{endpoints.FenceLabel}); err == nil && len(fences.Items) > 0 {
		t.Errorf("%d endpoint fences remain in %s after teardown", len(fences.Items),
			svcNS)
	}
}

// TestDrainOrder checks the drain ordering without a lab. Times are after
// the change. The acknowledgment is decided at 1.0 s, so its heartbeat
// reads 1 s and the watch delivers the write at 1.6 s: the window is
// [1 s, 1.6 s].
func TestDrainOrder(t *testing.T) {
	const ms = time.Millisecond
	lo, hi := 1000*ms, 1600*ms
	for _, tc := range []struct {
		name  string
		early bool
		end   time.Duration
		want  drain
	}{
		{"ended before the window", true, 900 * ms, drainedBefore},
		// Acknowledged first, request ended second, observed last: an upper
		// bound alone would pass this; the order is not established.
		{"ended after the decision, before delivery", true, 1300 * ms, drainUnordered},
		{"ended at the window's start", true, lo, drainUnordered},
		{"ended at the window's end", true, hi, drainUnordered},
		{"ended after the window", true, 1700 * ms, drainedAfter},
		{"still open when the window ran out", false, 900 * ms, drainedAfter},
	} {
		if got := drainOrder(tc.early, tc.end, lo, hi); got != tc.want {
			t.Errorf("%s: drainOrder(%v, %v, %v, %v) = %d, want %d", tc.name, tc.early, tc.end, lo, hi, got,
				tc.want)
		}
	}
}
