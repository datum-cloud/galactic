// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeconformance_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestMASQUEPublicListener is Phase 5 of the Edge public listener design
// (docs/designs/edge-public-listener.md, #1512): the shipped MASQUE service
// served through dfw's public listener instead of a Service. It deploys the
// service as TestMASQUEService does, but with the provider overlay that
// includes config/masque/provider/components/public-listener, and checks:
//
//   - the provider pod runs with no host namespace, hostPath or added
//     capability;
//   - the EdgeListener is Accepted and Programmed, with the provider's
//     listener attachment serving;
//   - an off-fabric client on remote-host connects to the listener's VIPs
//     over HTTP/3 and HTTP/2, over IPv6 and IPv4, and exchanges 1280-byte
//     packets in both directions with a workload in its gVPC;
//   - HTTP/2 still connects with the client's UDP/443 blocked, which an
//     HTTP/3 attempt proves.
//
// The provider runs on edgeNode1, and every dfw edge node also runs a
// gateway, so the VIPs are pinned on tr1 to edgeNode2's gateway: the
// gateway that receives each packet is not the backend's node. The listener
// serves only once core counts the backend, which needs gateway local
// delivery (#1526) or a backend node without a gateway. Needs galactic-edge
// deployed with the lab controller overlay's ingress flags. Run it with
// task verify:masque-listener.
func TestMASQUEPublicListener(t *testing.T) {
	l := getLab(t)
	t.Cleanup(func() { l.writeSummary(t) })
	s := &service{l: l, ca: newTestCA(t, "masque listener CA"), otherCA: newTestCA(t, "masque other CA"),
		links: map[string]string{}, unrelated: map[string]types.UID{}}
	pl := &publicListener{s: s}
	if os.Getenv("EDGE_CONFORMANCE_KEEP") == "" {
		t.Cleanup(func() { pl.teardown(t) })
		t.Cleanup(pl.unpin)
	}
	if !t.Run("setup", pl.setup) {
		t.FailNow()
	}
	t.Run("unprivileged", pl.rowUnprivileged)
	if !t.Run("listener-serving", pl.rowServing) {
		t.FailNow()
	}
	for _, f := range listenerVIPs {
		for _, transport := range []string{"h3", "h2"} {
			t.Run(transport+"-"+f.name, func(t *testing.T) { pl.rowConnect(t, f, transport) })
		}
	}
	t.Run("h2-udp-blocked", pl.rowUDPBlocked)
}

// The listener's fixed values: the EdgeListener the component and the lab
// overlay define, and the ingress gVPC galactic-controller creates for the
// masque provider.
const (
	plNamespace   = "galactic-system"
	plListener    = "masque-public"
	plService     = "masque-ingress"
	plIngressVPC  = "edge-ingress-masque"
	plPort        = 443
	plProbeOnHost = "/usr/local/bin/edgeprobe"
	plCAOnHost    = "/usr/local/share/masque-listener-ca.pem"
	// plBackendNode runs the provider; plGateway receives the client's
	// packets.
	plBackendNode = edgeNode1
	plGateway     = edgeNode2
)

// listenerVIPs are the listener's VIPs, with tr1's uplinks to each dfw
// gateway as TestListenerBackend's families list them.
var listenerVIPs = []listenerFamily{
	{name: "ipv6", vip: "2001:db8:6060:1::443", client: listenerFamilies[0].client, uplinks: listenerFamilies[0].uplinks},
	{name: "ipv4", vip: "198.51.100.43", client: listenerFamilies[1].client, uplinks: listenerFamilies[1].uplinks},
}

// publicListener is the service under test, served through the listener.
type publicListener struct {
	s *service
	// overlayDir is the rendered overlay applied, which teardown deletes.
	overlayDir string
	// blocked records that the client's UDP/443 is blocked, for teardown.
	blocked bool
	// pins are the tr1 host routes pin changed, in order, each with the
	// route it replaced, so unpin restores exactly those.
	pins []pinnedRoute
}

// pinnedRoute is one tr1 host route pin changed and the route it replaced.
type pinnedRoute struct {
	family, route string
	// prior is the route tr1 held before, as ip route show prints it, or
	// empty when it held none.
	prior string
}

func (pl *publicListener) setup(t *testing.T) { pl.setupWith(t, "", plBackendNode) }

// setupWith is setup with extra appended to the provider overlay's patches,
// as further list items, and a ready provider pod awaited on each of nodes;
// pl.s.pod is the one on nodes[0].
func (pl *publicListener) setupWith(t *testing.T, extra string, nodes ...string) {
	s, l := pl.s, pl.s.l
	for i := 1; i <= 3; i++ {
		p := l.clientPod(t, svcTenant10, i)
		s.unrelated[p.Namespace+"/"+p.Name] = p.UID
	}
	pl.installClient(t)
	// The registration, approval and tenant bindings, then the authority,
	// as TestMASQUEService applies them. Approving the provider makes core
	// create its ingress gVPC.
	if _, err := l.kubectl("apply", "-k", s.overlay()); err != nil {
		t.Fatal(err)
	}
	svcCert, svcKey := s.ca.issue(t, strings.Split(svcAuthority, ":")[0])
	pl.applySecret(t, svcCert, svcKey)
	if _, err := l.kubectl("apply", "-k", s.overlay("authority")); err != nil {
		t.Fatal(err)
	}
	s.waitReady(t, "masque-authority", computeNode, "")
	if _, err := s.authority(t, "ledger", "init", "--vpc", svcTenant10.vpcNamespace+"/"+svcTenant10.vpc,
		"--cell", svcCell, "--connectors", svcConnectors, "--pools", svcPools); err != nil {
		t.Fatal(err)
	}
	s.c10 = s.grant(t, "c10", svcTenant10, 0x5a10, 0)
	l.record(t, "VPC 10 connector /96", s.c10.issued.Prefix)

	// The ingress gVPC's UID and /64 are immutable in the EdgeService, so
	// they are read first and patched in before the first apply.
	var uid, network string
	eventually(t, 2*time.Minute, 2*time.Second, "ingress gVPC "+plIngressVPC, func() (bool, error) {
		out, err := l.kubectl("-n", plNamespace, "get", "vpc", plIngressVPC, "-o",
			"jsonpath={.metadata.uid} {.spec.networks[0]}")
		if err != nil {
			return false, fmt.Errorf("%w (is galactic-controller deployed with the lab's --edge-ingress-* flags?)", err)
		}
		f := strings.Fields(out)
		if len(f) != 2 {
			return false, fmt.Errorf("read %q", out)
		}
		uid, network = f[0], f[1]
		return true, nil
	})
	l.record(t, "ingress gVPC", uid+" "+network)
	pl.overlayDir = filepath.Join(l.artifacts, "overlays", "masque-listener")
	l.applyOverlayOf(t, s.overlay("provider-listener"), "masque-listener", fmt.Sprintf(`patches:
  - target: {kind: EdgeService, name: %s}
    patch: |-
      - {op: replace, path: /spec/vpcRef/uid, value: %q}
      - {op: replace, path: /spec/clientPool, value: %q}
`, plService, uid, network)+extra, nil)
	for i := len(nodes) - 1; i >= 0; i-- {
		s.pod = s.waitReady(t, "masque-provider", nodes[i], "")
	}

	// Every packet enters at plGateway, not the backend's node.
	for _, f := range listenerVIPs {
		pl.pin(t, f, plGateway)
	}
}

// artifact writes b to the run's artifacts as name and returns its path.
func (pl *publicListener) artifact(t *testing.T, name string, b []byte) string {
	t.Helper()
	path := filepath.Join(pl.s.l.artifacts, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// applySecret creates or replaces the provider's TLS Secret.
func (pl *publicListener) applySecret(t *testing.T, cert, key []byte) {
	t.Helper()
	yaml, err := pl.s.l.kubectl("-n", svcNS, "create", "secret", "tls", "masque-provider-tls",
		"--cert="+pl.artifact(t, "masque-provider.crt", cert), "--key="+pl.artifact(t, "masque-provider.key", key),
		"--dry-run=client", "-o", "yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pl.s.l.kubectl("apply", "-f", pl.artifact(t, "masque-provider-tls.yaml", []byte(yaml))); err != nil {
		t.Fatal(err)
	}
}

// installClient copies edgeprobe, a static binary, and the CA that signed
// the service's certificate onto the off-fabric host.
func (pl *publicListener) installClient(t *testing.T) {
	t.Helper()
	l := pl.s.l
	ca := pl.artifact(t, "masque-listener-ca.pem", pl.s.ca.pem)
	for src, dst := range map[string]string{l.probeBin: plProbeOnHost, ca: plCAOnHost} {
		cp := exec.CommandContext(context.Background(), "docker", "cp", src, transitHost()+":"+dst)
		if out, err := cp.CombinedOutput(); err != nil {
			t.Fatalf("copy %s to %s: %v: %s", src, transitHost(), err, out)
		}
	}
}

// hostRoute is the ip family flag and the host route of f's VIP.
func hostRoute(f listenerFamily) (family, route string) {
	a := netip.MustParseAddr(f.vip)
	family = "-6"
	if a.Is4() {
		family = "-4"
	}
	return family, netip.PrefixFrom(a, a.BitLen()).String()
}

// pin routes f's VIP from tr1 to gateway only, as TestListenerBackend does.
// It records the host route tr1 held before, the first time it changes that
// route, so unpin can put it back.
func (pl *publicListener) pin(t *testing.T, f listenerFamily, gateway string) {
	t.Helper()
	up := f.uplinks[gateway]
	fam, route := hostRoute(f)
	if !slices.ContainsFunc(pl.pins, func(p pinnedRoute) bool { return p.family == fam && p.route == route }) {
		prior, err := nodeExec(transitRouter(), "ip", fam, "route", "show", "exact", route)
		if err != nil {
			t.Fatalf("read tr1's route to %s before pinning it: %v", route, err)
		}
		// Recorded before the change, so a replace that fails partway is
		// still undone.
		pl.pins = append(pl.pins, pinnedRoute{family: fam, route: route, prior: strings.TrimSpace(prior)})
	}
	if _, err := nodeExec(transitRouter(), "ip", fam, "route", "replace", route, "via", up[0], "dev",
		up[1]); err != nil {
		t.Fatal(err)
	}
}

// unpin restores each host route pin changed, newest first: the route it
// replaced, or no route when there was none. Routes pin never touched are
// left alone, including when setup failed before pinning.
func (pl *publicListener) unpin() {
	for _, p := range slices.Backward(pl.pins) {
		if p.prior == "" {
			if out, err := nodeExec(transitRouter(), "ip", p.family, "route", "del", p.route); err != nil &&
				!strings.Contains(out+err.Error(), "No such process") {
				fmt.Fprintf(os.Stderr, "unpin: delete tr1's route to %s: %v: %s\n", p.route, err, out)
			}
			continue
		}
		// ip route show prints a multipath route over several lines; replace
		// takes the same words on one.
		args := append([]string{"ip", p.family, "route", "replace"}, strings.Fields(p.prior)...)
		if out, err := nodeExec(transitRouter(), args...); err != nil {
			fmt.Fprintf(os.Stderr, "unpin: restore tr1's route %q: %v: %s\n", p.prior, err, out)
		}
	}
	pl.pins = nil
}

func (pl *publicListener) rowUnprivileged(t *testing.T) {
	spec := pl.s.pod.Spec
	if spec.HostNetwork || spec.HostPID || spec.HostIPC {
		t.Errorf("provider pod shares a host namespace: network %v, PID %v, IPC %v", spec.HostNetwork, spec.HostPID,
			spec.HostIPC)
	}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			t.Errorf("provider pod mounts hostPath %s as volume %s", v.HostPath.Path, v.Name)
		}
	}
	for _, c := range spec.Containers {
		sc := c.SecurityContext
		switch {
		case sc == nil || sc.Capabilities == nil:
			t.Errorf("container %s drops no capabilities", c.Name)
		case len(sc.Capabilities.Add) > 0:
			t.Errorf("container %s adds capabilities %v", c.Name, sc.Capabilities.Add)
		case sc.Privileged != nil && *sc.Privileged:
			t.Errorf("container %s is privileged", c.Name)
		case sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation:
			t.Errorf("container %s allows privilege escalation", c.Name)
		}
	}
	pl.s.l.record(t, "provider pod", fmt.Sprintf("%s on %s, unprivileged", pl.s.pod.Name, pl.s.pod.Spec.NodeName))
}

// rowServing waits for the EdgeListener to be Accepted and Programmed with
// the provider pod's attachment serving.
func (pl *publicListener) rowServing(t *testing.T) {
	l := pl.s.l
	var lst galacticv1alpha1.EdgeListener
	eventually(t, 3*time.Minute, 2*time.Second, "EdgeListener "+plListener+" serving", func() (bool, error) {
		if err := l.c.Get(context.Background(), client.ObjectKey{Namespace: plNamespace, Name: plListener},
			&lst); err != nil {
			return false, err
		}
		acc := meta.FindStatusCondition(lst.Status.Conditions, galacticv1alpha1.EdgeListenerAccepted)
		prog := meta.FindStatusCondition(lst.Status.Conditions, galacticv1alpha1.EdgeListenerProgrammed)
		if acc == nil || acc.Status != "True" {
			return false, fmt.Errorf("Accepted %+v", acc)
		}
		if prog == nil || prog.Status != "True" {
			return false, fmt.Errorf("Programmed %+v (LocalBackendsExcluded needs gateway local delivery, #1526)", prog)
		}
		for _, b := range lst.Status.Backends {
			if b.Serving && b.Node == plBackendNode {
				return true, nil
			}
		}
		return false, fmt.Errorf("no serving backend on %s in %+v", plBackendNode, lst.Status.Backends)
	})
	for _, b := range lst.Status.Backends {
		l.record(t, "backend "+b.Attachment, fmt.Sprintf("node %s address %s serving %v", b.Node, b.Address,
			b.Serving))
	}
}

// remoteArgs are edgeprobe's arguments for one request of c from the
// off-fabric host to f's VIP over transport, sending packetSize-byte echo
// requests to dsts for d.
func (pl *publicListener) remoteArgs(f listenerFamily, c *svcConnector, transport string, d time.Duration,
	dsts ...string) []string {
	args := cipServer{pod: &corev1.Pod{}, port: plPort, authority: svcAuthority, ca: plCAOnHost}.args(
		c.issued.Credential, c.vpc(), c.echo, d, dsts)
	// cipServer dials a pod address; the client here dials the VIP.
	args[2] = netip.AddrPortFrom(netip.MustParseAddr(f.vip), plPort).String()
	return append(args, "-transport", transport, "-size", strconv.Itoa(packetSize))
}

// remote runs one request from the off-fabric host and returns its events.
func (pl *publicListener) remote(args []string) ([]event, error) {
	out, err := nodeExec(transitHost(), append([]string{"timeout", "60", plProbeOnHost}, args...)...)
	if err != nil {
		return nil, err
	}
	var evs []event
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var e event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("edgeprobe printed %q: %w", line, err)
		}
		evs = append(evs, e)
	}
	return evs, nil
}

// rowConnect connects through f's VIP over transport, first until the
// listener answers, then for a whole window that must deliver.
func (pl *publicListener) rowConnect(t *testing.T, f listenerFamily, transport string) {
	s, l := pl.s, pl.s.l
	c := s.c10
	w := l.workloadOn(t, c.tn, computeNode)
	eventually(t, 2*time.Minute, 2*time.Second, transport+" through "+f.vip, func() (bool, error) {
		evs, err := pl.remote(pl.remoteArgs(f, c, transport, time.Second, w.addr))
		if err != nil {
			return false, err
		}
		return len(echoes(evs, w.addr)) > 0, fmt.Errorf("status %d", status(evs))
	})
	before := l.rulePackets(t, plGateway, f.vip)
	evs, err := pl.remote(pl.remoteArgs(f, c, transport, lifecycleWindow, w.addr))
	if err != nil {
		t.Fatal(err)
	}
	s.requireDelivered(t, transport+" through "+f.vip, c, transport, evs, w)
	if after := l.rulePackets(t, plGateway, f.vip); after <= before {
		t.Errorf("%s counted no packets for %s: another gateway served the VIP", plGateway, f.vip)
	}
}

// rowUDPBlocked blocks the client's UDP to port 443 on the off-fabric host,
// proves the block with an HTTP/3 attempt that must fail, and connects over
// HTTP/2 on both families.
func (pl *publicListener) rowUDPBlocked(t *testing.T) {
	s, l := pl.s, pl.s.l
	c := s.c10
	w := l.workloadOn(t, c.tn, computeNode)
	pl.blockUDP(t)
	for _, f := range listenerVIPs {
		evs, err := pl.remote(pl.remoteArgs(f, c, "h3", time.Second, w.addr))
		if err == nil && status(evs) == 200 {
			t.Fatalf("HTTP/3 to %s connected with UDP/443 blocked", f.vip)
		}
		l.record(t, "HTTP/3 to "+f.vip+" with UDP/443 blocked", fmt.Sprintf("refused (%v)", err))
		evs, err = pl.remote(pl.remoteArgs(f, c, "h2", lifecycleWindow, w.addr))
		if err != nil {
			t.Fatal(err)
		}
		s.requireDelivered(t, "h2 through "+f.vip+" with UDP/443 blocked", c, "h2", evs, w)
	}
}

// blockUDP prohibits UDP to port 443 from the off-fabric host, both
// families, with policy routing rules: its image has no packet filter.
func (pl *publicListener) blockUDP(t *testing.T) {
	t.Helper()
	pl.blocked = true
	for _, fam := range []string{"-4", "-6"} {
		if _, err := nodeExec(transitHost(), "ip", fam, "rule", "add", "pref", "100", "ipproto", "udp", "dport",
			strconv.Itoa(plPort), "prohibit"); err != nil {
			t.Fatal(err)
		}
	}
}

// unblockUDP removes blockUDP's rules.
func (pl *publicListener) unblockUDP() {
	for _, fam := range []string{"-4", "-6"} {
		_, _ = nodeExec(transitHost(), "ip", fam, "rule", "del", "pref", "100", "ipproto", "udp", "dport",
			strconv.Itoa(plPort), "prohibit")
	}
	pl.blocked = false
}

// teardown removes everything setup created: the provider and its listener
// objects first, so its attachment and the listener's NetworkServices go
// before the authority and the registration.
func (pl *publicListener) teardown(t *testing.T) {
	s, l, ctx := pl.s, pl.s.l, context.Background()
	if pl.blocked {
		pl.unblockUDP()
	}
	if pl.overlayDir != "" {
		if _, err := l.kubectl("delete", "-k", pl.overlayDir, "--ignore-not-found", "--wait=true",
			"--timeout=180s"); err != nil {
			t.Error(err)
		}
	}
	eventually(t, 2*time.Minute, time.Second, "provider pods gone", func() (bool, error) {
		var pods corev1.PodList
		err := l.c.List(ctx, &pods, client.InNamespace(svcNS), client.MatchingLabels{nameLabel: "masque-provider"})
		return err == nil && len(pods.Items) == 0, err
	})
	l.waitEdgeObjectsGone(t, svcNS)
	if _, err := l.kubectl("delete", "-k", s.overlay("authority"), "--ignore-not-found", "--wait=true",
		"--timeout=120s"); err != nil {
		t.Error(err)
	}
	var svcs galacticv1alpha1.EdgeServiceList
	if err := l.c.List(ctx, &svcs, client.InNamespace(svcTenant10.vpcNamespace)); err != nil {
		t.Error(err)
	}
	for i := range svcs.Items {
		if svcs.Items[i].Spec.ProviderRef.Name == svcProvider {
			l.deleteAndWait(t, &svcs.Items[i])
		}
	}
	if _, err := l.kubectl("delete", "-k", s.overlay(), "--ignore-not-found", "--wait=true",
		"--timeout=180s"); err != nil {
		t.Error(err)
	}
	if _, err := l.kubectl("-n", svcNS, "delete", "secret", "masque-provider-tls", "--ignore-not-found"); err != nil {
		t.Error(err)
	}
	l.requireNoEdgeAdvertisements(t, svcNS)
	for _, path := range []string{plProbeOnHost, plCAOnHost} {
		if _, err := nodeExec(transitHost(), "rm", "-f", path); err != nil {
			t.Error(err)
		}
	}
	for key, uid := range s.unrelated {
		ns, name, _ := strings.Cut(key, "/")
		var p corev1.Pod
		if err := l.c.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil || p.UID != uid {
			t.Errorf("unrelated pod %s was replaced or removed", key)
		}
	}
}
