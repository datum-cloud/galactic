// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build frr

package routing_test

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A BMP collector rebuilds a session's OPENs from its Peer Up, and GoBMP
// rejects the message when an OPEN is shorter than the 29-byte minimum. FRR
// 10.7.1 sends a bare 19-byte BGP header in an OPEN's place when it lost the
// OPEN it recorded for the session, so a collision between two connections
// must not cost the surviving connection its received OPEN.
const (
	bmpHeaderLen      = 6  // version, length, type
	bmpPeerHeaderLen  = 42 // RFC 7854 section 4.2
	bmpPeerUpFixedLen = 20 // local address, local port, remote port
	bgpHeaderLen      = 19
	bgpOpenMinLen     = 29
	bmpMsgPeerUp      = 3
)

// TestBMPPeerUpCarriesBothOpensAfterCollision reproduces a connection
// collision offline. The router with the higher router ID accepts a
// connection that sends its OPEN but receives none, while its own outgoing
// connection to the same peer establishes. The router's Peer Up for that
// session must still carry both OPENs in full.
//
// It builds the fabric-router image's patched FRR stage, or runs the image in
// FABRIC_ROUTER_IMAGE when that is set. It needs Docker and runs with -tags
// frr.
func TestBMPPeerUpCarriesBothOpensAfterCollision(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	image := os.Getenv("FABRIC_ROUTER_IMAGE")
	if image == "" {
		image = buildPatchedFRR(t)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000)
	network := "bmp-open-" + suffix
	docker(t, "network", "create", network)
	t.Cleanup(func() { dockerQuiet("network", "rm", network) })
	gateway := strings.TrimSpace(docker(t, "network", "inspect", network,
		"--format", "{{(index .IPAM.Config 0).Gateway}}"))
	gw := net.ParseIP(gateway).To4()
	if gw == nil {
		t.Fatalf("network gateway %q is not an IPv4 address", gateway)
	}
	high := net.IPv4(gw[0], gw[1], gw[2], 2).String()
	low := net.IPv4(gw[0], gw[1], gw[2], 3).String()

	// The collector is the host, where the network's gateway is. Its port is
	// reserved now and listened on once the session is up, so that FRR has
	// the target configured, and so records the session's OPENs, but connects
	// only after the session is established.
	reserve, err := net.Listen("tcp4", gateway+":0")
	if err != nil {
		t.Fatalf("reserve a BMP port: %v", err)
	}
	_, port, _ := net.SplitHostPort(reserve.Addr().String())
	_ = reserve.Close()

	// "high" has the higher BGP router ID, so it keeps its own outgoing
	// connection in a collision, and streams to the collector. "low" has no
	// neighbor yet.
	highName, lowName := "bmp-open-high-"+suffix, "bmp-open-low-"+suffix
	startFRR(t, image, network, highName, high, fmt.Sprintf(`router bgp 65000
 bgp router-id 10.255.0.2
 no bgp ebgp-requires-policy
 neighbor %s remote-as 65000
 neighbor %s timers connect 1
 address-family ipv4 unicast
 exit-address-family
 bmp targets collector
  bmp connect %s port %s min-retry 500 max-retry 1000
 exit
!
`, low, low, gateway, port))
	startFRR(t, image, network, lowName, low, `router bgp 65000
 bgp router-id 10.255.0.1
 no bgp ebgp-requires-policy
 address-family ipv4 unicast
 exit-address-family
!
`)
	waitFor(t, "high bgpd", 30*time.Second, func() bool {
		_, err := dockerErr("exec", highName, "vtysh", "-c", "show bgp summary")
		return err == nil
	})
	waitFor(t, "low bgpd", 30*time.Second, func() bool {
		_, err := dockerErr("exec", lowName, "vtysh", "-c", "show bgp summary")
		return err == nil
	})

	// A connection from low's address that never sends anything: high
	// accepts it and sends its OPEN, and receives none.
	waitFor(t, "high to start retrying its connection", 30*time.Second, func() bool {
		out, err := dockerErr("exec", highName, "vtysh", "-c", "show bgp neighbors "+low+" json")
		return err == nil && strings.Contains(out, `"bgpState":"Active"`)
	})
	docker(t, "exec", "-d", lowName, "sh", "-c", "sleep 120 | nc "+high+" 179")
	time.Sleep(time.Second)
	// low now peers with high, whose own outgoing connection to low
	// establishes the session.
	docker(t, "exec", lowName, "vtysh",
		"-c", "conf t", "-c", "router bgp 65000",
		"-c", "neighbor "+high+" remote-as 65000",
		"-c", "neighbor "+high+" timers connect 1")
	waitFor(t, "the session to establish", 60*time.Second, func() bool {
		out, err := dockerErr("exec", highName, "vtysh", "-c", "show bgp neighbors "+low+" json")
		return err == nil && strings.Contains(out, `"bgpState":"Established"`)
	})

	// Now the collector starts, and FRR's connect to it succeeds, so the Peer
	// Up it gets is built from the OPENs FRR recorded for the session.
	lis, err := net.Listen("tcp4", gateway+":"+port)
	if err != nil {
		t.Fatalf("listen for BMP: %v", err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	peerUps := make(chan peerUp, 16)
	go collectPeerUps(lis, peerUps)

	deadline := time.After(30 * time.Second)
	for {
		select {
		case up := <-peerUps:
			t.Logf("Peer Up %s sent=%d received=%d", up.peer, up.sent, up.received)
			if up.peer != low {
				continue // the Loc-RIB instance peer
			}
			if up.sent < bgpOpenMinLen || up.received < bgpOpenMinLen {
				t.Fatalf("Peer Up for %s carries a %d-byte sent OPEN and a %d-byte received OPEN; "+
					"each must be at least %d bytes (FRR's placeholder is %d)",
					low, up.sent, up.received, bgpOpenMinLen, bgpHeaderLen)
			}
			return
		case <-deadline:
			t.Fatalf("no Peer Up for %s reached the collector", low)
		}
	}
}

// buildPatchedFRR builds the fabric-router Dockerfile's FRR stage and returns
// the image's name.
func buildPatchedFRR(t *testing.T) string {
	t.Helper()
	image := "galactic-fabric-router-frr:bmp-open-test"
	docker(t, "build", "-f", filepath.Join(repoRoot(t), "containers", "fabric-router", "Dockerfile"),
		"--target", "frr-patched", "-t", image, repoRoot(t))
	return image
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// startFRR runs a bgpd-only FRR with the BMP module, configured with conf.
func startFRR(t *testing.T, image, network, name, ip, conf string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"daemons":    "bgpd=yes\nzebra=no\nbgpd_options=\"   -A 127.0.0.1 -M bmp\"\nvtysh_enable=yes\n",
		"vtysh.conf": "",
		"frr.conf":   conf,
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	docker(t, "run", "-d", "--name", name, "--network", network, "--ip", ip,
		"--privileged", "-v", dir+":/etc/frr", image)
	t.Cleanup(func() { dockerQuiet("rm", "-f", name) })
}

type peerUp struct {
	peer           string
	sent, received int
}

// collectPeerUps accepts BMP connections and reports each Peer Up's peer
// address and the length of each OPEN it carries.
func collectPeerUps(lis net.Listener, out chan<- peerUp) {
	for {
		c, err := lis.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				var h [bmpHeaderLen]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				body := make([]byte, int(binary.BigEndian.Uint32(h[1:5]))-bmpHeaderLen)
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if h[5] != bmpMsgPeerUp || len(body) < bmpPeerHeaderLen+bmpPeerUpFixedLen {
					continue
				}
				// Per-peer header: type, flags, distinguisher (8), address (16).
				up := peerUp{peer: net.IP(body[10+12 : 10+16]).String()}
				opens := body[bmpPeerHeaderLen+bmpPeerUpFixedLen:]
				up.sent, opens = openLen(opens)
				up.received, _ = openLen(opens)
				select {
				case out <- up:
				default:
				}
			}
		}()
	}
}

// openLen returns the length of the BGP message at the start of b, and the
// rest of b after it. The length sits after the 16-byte marker.
func openLen(b []byte) (int, []byte) {
	if len(b) < bgpHeaderLen {
		return 0, nil
	}
	n := int(binary.BigEndian.Uint16(b[16:18]))
	if n > len(b) {
		return n, nil
	}
	return n, b[n:]
}

func waitFor(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	end := time.Now().Add(timeout)
	for !ok() {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func dockerErr(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	return string(out), err
}

func dockerQuiet(args ...string) { _, _ = dockerErr(args...) }

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := dockerErr(args...)
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}
