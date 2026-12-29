// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/intf"
	"go.datum.net/galactic/internal/plumbing/nldump"
)

// directionRepeats is how many fresh-namespace transfers the repeated test runs.
const directionRepeats = 20

const (
	directionVPC        = "kV7"
	directionAttachment = "abc"
	directionPort       = 40000
	// Payload sizes differ by more than the frame overhead of the extra
	// datagrams and any neighbor or link-local traffic the links carry.
	instanceSendBytes = 200 * 1000
	hostSendBytes     = 50 * 1000
	datagramSize      = 1000
	// receiveBufferBytes holds an entire sendUDP burst (each datagram's
	// payload plus its per-skb kernel overhead). SO_RCVBUFFORCE ignores
	// net.core.rmem_max, so the receiver keeps the whole burst buffered even
	// when the scheduler does not run its reader goroutine promptly; a plain
	// SetReadBuffer is capped by rmem_max and cannot. Without this, a loaded
	// runner overflows the default (~212992 byte) receive queue, drops
	// datagrams, and sendUDP fails waiting for bytes that never arrive.
	// The test already requires root (CAP_NET_ADMIN), which SO_RCVBUFFORCE needs.
	receiveBufferBytes = 4 << 20
)

var (
	directionHostAddr     = &net.IPNet{IP: net.ParseIP("fd00:db8::1"), Mask: net.CIDRMask(64, 128)}
	directionInstanceAddr = &net.IPNet{IP: net.ParseIP("fd00:db8::2"), Mask: net.CIDRMask(64, 128)}
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root (CAP_NET_ADMIN) to create a network namespace; re-run via sudo")
	}
}

// TestAttachmentCollector_DirectionOnRealVeth sends a known number of bytes
// each way across a veth whose host end is named as an attachment's host link,
// and requires transmit_bytes_total to count what the instance side sent and
// receive_bytes_total to count what the host side sent toward it.
func TestAttachmentCollector_DirectionOnRealVeth(t *testing.T) {
	requireRoot(t)
	runDirectionTransfer(t)
}

// TestAttachmentCollector_DirectionOnRealVethRepeated runs the transfer in
// fresh namespaces many times. Every run starts with cold neighbor tables, the
// state a loaded runner turned into a short read, so a single pass proves little.
func TestAttachmentCollector_DirectionOnRealVethRepeated(t *testing.T) {
	requireRoot(t)
	for i := range directionRepeats {
		t.Run(fmt.Sprintf("run%02d", i), runDirectionTransfer)
	}
}

func runDirectionTransfer(t *testing.T) {
	t.Helper()
	hostNS, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create host netns: %v", err)
	}
	t.Cleanup(func() { _ = hostNS.Close() })
	instanceNS, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create instance netns: %v", err)
	}
	t.Cleanup(func() { _ = instanceNS.Close() })

	hostName := intf.GenerateInterfaceNameHost(directionVPC, directionAttachment)
	err = hostNS.Do(func(ns.NetNS) error {
		return setupDirectionVeth(hostName, int(instanceNS.Fd()))
	})
	if err != nil {
		t.Fatalf("set up veth: %v", err)
	}
	if err := instanceNS.Do(func(ns.NetNS) error { return configurePeer("peer0") }); err != nil {
		t.Fatalf("configure instance side: %v", err)
	}
	waitForDAD(t, hostNS, hostName, directionHostAddr.IP)
	waitForDAD(t, instanceNS, "peer0", directionInstanceAddr.IP)
	pinNeighbor(t, hostNS, hostName, instanceNS, "peer0", directionInstanceAddr.IP)
	pinNeighbor(t, instanceNS, "peer0", hostNS, hostName, directionHostAddr.IP)

	before := gatherDirection(t, hostNS)
	sendUDP(t, instanceNS, hostNS, directionHostAddr.IP, instanceSendBytes)
	sendUDP(t, hostNS, instanceNS, directionInstanceAddr.IP, hostSendBytes)
	after := gatherDirection(t, hostNS)

	transmit := after[attachmentTransmitName] - before[attachmentTransmitName]
	receive := after[attachmentReceiveName] - before[attachmentReceiveName]
	t.Logf("instance sent %d payload bytes, transmit_bytes_total rose %v; host sent %d, receive_bytes_total rose %v",
		instanceSendBytes, transmit, hostSendBytes, receive)
	if transmit < instanceSendBytes {
		t.Errorf("transmit_bytes_total rose %v, want >= %d bytes the instance sent", transmit, instanceSendBytes)
	}
	if receive < hostSendBytes {
		t.Errorf("receive_bytes_total rose %v, want >= %d bytes sent to the instance", receive, hostSendBytes)
	}
	if transmit <= receive {
		t.Errorf("transmit_bytes_total rose %v, receive_bytes_total %v; want transmit larger, as the instance sent more",
			transmit, receive)
	}
}

// setupDirectionVeth creates the veth in the current namespace, moves the peer
// into the namespace behind instanceFd, and brings up the host end.
func setupDirectionVeth(hostName string, instanceFd int) error {
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostName}, PeerName: "peer0"}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("add veth %s: %w", hostName, err)
	}
	peer, err := netlink.LinkByName("peer0")
	if err != nil {
		return fmt.Errorf("find peer: %w", err)
	}
	if err := netlink.LinkSetNsFd(peer, instanceFd); err != nil {
		return fmt.Errorf("move peer: %w", err)
	}
	host, err := netlink.LinkByName(hostName)
	if err != nil {
		return fmt.Errorf("find host end: %w", err)
	}
	if err := netlink.AddrAdd(host, &netlink.Addr{IPNet: directionHostAddr, Flags: unix.IFA_F_NODAD}); err != nil {
		return fmt.Errorf("add host address: %w", err)
	}
	return netlink.LinkSetUp(host)
}

// configurePeer addresses and brings up the instance end.
func configurePeer(name string) error {
	peer, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("find peer: %w", err)
	}
	if err := netlink.AddrAdd(peer, &netlink.Addr{IPNet: directionInstanceAddr, Flags: unix.IFA_F_NODAD}); err != nil {
		return fmt.Errorf("add peer address: %w", err)
	}
	return netlink.LinkSetUp(peer)
}

// waitForDAD waits until the address is no longer tentative on the link.
func waitForDAD(t *testing.T, netns ns.NetNS, link string, ip net.IP) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ready := false
		err := netns.Do(func(ns.NetNS) error {
			l, err := netlink.LinkByName(link)
			if err != nil {
				return err
			}
			addrs, err := netlink.AddrList(l, netlink.FAMILY_V6)
			if err != nil {
				return err
			}
			for _, a := range addrs {
				if a.IP.Equal(ip) && a.Flags&unix.IFA_F_TENTATIVE == 0 {
					ready = l.Attrs().OperState == netlink.OperUp
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("check %s on %s: %v", ip, link, err)
		}
		if ready {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s on %s not usable after 5s", ip, link)
}

// probeUntilReceived writes a one-byte datagram every 20 ms until ready closes,
// and fails after 5 seconds. Datagrams the kernel drops while the veth and its
// addresses settle are then probes, not part of the measured transfer.
func probeUntilReceived(out *net.UDPConn, ready <-chan struct{}) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := out.Write([]byte{0}); err != nil {
			return err
		}
		select {
		case <-ready:
			return nil
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return errors.New("no probe datagram reached the receiver in 5 seconds")
		}
	}
}

// pinNeighbor adds a permanent neighbor entry in netns for ip, the address on
// the other end of the veth, so the first datagram needs no neighbor discovery.
// Without it the kernel queues datagrams for an unresolved neighbor in a
// buffer of about 212992 bytes, which holds 92 of the 1000 byte datagrams; on
// a loaded runner discovery can outlast the burst and the rest are dropped.
func pinNeighbor(t *testing.T, netns ns.NetNS, link string, peerNS ns.NetNS, peerLink string, ip net.IP) {
	t.Helper()
	var mac net.HardwareAddr
	err := peerNS.Do(func(ns.NetNS) error {
		l, err := netlink.LinkByName(peerLink)
		if err != nil {
			return err
		}
		mac = l.Attrs().HardwareAddr
		return nil
	})
	if err != nil {
		t.Fatalf("read the address of %s: %v", peerLink, err)
	}
	err = netns.Do(func(ns.NetNS) error {
		l, err := netlink.LinkByName(link)
		if err != nil {
			return err
		}
		return netlink.NeighSet(&netlink.Neigh{
			LinkIndex:    l.Attrs().Index,
			Family:       netlink.FAMILY_V6,
			State:        netlink.NUD_PERMANENT,
			IP:           ip,
			HardwareAddr: mac,
		})
	})
	if err != nil {
		t.Fatalf("add a neighbor entry for %s on %s: %v", ip, link, err)
	}
}

// sendUDP sends total payload bytes from fromNS to dst, a socket listening in
// toNS, and waits until the receiver has read them all. It first sends
// one-byte probes until the receiver sees one, so the datagrams the kernel
// drops while a fresh veth settles are probes and not part of the count.
func sendUDP(t *testing.T, fromNS, toNS ns.NetNS, dst net.IP, total int) {
	t.Helper()
	var conn *net.UDPConn
	err := toNS.Do(func(ns.NetNS) error {
		var err error
		conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: dst, Port: directionPort})
		if err != nil {
			return err
		}
		return forceReceiveBuffer(conn, receiveBufferBytes)
	})
	if err != nil {
		t.Fatalf("listen on %s: %v", dst, err)
	}
	defer conn.Close() //nolint:errcheck // best-effort close of the test socket

	got := make(chan int, 1)
	ready := make(chan struct{})
	go func() {
		buf := make([]byte, 2*datagramSize)
		n := 0
		probed := false
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		for n < total {
			m, err := conn.Read(buf)
			if err != nil {
				break
			}
			if m < datagramSize {
				if !probed {
					probed = true
					close(ready)
				}
				continue
			}
			n += m
		}
		got <- n
	}()

	err = fromNS.Do(func(ns.NetNS) error {
		out, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: dst, Port: directionPort})
		if err != nil {
			return err
		}
		defer out.Close() //nolint:errcheck // best-effort close of the test socket
		if err := probeUntilReceived(out, ready); err != nil {
			return err
		}
		payload := make([]byte, datagramSize)
		for sent := 0; sent < total; sent += datagramSize {
			if _, err := out.Write(payload); err != nil {
				return err
			}
			// Pace the sender so the receive queue does not overflow.
			time.Sleep(100 * time.Microsecond)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("send to %s: %v", dst, err)
	}
	if n := <-got; n < total {
		t.Fatalf("receiver at %s read %d bytes, want %d", dst, n, total)
	}
}

// forceReceiveBuffer sets the socket's receive buffer with SO_RCVBUFFORCE,
// which bypasses the net.core.rmem_max cap that SetReadBuffer honors.
func forceReceiveBuffer(conn *net.UDPConn, size int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, size)
	}); err != nil {
		return err
	}
	return serr
}

// gatherDirection gathers the attachment collector over nldump.LinkList in
// netns and returns each family's value for the test link. The registry runs
// collectors on their own goroutines, so the lister enters netns itself.
func gatherDirection(t *testing.T, netns ns.NetNS) map[string]float64 {
	t.Helper()
	list := func() (links []netlink.Link, err error) {
		err = netns.Do(func(ns.NetNS) error {
			links, err = nldump.LinkList()
			return err
		})
		return links, err
	}
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(NewAttachmentCollector(list))
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	out := map[string]float64{}
	for _, name := range []string{attachmentReceiveName, attachmentTransmitName} {
		got := attachmentSeries(families, name)
		if len(got) != 1 {
			t.Fatalf("%s: got %d series, want 1", name, len(got))
		}
		if v := labelValue(got[0], "vpc"); v != directionVPC {
			t.Fatalf("%s: vpc = %q, want %q", name, v, directionVPC)
		}
		out[name] = metricValue(got[0])
	}
	return out
}
