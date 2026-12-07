package connectip

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	api "go.datum.net/galactic/api/v1alpha1"
)

func TestIsolatedResolverDNS(t *testing.T) {
	requireRoot(t)
	network, backend := newNetnsTUN(t)
	host := netip.MustParseAddr("fd00:b::53")
	var sock *net.UDPConn
	err := network.Do(func(ns.NetNS) error {
		link, err := netlink.LinkByName("cip0")
		if err != nil {
			return err
		}
		addr, err := netlink.ParseAddr(host.String() + "/128")
		if err != nil {
			return err
		}
		addr.Flags = unix.IFA_F_NODAD
		if err = netlink.AddrAdd(link, addr); err != nil {
			return err
		}
		sock, err = net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, 53)))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	var tick atomic.Int64
	origin := time.Now().UTC().Truncate(time.Second)
	now := func() time.Time { return origin.Add(time.Duration(tick.Load())) }
	grant := NewResolverGrant(now)
	proof := &api.MASQUEResolverRoute{Host: host.String() + "/128", NotAfter: meta.NewTime(origin.Add(time.Minute))}
	base := []netip.Prefix{testRoute}
	grant.Update(proof, base)
	env := startServer(t, func(cfg *Config) { cfg.Backend = resolverBackend{backend, grant} })
	client := env.dialH2(t)
	stream, status := client.request(t, env.addr, authHeaders(tokenAlice, vpcBlue))
	if status != 200 ||
		stream.receiptHost != proof.Host ||
		stream.receiptUntil != proof.NotAfter.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("receipt %d %s %s", status, stream.receiptHost, stream.receiptUntil)
	}
	ass := stream.nextCapsule(t)
	if ass.typ != capsuleAddressAssign {
		t.Fatal("no assignment")
	}
	prefix := parseAssignments(t, ass.value)[0].prefix
	clientIP := prefix.Addr().Next()
	peer := net.UDPAddrFromAddrPort(netip.AddrPortFrom(clientIP, 40000))
	routes := func(active bool) {
		cap := stream.nextCapsule(t)
		if cap.typ != capsuleRouteAdvertisement ||
			bytes.Contains(cap.value, append(host.AsSlice(), host.AsSlice()...)) != active {
			t.Fatalf("route active=%t: %x", active, cap.value)
		}
	}
	routes(true)
	probe := func(label string, id int, active bool) {
		t.Helper()
		query := []byte{0, byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 28, 0, 1}
		pkt := make([]byte, 48+len(query))
		putLoadPacket(pkt, clientIP, host, 0, 0)
		binary.BigEndian.PutUint16(pkt[42:], 53)
		copy(pkt[48:], query)
		var sum uint32
		for _, part := range [][]byte{pkt[8:40], pkt[40:]} {
			for index := 0; index < len(part); index += 2 {
				sum += uint32(part[index]) << 8
				if index+1 < len(part) {
					sum += uint32(part[index+1])
				}
			}
		}
		sum += uint32(len(pkt)-40) + 17
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(pkt[46:], ^uint16(sum))
		stream.sendDatagram(t, pkt)
		stream.sendDatagram(t, echoRequest(t, clientIP, testTarget, id, 100))
		if echoID(t, parseICMPv6(t, stream.readDatagram(t))) != id {
			t.Fatal("baseline")
		}
		if err := sock.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, src, err := sock.ReadFromUDP(buf)
		if active {
			if err != nil || !bytes.Equal(buf[:n], query) || src.AddrPort() != peer.AddrPort() {
				t.Fatalf("query: %v %v %x", err, src, buf[:n])
			}
		} else if !os.IsTimeout(err) {
			t.Fatalf("query unexpectedly delivered: %v", err)
		}
		reply := bytes.Clone(query)
		reply[2] = 0x81
		reply[3] = 0x80
		if _, err = sock.WriteToUDP(reply, peer); err != nil {
			t.Fatal(err)
		}
		if active {
			ret := stream.readDatagram(t)
			if len(ret) < 48 || ret[6] != 17 || !bytes.Equal(ret[8:24], host.AsSlice()) || !bytes.Equal(ret[48:], reply) {
				t.Fatalf("bad DNS return: %x", ret)
			}
		}
		time.Sleep(20 * time.Millisecond)
		stream.sendDatagram(t, echoRequest(t, clientIP, testTarget, id+100, 100))
		if echoID(t, parseICMPv6(t, stream.readDatagram(t))) != id+100 {
			t.Fatal("baseline marker")
		}
		t.Logf("stream=%d %s: DNS query and reply delivered=%t; baseline echo round trip OK", stream.id, label, active)
	}
	tick.Store(int64(time.Minute) - 1)
	probe("deadline-1ns", 1, true)
	tick.Add(1)
	probe("deadline", 2, false)
	tick.Add(1)
	probe("deadline+1ns", 3, false)
	proof.NotAfter = meta.NewTime(origin.Add(2 * time.Minute))
	grant.Update(proof, base)
	routes(true)
	probe("renewed", 4, true)
	grant.Update(nil, base)
	routes(false)
	probe("withdrawn", 5, false)
}
