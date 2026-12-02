// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command edgeprobe is the Galactic Edge conformance suite's packet probe.
// The suite copies it onto a lab node and runs it inside a pod's network
// namespace with nsenter. Every event it prints is a JSON line stamped with
// CLOCK_BOOTTIME, the clock edge leases are timed on, so the suite can
// compare packet times with a lease's renew-start.
//
//	edgeprobe send -to [addr]:port -interval 20ms -duration 30s [-device dev]
//	    sends numbered UDP datagrams, from a socket bound to dev when given,
//	    and prints each reply: {"t","seq","from","reply"}, then {"t","sent"}
//	edgeprobe sniff -iface link -port 7777 -duration 30s
//	    prints each IPv6 UDP datagram to port on link: {"t","src","dst"},
//	    then {"t","end"} when the capture ends
//	edgeprobe sniff -iface link -icmp -duration 30s
//	    prints each ICMPv6 echo request on link instead: {"t","src","dst","id"}
//	edgeprobe connectip -server [addr]:port -authority host:port -ca file \
//	        -token T -vpc V -to addr -duration 5s [-transport h3|h2]
//	    pings addr through one CONNECT-IP request over HTTP/3, or over
//	    HTTP/2 with -transport h2 (see connectIP)
//	edgeprobe egresskind -iface link
//	    prints the uSID datapath's delivery kind for a host link (see egressKind)
//	edgeprobe rib -socket path -prefix p -interval 200ms -duration 30s
//	    counts a galactic-router's EVPN routes for p through its GoBGP API
//	    socket on every poll and prints each change: {"t","paths"} (see rib)
//	edgeprobe tcpsink -listen [addr]:port -timeout 1m
//	    accepts one TCP connection and prints how many bytes it carried:
//	    {"t","listening"}, then {"t","from","bytes"} (see tcpSink)
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: edgeprobe send|sniff|connectip|egresskind|rib|tcpsink [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "send":
		err = send(os.Args[2:])
	case "sniff":
		err = sniff(os.Args[2:])
	case "connectip":
		err = connectIP(os.Args[2:])
	case "egresskind":
		err = egressKind(os.Args[2:])
	case "rib":
		err = rib(os.Args[2:])
	case "tcpsink":
		err = tcpSink(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "edgeprobe:", err)
		os.Exit(1)
	}
}

func boottime() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return ts.Nano()
}

var out = json.NewEncoder(os.Stdout)

func send(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	to := fs.String("to", "", "destination [address]:port")
	interval := fs.Duration("interval", 20*time.Millisecond, "time between datagrams")
	duration := fs.Duration("duration", 10*time.Second, "how long to send")
	device := fs.String("device", "", "bind the socket to this device, such as a pod VRF")
	_ = fs.Parse(args)
	dst, err := netip.ParseAddrPort(*to)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{}
	if *device != "" {
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, *device)
			}); err != nil {
				return err
			}
			return serr
		}
	}
	pc, err := lc.ListenPacket(context.Background(), "udp6", "")
	if err != nil {
		return err
	}
	conn := pc.(*net.UDPConn)
	defer func() { _ = conn.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			t := boottime()
			reply := string(buf[:n])
			seq := -1
			if i := strings.LastIndexByte(reply, ' '); i >= 0 {
				seq, _ = strconv.Atoi(reply[i+1:])
			}
			_ = out.Encode(map[string]any{"t": t, "seq": seq, "from": from.Addr().String(), "reply": reply})
		}
	}()
	tick := time.NewTicker(*interval)
	defer tick.Stop()
	deadline := time.Now().Add(*duration)
	sent := 0
	for time.Now().Before(deadline) {
		if _, err := conn.WriteToUDPAddrPort([]byte(strconv.Itoa(sent)), dst); err != nil &&
			!errors.Is(err, unix.ENETUNREACH) && !errors.Is(err, unix.EHOSTUNREACH) {
			return err
		}
		sent++
		<-tick.C
	}
	time.Sleep(200 * time.Millisecond)
	_ = conn.Close()
	<-done
	return out.Encode(map[string]any{"t": boottime(), "sent": sent})
}

func sniff(args []string) error {
	fs := flag.NewFlagSet("sniff", flag.ExitOnError)
	iface := fs.String("iface", "", "link to capture on")
	port := fs.Uint("port", 7777, "UDP destination port")
	echo := fs.Bool("icmp", false, "capture ICMPv6 echo requests instead of UDP")
	duration := fs.Duration("duration", 10*time.Second, "how long to capture")
	_ = fs.Parse(args)
	ifi, err := net.InterfaceByName(*iface)
	if err != nil {
		return err
	}
	// ETH_P_ALL: a device's transmit path, which is how the kernel hands
	// a packet to a TUN device's reader, is copied only to sockets bound
	// to every protocol.
	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(proto))
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}); err != nil {
		return err
	}
	tv := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	deadline := time.Now().Add(*duration)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		// Both directions are read: on a TUN device, a packet the kernel
		// delivers to the provider is outgoing. The port filter keeps
		// requests and drops the provider's replies.
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENETDOWN) {
			// The device went away, as when its pod is deleted: the
			// capture ends there.
			return out.Encode(map[string]any{"t": boottime(), "end": true, "error": err.Error()})
		}
		if err != nil {
			return err
		}
		t := boottime()
		p := buf[:n]
		if len(p) < 48 || p[0]>>4 != 6 {
			continue
		}
		src, _ := netip.AddrFromSlice(p[8:24])
		dst, _ := netip.AddrFromSlice(p[24:40])
		switch {
		case *echo && p[6] == unix.IPPROTO_ICMPV6 && p[40] == 128:
			_ = out.Encode(map[string]any{"t": t, "src": src.String(), "dst": dst.String(),
				"id": binary.BigEndian.Uint16(p[44:46])})
		case !*echo && p[6] == unix.IPPROTO_UDP && uint(binary.BigEndian.Uint16(p[42:44])) == *port:
			_ = out.Encode(map[string]any{"t": t, "src": src.String(), "dst": dst.String()})
		}
	}
	return out.Encode(map[string]any{"t": boottime(), "end": true})
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
