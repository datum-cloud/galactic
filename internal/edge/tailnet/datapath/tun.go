// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"github.com/tailscale/wireguard-go/tun"
)

// DefaultMTU is the MTU the engine is told the packet device has, the
// Tailscale client's own default.
const DefaultMTU = 1280

// PacketDevice is an attachment's packet device: one IP packet per Read and
// Write, with no packet-information header, as internal/edge/masque.OpenTUN
// opens it.
type PacketDevice interface {
	io.ReadWriteCloser
}

// TUN is the tun.Device the engine runs over. It passes packets between
// the engine and a PacketDevice, dropping every packet its Table refuses.
type TUN struct {
	dev   PacketDevice
	table *Table
	name  string
	mtu   int

	events    chan tun.Event
	closeOnce sync.Once
	closeErr  error

	dropped map[string]*atomic.Uint64

	// readOut is where tests' background reader hands packets on.
	readOut <-chan []byte
}

var _ tun.Device = (*TUN)(nil)

// NewTUN returns a TUN over dev, named name for logs, that filters by
// table. mtu is the MTU reported to the engine; zero uses DefaultMTU.
func NewTUN(dev PacketDevice, name string, mtu int, table *Table) *TUN {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	t := &TUN{dev: dev, table: table, name: name, mtu: mtu, events: make(chan tun.Event, 1),
		dropped: map[string]*atomic.Uint64{}}
	for dir, reasons := range dropReasons {
		for _, r := range reasons {
			t.dropped[dir+"/"+r] = new(atomic.Uint64)
		}
	}
	t.events <- tun.EventUp
	return t
}

// Table returns the table t filters by.
func (t *TUN) Table() *Table { return t.table }

// Dropped returns how many packets t dropped in direction ("to_vpc", or
// "to_devices" toward the tailnet) for reason.
func (t *TUN) Dropped(direction, reason string) uint64 {
	if c, ok := t.dropped[direction+"/"+reason]; ok {
		return c.Load()
	}
	return 0
}

// DroppedTotal returns how many packets t dropped in direction, for any
// reason.
func (t *TUN) DroppedTotal(direction string) uint64 {
	var n uint64
	for k, c := range t.dropped {
		if len(k) > len(direction) && k[:len(direction)+1] == direction+"/" {
			n += c.Load()
		}
	}
	return n
}

func (t *TUN) drop(direction, reason string) {
	t.dropped[direction+"/"+reason].Add(1)
	droppedPackets.WithLabelValues(direction, reason).Inc()
}

// CountACLDenied counts n packets toward the VPC that the engine's own
// packet filter dropped, as the tailnet's ACL denies them, as acl_denied.
// They never reach t.
func (t *TUN) CountACLDenied(n uint64) {
	if n == 0 {
		return
	}
	t.dropped[directionToVPC+"/"+dropACLDenied].Add(n)
	droppedPackets.WithLabelValues(directionToVPC, dropACLDenied).Add(float64(n))
}

// File implements tun.Device. There is no file to hand out: the engine
// must read and write through t.
func (t *TUN) File() *os.File { return nil }

// Read implements tun.Device: it returns the next packet from the packet
// device addressed to a live device, dropping the others.
func (t *TUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := t.dev.Read(bufs[0][offset:])
		if err != nil {
			return 0, err
		}
		pkt := bufs[0][offset : offset+n]
		if reason := t.table.checkToDevice(pkt); reason != "" {
			t.drop(directionToDevices, reason)
			continue
		}
		sizes[0] = n
		return 1, nil
	}
}

// Write implements tun.Device: it writes each packet a device may send to
// the packet device and drops the rest. Dropped packets count as written.
func (t *TUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		pkt := b[offset:]
		if reason := t.table.checkToVPC(pkt); reason != "" {
			t.drop(directionToVPC, reason)
			continue
		}
		if _, err := t.dev.Write(pkt); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

// MTU implements tun.Device.
func (t *TUN) MTU() (int, error) { return t.mtu, nil }

// Name implements tun.Device.
func (t *TUN) Name() (string, error) { return t.name, nil }

// Events implements tun.Device. The device is up from the start.
func (t *TUN) Events() <-chan tun.Event { return t.events }

// BatchSize implements tun.Device.
func (t *TUN) BatchSize() int { return 1 }

// Close implements tun.Device: it closes the packet device, which ends a
// blocked Read.
func (t *TUN) Close() error {
	t.closeOnce.Do(func() {
		t.table.SetForwarding(false)
		t.closeErr = t.dev.Close()
		if errors.Is(t.closeErr, os.ErrClosed) {
			t.closeErr = nil
		}
		close(t.events)
	})
	return t.closeErr
}
