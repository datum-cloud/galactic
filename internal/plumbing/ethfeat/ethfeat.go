// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ethfeat reads and sets a link's offload features through the
// SIOCETHTOOL ioctl, in the network namespace of the calling thread.
//
// It exists because github.com/safchain/ethtool passes the address of its
// request structures to the kernel as a uintptr. Its string-set request alone
// is a 1 MiB array on the caller's stack. If the runtime copies the goroutine
// stack between taking that address and the system call, which GC does when
// it shrinks an idle stack, the kernel writes its answer to the old stack and
// the caller reads back zeros. A feature then reads as off while the link has
// it on. Here every request buffer lives on the heap and the ifreq carries its
// address as an unsafe.Pointer, so it stays valid.
package ethfeat

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ethSSFeatures is ETH_SS_FEATURES, the string set that names the feature
// bits. The unix package has no constant for it.
const ethSSFeatures = 4

// gstringLen is ETH_GSTRING_LEN.
const gstringLen = 32

// maxFeatures bounds the number of feature names read, as a guard against a
// corrupt count. The kernel has fewer than 100.
const maxFeatures = 1024

// ifreq is the kernel's struct ifreq, which the ethtool ioctl reads as a name
// and a pointer to its own request.
type ifreq struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [24 - unsafe.Sizeof(uintptr(0))]byte
}

// ssetInfo is struct ethtool_sset_info with room for one count.
type ssetInfo struct {
	cmd      uint32
	reserved uint32
	mask     uint64
	data     [1]uint32
}

// ioctl issues one SIOCETHTOOL request. It is a variable so tests can stand in
// for the kernel.
var ioctl = sysIoctl

// sysIoctl issues one SIOCETHTOOL request, whose body is at req.
func sysIoctl(fd int, name string, req unsafe.Pointer) error {
	if len(name) >= unix.IFNAMSIZ {
		return fmt.Errorf("ethfeat: link name %q is too long", name)
	}
	var r ifreq
	copy(r.name[:], name)
	r.data = req
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&r)))
	runtime.KeepAlive(req)
	if errno != 0 {
		return errno
	}
	return nil
}

// goString returns b up to its first NUL.
func goString(b []byte) string {
	l := 0
	for l < len(b) && b[l] != 0 {
		l++
	}
	return string(b[:l])
}

// stringSet returns the names of string set set of name, in order. An empty
// name stands for an unnamed slot. The kernel ignores n: it writes as many
// names as the driver reports at that moment, which can differ from n if the
// driver's count changes. The buffer therefore has room for room names, and
// the names returned are the count the kernel reports back, which is an error
// if it exceeds room.
func stringSet(fd int, name string, set uint32, n, room int) ([]string, error) {
	// struct ethtool_gstrings: cmd, string_set, len, then the names.
	buf := make([]uint32, 3+room*gstringLen/4)
	buf[0], buf[1], buf[2] = unix.ETHTOOL_GSTRINGS, set, uint32(n)
	if err := ioctl(fd, name, unsafe.Pointer(&buf[0])); err != nil {
		return nil, fmt.Errorf("ethfeat: read string set %d of %s: %w", set, name, err)
	}
	got := int(buf[2])
	if got > room {
		return nil, fmt.Errorf("ethfeat: %s reports %d names in string set %d, room for %d", name, got, set, room)
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&buf[3])), got*gstringLen)
	out := make([]string, got)
	for i := range out {
		out[i] = goString(raw[i*gstringLen : (i+1)*gstringLen])
	}
	return out, nil
}

// names returns the feature names of name, by bit index.
func names(fd int, name string) ([]string, error) {
	info := &ssetInfo{cmd: unix.ETHTOOL_GSSET_INFO, mask: 1 << ethSSFeatures}
	if err := ioctl(fd, name, unsafe.Pointer(info)); err != nil {
		return nil, fmt.Errorf("ethfeat: count features of %s: %w", name, err)
	}
	n := int(info.data[0])
	if n == 0 || n > maxFeatures {
		return nil, fmt.Errorf("ethfeat: %s reports %d features", name, n)
	}
	return stringSet(fd, name, ethSSFeatures, n, n)
}

// DrvInfo is the driver identity of a link, as ethtool -i prints it.
type DrvInfo struct {
	Driver    string
	Version   string
	FwVersion string
	BusInfo   string
	// NStats is the number of driver statistics the link reports.
	NStats uint32
}

// drvInfo is struct ethtool_drvinfo.
type drvInfo struct {
	cmd         uint32
	driver      [32]byte
	version     [32]byte
	fwVersion   [32]byte
	busInfo     [32]byte
	eromVersion [32]byte
	reserved2   [12]byte
	nPrivFlags  uint32
	nStats      uint32
	testInfoLen uint32
	eedumpLen   uint32
	regdumpLen  uint32
}

// maxStats bounds the number of driver statistics read, as a guard against a
// corrupt count.
const maxStats = 16384

// statsRoom is the number of entries the statistics buffers hold. The kernel
// writes however many entries the driver reports when it answers, not the
// count passed in, and on some drivers that count follows the queue count. The
// room is twice maxStats, the room the library this package replaces had, so a
// count that grows between the calls still lands inside the buffers.
const statsRoom = 2 * maxStats

// ethSSStats is ETH_SS_STATS, the string set that names the driver statistics.
const ethSSStats = 1

func driverInfo(fd int, name string) (DrvInfo, error) {
	d := &drvInfo{cmd: unix.ETHTOOL_GDRVINFO}
	if err := ioctl(fd, name, unsafe.Pointer(d)); err != nil {
		return DrvInfo{}, fmt.Errorf("ethfeat: read driver info of %s: %w", name, err)
	}
	return DrvInfo{
		Driver:    goString(d.driver[:]),
		Version:   goString(d.version[:]),
		FwVersion: goString(d.fwVersion[:]),
		BusInfo:   goString(d.busInfo[:]),
		NStats:    d.nStats,
	}, nil
}

// DriverInfo returns the driver identity of name. The caller must hold its OS
// thread in the namespace that has the link.
func DriverInfo(name string) (DrvInfo, error) {
	fd, err := open()
	if err != nil {
		return DrvInfo{}, err
	}
	defer unix.Close(fd) //nolint:errcheck // our own descriptor
	return driverInfo(fd, name)
}

// Stats returns the driver statistics of name by name. The caller must hold
// its OS thread in the namespace that has the link.
func Stats(name string) (map[string]uint64, error) {
	fd, err := open()
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd) //nolint:errcheck // our own descriptor
	info, err := driverInfo(fd, name)
	if err != nil {
		return nil, err
	}
	n := int(info.NStats)
	if n > maxStats {
		return nil, fmt.Errorf("ethfeat: %s reports %d statistics", name, n)
	}
	out := make(map[string]uint64, n)
	if n == 0 {
		return out, nil
	}
	keys, err := stringSet(fd, name, ethSSStats, n, statsRoom)
	if err != nil {
		return nil, err
	}
	// struct ethtool_stats: cmd, n_stats, then n_stats 64-bit counters. The
	// header is two 32-bit words, which the first word of buf holds.
	buf := make([]uint64, 1+statsRoom)
	hdr := (*[2]uint32)(unsafe.Pointer(&buf[0]))
	hdr[0], hdr[1] = unix.ETHTOOL_GSTATS, uint32(n)
	if err := ioctl(fd, name, unsafe.Pointer(&buf[0])); err != nil {
		return nil, fmt.Errorf("ethfeat: read statistics of %s: %w", name, err)
	}
	// The three counts are read at different moments. If they differ, the
	// names and the values do not line up, so the read is dropped.
	if got := int(hdr[1]); len(keys) != n || got != n {
		return nil, fmt.Errorf("ethfeat: %s changed its statistics count during the read: %d, %d names, %d values",
			name, n, len(keys), got)
	}
	for i, k := range keys {
		if k != "" {
			out[k] = buf[1+i]
		}
	}
	return out, nil
}

// Reader reads driver information and statistics through this package. Its
// methods have the shape the NIC statistics collector reads through.
type Reader struct{}

// DriverInfo reads the driver identity of name.
func (Reader) DriverInfo(name string) (DrvInfo, error) { return DriverInfo(name) }

// Stats reads the driver statistics of name.
func (Reader) Stats(name string) (map[string]uint64, error) { return Stats(name) }

// open returns a socket in the calling thread's network namespace.
func open() (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("ethfeat: open socket: %w", err)
	}
	return fd, nil
}

// Active returns whether each feature of name is on now. The caller must hold
// its OS thread in the namespace that has the link.
func Active(name string) (map[string]bool, error) {
	fd, err := open()
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd) //nolint:errcheck // our own descriptor
	all, err := names(fd, name)
	if err != nil {
		return nil, err
	}
	// struct ethtool_gfeatures: cmd, size, then size blocks of available,
	// requested, active and never_changed.
	blocks := (len(all) + 31) / 32
	buf := make([]uint32, 2+blocks*4)
	buf[0], buf[1] = unix.ETHTOOL_GFEATURES, uint32(blocks)
	if err := ioctl(fd, name, unsafe.Pointer(&buf[0])); err != nil {
		return nil, fmt.Errorf("ethfeat: read features of %s: %w", name, err)
	}
	out := make(map[string]bool, len(all))
	for i, n := range all {
		if n == "" {
			continue
		}
		out[n] = buf[2+(i/32)*4+2]&(1<<(i%32)) != 0
	}
	return out, nil
}

// Change sets the features in want on name and leaves the others alone. A
// feature the link does not know is an error.
func Change(name string, want map[string]bool) error {
	fd, err := open()
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // our own descriptor
	all, err := names(fd, name)
	if err != nil {
		return err
	}
	index := make(map[string]int, len(all))
	for i, n := range all {
		if n != "" {
			index[n] = i
		}
	}
	// struct ethtool_sfeatures: cmd, size, then size blocks of valid and
	// requested.
	blocks := (len(all) + 31) / 32
	buf := make([]uint32, 2+blocks*2)
	buf[0], buf[1] = unix.ETHTOOL_SFEATURES, uint32(blocks)
	for f, on := range want {
		i, ok := index[f]
		if !ok {
			return fmt.Errorf("ethfeat: %s has no feature %q", name, f)
		}
		bit := uint32(1) << (i % 32)
		buf[2+(i/32)*2] |= bit
		if on {
			buf[2+(i/32)*2+1] |= bit
		}
	}
	if err := ioctl(fd, name, unsafe.Pointer(&buf[0])); err != nil {
		return fmt.Errorf("ethfeat: set features %v on %s: %w", want, name, err)
	}
	return nil
}
