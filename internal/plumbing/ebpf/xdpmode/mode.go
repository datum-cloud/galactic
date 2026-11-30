// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package xdpmode decides, once per host, which XDP attach mode every
// Galactic XDP attachment on that host uses.
//
// Native (driver) mode is the default. A host with any NIC driven by bnxt_en
// uses generic (SKB) mode for every attachment instead, virtual interfaces
// included, so the host never mixes native and generic redirect paths.
// Native XDP redirect traffic on bnxt_en is associated with receive queues
// that stall permanently (#673). The suspected driver defect suppresses RX
// producer updates while the paired XDP TX ring is busy; generic mode runs
// the same programs after the driver has built an skb, so the XDP TX ring is
// never used. The cost is per-packet throughput, since generic mode allocates
// an skb for every frame.
//
// An operator can force either mode for the whole host with SettingEnv, as to
// run a host without bnxt_en in generic mode for testing. Every Galactic XDP
// component on a host must then resolve the same mode, which Claim enforces.
package xdpmode

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink/nl"
)

// Mode is an XDP attach mode.
type Mode int

const (
	// Native attaches in driver mode, the program running in the NIC
	// driver's receive path before an skb exists.
	Native Mode = iota
	// Generic attaches in SKB mode, the program running in the core
	// receive path after the driver has built an skb.
	Generic
)

// String returns the mode's name as logs and docs use it.
func (m Mode) String() string {
	switch m {
	case Native:
		return nameNative
	case Generic:
		return nameGeneric
	default:
		return fmt.Sprintf("Mode(%d)", int(m))
	}
}

// AttachFlags returns the flags that request m from link.AttachXDP. Each mode
// names its flag explicitly, so the kernel never picks a mode on its own.
func (m Mode) AttachFlags() link.XDPAttachFlags {
	if m == Generic {
		return link.XDPGenericMode
	}
	return link.XDPDriverMode
}

// Matches reports whether attachMode, an interface's IFLA_XDP_ATTACHED value
// as netlink.LinkXdp.AttachMode reports it, is m.
func (m Mode) Matches(attachMode uint32) bool {
	switch m {
	case Native:
		return attachMode == nl.XDP_ATTACHED_DRV
	case Generic:
		return attachMode == nl.XDP_ATTACHED_SKB
	default:
		return false
	}
}

// FromAttachMode returns the Mode for an interface's IFLA_XDP_ATTACHED value,
// and false for none, hardware offload, or several programs at once.
func FromAttachMode(attachMode uint32) (Mode, bool) {
	switch attachMode {
	case nl.XDP_ATTACHED_DRV:
		return Native, true
	case nl.XDP_ATTACHED_SKB:
		return Generic, true
	default:
		return 0, false
	}
}

// SettingEnv is the environment variable that forces the attach mode for every
// Galactic XDP component on a host. config binds it for each component.
const SettingEnv = "GALACTIC_XDP_MODE"

// Setting is SettingEnv's value: SettingAuto decides from the host's NIC
// drivers, and the others force a mode whatever the drivers are.
type Setting int

const (
	// SettingAuto decides from the drivers of the host's NICs.
	SettingAuto Setting = iota
	// SettingNative forces native mode.
	SettingNative
	// SettingGeneric forces generic mode.
	SettingGeneric
)

// nameNative and nameGeneric name the modes, in logs, in SettingEnv and in
// claim records.
const (
	nameNative  = "native"
	nameGeneric = "generic"
)

// SettingAuto's, SettingNative's and SettingGeneric's values as SettingEnv
// takes them.
const (
	SettingAutoValue    = "auto"
	SettingNativeValue  = nameNative
	SettingGenericValue = nameGeneric
)

// ParseSetting reads SettingEnv's value. Empty means SettingAuto.
func ParseSetting(value string) (Setting, error) {
	switch value {
	case "", SettingAutoValue:
		return SettingAuto, nil
	case SettingNativeValue:
		return SettingNative, nil
	case SettingGenericValue:
		return SettingGeneric, nil
	default:
		return 0, fmt.Errorf("%s must be %q, %q or %q, got %q", SettingEnv,
			SettingAutoValue, SettingNativeValue, SettingGenericValue, value)
	}
}

// String returns the setting as SettingEnv takes it.
func (s Setting) String() string {
	switch s {
	case SettingAuto:
		return SettingAutoValue
	case SettingNative:
		return SettingNativeValue
	case SettingGeneric:
		return SettingGenericValue
	default:
		return fmt.Sprintf("Setting(%d)", int(s))
	}
}

// Source says what a Decision's mode came from.
type Source string

const (
	// SourceDriver is a mode decided from the host's NIC drivers.
	SourceDriver Source = "driver"
	// SourceForced is a mode SettingEnv forced.
	SourceForced Source = "forced"
)

// GenericDrivers are the NIC drivers whose presence on a host selects generic
// mode for every attachment on it.
var GenericDrivers = []string{"bnxt_en"}

// Decision is Select's result: the mode, why, and what it was based on.
type Decision struct {
	Mode Mode
	// Source says whether SettingEnv forced Mode or the drivers decided it.
	Source Source
	// Drivers maps every physical NIC on the host to its driver.
	Drivers map[string]string
	// Reason says, in a sentence for a log line, why Mode was chosen.
	Reason string
	// Skipped lists physical NICs left out because their driver link was
	// gone, as while a driver unbinds, each with why. None is a target.
	Skipped []string
	// ForcedOverDrivers lists, as name=driver, the NICs whose driver would
	// have selected generic mode when SettingEnv forced native instead. Their
	// receive queues can stall (#673).
	ForcedOverDrivers []string
}

// sysClassNet is where Select reads interfaces and their drivers from.
// Galactic's XDP processes run in the host network namespace, so it lists the
// host's interfaces. Tests point it elsewhere.
var sysClassNet = "/sys/class/net"

// Select decides the host's attach mode. With SettingAuto it decides from the
// drivers of the host's physical NICs in sysfs; any other setting forces its
// mode, but the same checks below still run, so a forced mode never hides a
// missing target. required lists the interfaces the caller is about to attach to;
// one that does not exist fails the decision, as does a required NIC whose
// driver cannot be read, or any NIC whose driver link exists but cannot be
// read, so none of them ever settles a mode by omission. A NIC that is not a
// target and has no driver link at all, as while its driver unbinds, carries
// no driver traffic; it is left out and listed in Skipped. An interface with
// no device link, such as a bond master, a veth or a VLAN, is virtual and has
// no driver of its own to consider. A regular file, such as the bonding
// driver's bonding_masters, is not an interface.
func Select(setting Setting, required ...string) (Decision, error) {
	if setting < SettingAuto || setting > SettingGeneric {
		return Decision{}, fmt.Errorf("xdpmode: unknown setting %s", setting)
	}
	entries, err := os.ReadDir(sysClassNet)
	if err != nil {
		return Decision{}, fmt.Errorf("xdpmode: list interfaces in %s: %w", sysClassNet, err)
	}
	present := make(map[string]bool, len(entries))
	drivers := map[string]string{}
	var (
		errs    []error
		skipped []string
	)
	for _, e := range entries {
		if e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		present[name] = true
		driver, physical, err := interfaceDriver(name)
		switch {
		case err != nil && errors.Is(err, os.ErrNotExist) && !slices.Contains(required, name):
			skipped = append(skipped, err.Error())
		case err != nil:
			errs = append(errs, err)
		case physical:
			drivers[name] = driver
		}
	}
	for _, name := range required {
		if !present[name] {
			errs = append(errs, fmt.Errorf("xdpmode: interface %s does not exist", name))
		}
	}
	if len(errs) > 0 {
		return Decision{}, errors.Join(errs...)
	}
	d := decide(drivers)
	if setting != SettingAuto {
		d = force(setting, d)
	}
	d.Skipped = skipped
	return d, nil
}

// force replaces driver's mode, the drivers' decision, with the one setting
// forces.
func force(setting Setting, driver Decision) Decision {
	d := Decision{Mode: Native, Source: SourceForced, Drivers: driver.Drivers}
	if setting == SettingGeneric {
		d.Mode = Generic
	}
	d.Reason = fmt.Sprintf("forced by %s=%s; the drivers alone would select %s", SettingEnv, setting, driver.Mode)
	if d.Mode == Native && driver.Mode == Generic {
		d.ForcedOverDrivers = genericDriverNICs(driver.Drivers)
	}
	return d
}

// genericDriverNICs lists, as sorted name=driver pairs, the NICs whose driver
// is one of GenericDrivers.
func genericDriverNICs(drivers map[string]string) []string {
	var matched []string
	for name, driver := range drivers {
		if slices.Contains(GenericDrivers, driver) {
			matched = append(matched, name+"="+driver)
		}
	}
	slices.Sort(matched)
	return matched
}

// Log writes the decision to the default logger: the mode, where it came
// from and why, a warning for each NIC left out of it, and a warning when a
// forced native mode runs over NICs that need generic.
func (d Decision) Log() {
	slog.Info("Selected the XDP attach mode for this host",
		"mode", d.Mode.String(), "source", string(d.Source), "reason", d.Reason)
	for _, skipped := range d.Skipped {
		slog.Warn("Left a NIC with no driver out of the XDP attach mode decision", "reason", skipped)
	}
	if len(d.ForcedOverDrivers) > 0 {
		slog.Warn("Forced native XDP on NICs whose native XDP redirect stalls receive queues (#673); "+
			"unset "+SettingEnv+" to return them to generic mode",
			"nics", strings.Join(d.ForcedOverDrivers, ", "))
	}
}

// interfaceDriver returns name's driver and whether it is a physical NIC,
// which is when sysfs gives it a device link.
func interfaceDriver(name string) (driver string, physical bool, err error) {
	dir := filepath.Join(sysClassNet, name)
	if _, err := os.Lstat(filepath.Join(dir, "device")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("xdpmode: read device of %s: %w", name, err)
	}
	target, err := os.Readlink(filepath.Join(dir, "device", "driver"))
	if err != nil {
		return "", true, fmt.Errorf("xdpmode: read driver of %s: %w", name, err)
	}
	return filepath.Base(target), true, nil
}

// decide picks the mode for a host whose physical NICs have drivers.
func decide(drivers map[string]string) Decision {
	matched := genericDriverNICs(drivers)
	if len(matched) == 0 {
		return Decision{Mode: Native, Source: SourceDriver, Drivers: drivers,
			Reason: "no NIC on this host uses a driver that needs generic mode"}
	}
	return Decision{Mode: Generic, Source: SourceDriver, Drivers: drivers,
		Reason: "NICs on this host use a driver whose native XDP redirect stalls receive queues (#673): " +
			strings.Join(matched, ", ")}
}
