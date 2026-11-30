// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package vlanprobe holds a root-only characterization test for the tagged
// and untagged transport contract (docs/designs/vlan-transport/contract.md,
// questions Q1 to Q5 of its section 10). The test builds veth, bond and
// 802.1Q topologies in throwaway network namespaces, attaches the small probe
// programs in testdata/probe.c at XDP and tc hooks, and records where the
// 802.1Q tag is at each hook, which XDP attach modes each interface accepts,
// what bpf_fib_lookup returns for a route through a VLAN netdevice, and what
// an XDP or tc redirect toward a VLAN netdevice puts on the wire.
//
// It is test-only. The package has no non-test code, no Galactic binary
// imports it, and the probe object is compiled when the test runs (with
// clang, or from VLANPROBE_OBJ). Run it with `task test:unit-root`, or see
// docs/archive/benchmarks for the recorded results and the container runner.
// Unprivileged runs skip.
package vlanprobe
