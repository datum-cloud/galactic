// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"go.datum.net/galactic/internal/config"
)

// ApplyNodeOverride applies this node's entry in
// config.EnvCNIEBPFInterfacesByNode by setting config.EnvCNIEBPFInterfaces in
// the process environment, so ResolveInterfaces and everything downstream of
// it, including the conflist the installer writes for the CNI plugins, use the
// node's own list. It returns the applied list, nil when the variable is unset
// or does not name this node, in which case the environment is untouched.
//
// The per-node entry lets one cluster-wide DaemonSet name a tagged side on a
// node where the same interface name plays a different side elsewhere, such as
// a bond that is public on an edge node and fabric on a compute node.
//
// node is this node's name; empty reads config.EnvCNINodeName, then
// config.EnvNodeNameLegacy. A malformed value, or one set where the node name
// is unknown, is an error rather than a silent fall back to the cluster-wide
// list, which could attach to the other side's interface.
func ApplyNodeOverride(node string) ([]string, error) {
	raw := os.Getenv(config.EnvCNIEBPFInterfacesByNode)
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	byNode, err := ParseInterfacesByNode(raw)
	if err != nil {
		return nil, err
	}
	if node == "" {
		node = os.Getenv(config.EnvCNINodeName)
	}
	if node == "" {
		node = os.Getenv(config.EnvNodeNameLegacy)
	}
	if node == "" {
		return nil, fmt.Errorf("attach: %s is set but the node name is unknown; set %s or %s",
			config.EnvCNIEBPFInterfacesByNode, config.EnvCNINodeName, config.EnvNodeNameLegacy)
	}
	names, ok := byNode[node]
	if !ok {
		return nil, nil
	}
	joined := strings.Join(names, ",")
	if prev := os.Getenv(config.EnvCNIEBPFInterfaces); prev != "" && prev != joined {
		slog.Info("attach: this node's interface list replaces the cluster-wide one",
			"node", node, "interfaces", names, "clusterWide", prev)
	}
	if err := os.Setenv(config.EnvCNIEBPFInterfaces, joined); err != nil {
		return nil, fmt.Errorf("attach: apply %s for node %q: %w", config.EnvCNIEBPFInterfacesByNode, node, err)
	}
	return names, nil
}

// ParseInterfacesByNode parses config.EnvCNIEBPFInterfacesByNode: entries
// separated by semicolons or newlines, each "node=iface[,iface...]". Blank
// entries are skipped, so a YAML block scalar with a trailing newline works.
// A node listed twice, an entry without "=", an empty node name or an entry
// with no interfaces is an error.
func ParseInterfacesByNode(v string) (map[string][]string, error) {
	out := make(map[string][]string)
	for entry := range strings.FieldsFuncSeq(v, func(r rune) bool { return r == ';' || r == '\n' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		node, ifaces, ok := strings.Cut(entry, "=")
		node = strings.TrimSpace(node)
		if !ok || node == "" {
			return nil, fmt.Errorf("attach: %s entry %q is not node=interface[,interface...]",
				config.EnvCNIEBPFInterfacesByNode, entry)
		}
		if _, dup := out[node]; dup {
			return nil, fmt.Errorf("attach: %s lists node %q twice", config.EnvCNIEBPFInterfacesByNode, node)
		}
		names := parseInterfaceList(ifaces)
		if len(names) == 0 {
			return nil, fmt.Errorf("attach: %s entry for node %q names no interfaces",
				config.EnvCNIEBPFInterfacesByNode, node)
		}
		out[node] = names
	}
	return out, nil
}

// SelectedInterfaces returns the logical interfaces the uSID datapath is
// pointed at, before ResolveInterfaces expands bonds into their members:
// config.EnvCNIEBPFInterfaces when set (after ApplyNodeOverride, this node's
// entry), otherwise auto-detection. It is what a component validates and
// reports as its transport sides, since an expanded bond member is not a side.
func SelectedInterfaces() ([]string, error) {
	if override := os.Getenv(config.EnvCNIEBPFInterfaces); override != "" {
		names := parseInterfaceList(override)
		if len(names) == 0 {
			return nil, fmt.Errorf("attach: %s is set to %q but contains no usable interface names",
				config.EnvCNIEBPFInterfaces, override)
		}
		return names, nil
	}
	return autoDetectInterfaces()
}
