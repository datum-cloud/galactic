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
	"go.datum.net/galactic/internal/plumbing/transport"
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

// PublicInterface returns this node's public interface from
// config.EnvCNIEBPFPublicInterface, or "" when none is named.
//
// The value is a bare interface name for every node, entries "node=iface"
// separated by semicolons or newlines for individual nodes, or both, a node's
// own entry winning over the bare name. node is this node's name; empty reads
// config.EnvCNINodeName, then config.EnvNodeNameLegacy, and is needed only when
// the value has node entries. A malformed value, or node entries where the node
// name is unknown, is an error rather than a silent fall back to the bare name.
func PublicInterface(node string) (string, error) {
	raw := os.Getenv(config.EnvCNIEBPFPublicInterface)
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	bare, byNode, err := ParsePublicInterface(raw)
	if err != nil {
		return "", err
	}
	if len(byNode) == 0 {
		return bare, nil
	}
	if node == "" {
		node = os.Getenv(config.EnvCNINodeName)
	}
	if node == "" {
		node = os.Getenv(config.EnvNodeNameLegacy)
	}
	if node == "" {
		return "", fmt.Errorf("attach: %s has node entries but the node name is unknown; set %s or %s",
			config.EnvCNIEBPFPublicInterface, config.EnvCNINodeName, config.EnvNodeNameLegacy)
	}
	if name, ok := byNode[node]; ok {
		return name, nil
	}
	return bare, nil
}

// ParsePublicInterface parses config.EnvCNIEBPFPublicInterface into its bare
// name, for every node, and its per-node entries. Entries are separated by
// semicolons or newlines; blank entries are skipped. Two bare names, a node
// listed twice, an empty node name or interface, or an entry naming more than
// one interface is an error.
func ParsePublicInterface(v string) (bare string, byNode map[string]string, err error) {
	env := config.EnvCNIEBPFPublicInterface
	byNode = make(map[string]string)
	for entry := range strings.FieldsFuncSeq(v, func(r rune) bool { return r == ';' || r == '\n' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		node, iface, hasNode := strings.Cut(entry, "=")
		if !hasNode {
			iface, node = node, ""
		}
		node, iface = strings.TrimSpace(node), strings.TrimSpace(iface)
		switch {
		case hasNode && node == "":
			return "", nil, fmt.Errorf("attach: %s entry %q has no node name", env, entry)
		case iface == "":
			return "", nil, fmt.Errorf("attach: %s entry %q names no interface", env, entry)
		case strings.ContainsAny(iface, ", \t"):
			return "", nil, fmt.Errorf("attach: %s entry %q names more than one interface; a node has one public side",
				env, entry)
		}
		if !hasNode {
			if bare != "" {
				return "", nil, fmt.Errorf("attach: %s names two interfaces for every node, %q and %q",
					env, bare, iface)
			}
			bare = iface
			continue
		}
		if _, dup := byNode[node]; dup {
			return "", nil, fmt.Errorf("attach: %s lists node %q twice", env, node)
		}
		byNode[node] = iface
	}
	if bare == "" && len(byNode) == 0 {
		return "", nil, fmt.Errorf("attach: %s is set to %q but names no interface", env, v)
	}
	return bare, byNode, nil
}

// ApplyPublicInterface resolves config.EnvCNIEBPFPublicInterface for node and
// writes the result back as a bare name, or clears it, so that everything
// downstream, including the conflist the installer writes for the CNI plugins,
// reads this node's own value. It returns that value. node is as for
// PublicInterface.
func ApplyPublicInterface(node string) (string, error) {
	name, err := PublicInterface(node)
	if err != nil {
		return "", err
	}
	if name == "" {
		err = os.Unsetenv(config.EnvCNIEBPFPublicInterface)
	} else {
		err = os.Setenv(config.EnvCNIEBPFPublicInterface, name)
	}
	if err != nil {
		return "", fmt.Errorf("attach: apply %s: %w", config.EnvCNIEBPFPublicInterface, err)
	}
	return name, nil
}

// SelectedSides resolves the selected interfaces through the transport
// contract and checks them against each other. With no public interface named
// every interface is transport.SideUnassigned. With one, it must be among the
// selected interfaces, and is transport.SidePublic while the rest are
// transport.SideFabric, so transport.NewSet rejects a public side that
// overlaps a fabric one.
func SelectedSides() (*transport.Set, error) {
	names, err := SelectedInterfaces()
	if err != nil {
		return nil, err
	}
	public, err := PublicInterface("")
	if err != nil {
		return nil, err
	}
	return ResolveSides(names, public)
}

// ResolveSides is SelectedSides for a given selection and public interface:
// it drops the bond members names lists beside their bond (logicalSelection)
// and resolves the rest through transport.ResolveSelection.
func ResolveSides(names []string, public string) (*transport.Set, error) {
	return transport.ResolveSelection(attachLinks{}, logicalSelection(names, public), public)
}

// logicalSelection drops from names every bond member that another entry
// expands to (expandBondSlaves), keeping keep whatever it is. The conflist's
// list, which a CNI plugin reads, is the attached set after that expansion,
// and a member listed beside its bond is not a side of its own: resolved as a
// fabric interface, it would overlap an untagged public bond.
func logicalSelection(names []string, keep string) []string {
	expanded := make(map[string]bool)
	for _, name := range names {
		members, err := expandBondSlaves([]string{name})
		if err != nil {
			continue
		}
		for _, m := range members {
			if m != name {
				expanded[m] = true
			}
		}
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name == keep || !expanded[name] {
			out = append(out, name)
		}
	}
	return out
}
