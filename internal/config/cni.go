// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"go.datum.net/galactic/internal/plumbing/dan"
)

// --- CNI environment variable keys -----------------------------------------

const (
	EnvCNINodeName         = "GALACTIC_CNI_NODE_NAME"
	EnvCNIKubeconfig       = "GALACTIC_CNI_KUBECONFIG"
	EnvCNIKubernetesConfig = "GALACTIC_CNI_KUBERNETES_CONFIG"
	EnvLogLevel            = "GALACTIC_CNI_LOG_LEVEL"
	EnvLogFile             = "GALACTIC_CNI_LOG_FILE"
	EnvNamespace           = "GALACTIC_CNI_NAMESPACE"
	EnvNodeNameLegacy      = "NODE_NAME"

	// EnvCNIEBPFInterfaces overrides auto-detection of the interfaces the eBPF
	// uSID datapath attaches its ingress hook to: a comma-separated list, for
	// multi-homed nodes where detecting from the default IPv6 route is
	// ambiguous.
	EnvCNIEBPFInterfaces = "GALACTIC_CNI_EBPF_INTERFACES"

	// EnvCNIEBPFInterfacesByNode gives individual nodes their own
	// EnvCNIEBPFInterfaces list: entries separated by semicolons or newlines,
	// each "node=iface[,iface...]". A listed node's entry replaces the
	// cluster-wide list; other nodes keep it. It lets one DaemonSet name a
	// tagged transport side where the same interface plays a different side on
	// another node. Read only by galactic-cni init and run.
	EnvCNIEBPFInterfacesByNode = "GALACTIC_CNI_EBPF_INTERFACES_BY_NODE"

	// EnvCNIEBPFPublicInterface names which of the node's selected interfaces
	// is its public side, where a DSR backend's reply leaves. A bare name
	// applies to every node; entries "node=iface", separated by semicolons or
	// newlines, set it for one node and override the bare name there. The
	// interface must be in the node's EnvCNIEBPFInterfaces list, and the rest
	// of that list is then the fabric side. Mode and VLAN ID are derived from
	// the interface, never configured. Unset, every selected interface is
	// unassigned and the reply leaves through the first one that has a
	// neighbor.
	EnvCNIEBPFPublicInterface = "GALACTIC_CNI_EBPF_PUBLIC_INTERFACE"

	// EnvCNIEBPFFilterPriority overrides the tc priority the uSID datapath's
	// ingress filter attaches at, the default being the highest tc allows. A
	// cluster CNI may run its own programs on the same hook, and that default
	// has not been validated against every version for a collision. Override it
	// where a deployment needs this filter ordered differently.
	EnvCNIEBPFFilterPriority = "GALACTIC_CNI_EBPF_FILTER_PRIORITY"

	// EnvCNITCPMSSClamp sets the fabric MTU the uSID datapath sizes tenant
	// traffic to: the TCP MSS it clamps SYNs crossing the fabric to, and the
	// largest packet it encapsulates, above which it answers with an ICMP
	// Packet Too Big or Fragmentation Needed. "auto" (the default) sizes both
	// from the smallest uplink MTU, "off" disables both, and a number is the
	// fabric MTU to size them against, for a path whose real MTU is below what
	// the interfaces report. Read only by galactic-cni run, which writes the
	// datapath's mss_clamp_table and encap_mtu_table. See
	// internal/plumbing/ebpf/mssclamp.
	EnvCNITCPMSSClamp = "GALACTIC_CNI_TCP_MSS_CLAMP"

	// EnvCNISRv6SourceFilter sets the uSID datapath's SRv6 ingress source
	// filter mode: off (the default), audit or enforce. Read only by
	// galactic-cni run.
	EnvCNISRv6SourceFilter = "GALACTIC_CNI_SRV6_SOURCE_FILTER"

	// EnvCNITenantSourceCheck sets the uSID datapath's tenant source-block check
	// mode: off (the default), audit or enforce. The check compares the IPv6
	// source of a workload's packets with the block its attachment owns. An
	// attachment that holds a dedicated-egress rule is checked in enforce mode
	// whatever this says. An unknown value stops galactic-cni run at startup.
	// Read only by galactic-cni run.
	EnvCNITenantSourceCheck = "GALACTIC_CNI_TENANT_SOURCE_CHECK"

	// EnvCNISRv6DomainPrefixes is a comma-separated list of the IPv6 prefixes
	// the fabric's locators are allocated from. Only routes inside them become
	// allowed sources. Required unless the source filter is off.
	EnvCNISRv6DomainPrefixes = "GALACTIC_CNI_SRV6_DOMAIN_PREFIXES"

	// EnvCNISRv6SourceBinding is strict (the default), accepting a source only
	// on the uplinks this node's route to it uses, or loose, accepting a known
	// source on any uplink.
	EnvCNISRv6SourceBinding = "GALACTIC_CNI_SRV6_SOURCE_BINDING"

	// EnvCNISRv6SourceAllowExtra is a comma-separated list of extra IPv6
	// source prefixes to allow on any uplink, for senders with no route in
	// the main table.
	EnvCNISRv6SourceAllowExtra = "GALACTIC_CNI_SRV6_SOURCE_ALLOW_EXTRA"

	// EnvCNISRv6FabricNextHops is a comma-separated list of IPv6 prefixes
	// holding the addresses of this fabric's BGP peers as they appear as route
	// gateways: link and transit addresses, and fe80::/10 for unnumbered
	// sessions. When set, a route becomes an allowed source only through a
	// hop whose gateway lies inside it and that leaves through an uplink.
	// Unset skips the next-hop check.
	EnvCNISRv6FabricNextHops = "GALACTIC_CNI_SRV6_FABRIC_NEXTHOPS"

	// EnvCNIEgressShardSIDs is a comma-separated list of every live egress
	// shard's SID: the fabric-wide membership a tenant VRF's egress routes need.
	// One SID per shard covers both address families -- a shard decides which
	// translation a packet gets from its inner destination -- so enabling NAT64
	// adds no entry here.
	// It is operator-supplied because no single CRD is visible across this
	// fabric's separate clusters the way BGP itself is.
	//
	// Each entry names a shard's Block, Node-ID and Function; whatever Argument
	// it carries is a placeholder. Every attachment's ADD rewrites that
	// Argument to its own VRFID before installing the route, which is what
	// lets a shard tell two tenants on one node apart -- see
	// attachreg.ShardSIDsForTenant. An entry that is not a well-formed
	// uFMT 48+16 address fails the ADD there rather than being passed through.
	//
	// The installer resolves it once at startup, from its real pod environment
	// rather than a plugin's minimal exec environment, and writes it into the
	// static per-node conflist, so the BGP plugin can read it the way it reads
	// every other node-level setting.
	//
	// Unset or empty means no shard is configured yet: a VRF gets no egress
	// route, which is no egress capability rather than an error.
	EnvCNIEgressShardSIDs = "GALACTIC_CNI_EGRESS_SHARD_SIDS"

	// EnvCNIEgressShardSIDsByNode gives individual nodes their own
	// EnvCNIEgressShardSIDs list: entries separated by semicolons or newlines,
	// each "node=sid[,sid...]", the syntax of EnvCNIEBPFInterfacesByNode. A
	// listed node's entry replaces the shared list; other nodes keep it.
	//
	// Ordered mode picks the first shard in the list that resolves, so this is
	// how a node that runs a shard of its own puts that shard first while
	// every other node keeps its own order: local-first ordering from one
	// DaemonSet. Hashed mode reads neither list.
	//
	// Read only by galactic-cni init, which writes the node's resolved list
	// into the conflist in place of the shared one; see ResolveEgressShardSIDs.
	EnvCNIEgressShardSIDsByNode = "GALACTIC_CNI_EGRESS_SHARD_SIDS_BY_NODE"

	// EnvCNIDANDir overrides where Directly Attachable Network files are
	// written, for a node whose shim reads somewhere other than the default.
	//
	// Only the location is node-level. Whether an attachment gets a file at all
	// is stated in its own CNI config, that being a property of the workload.
	EnvCNIDANDir = "GALACTIC_CNI_DAN_DIR"

	// EnvCNINAT64Prefix is the comma-separated list of fabric-wide NAT64 /96
	// prefixes, and setting it is what gives a tenant VRF a route toward IPv4
	// reachability: one route per prefix, all toward the same shard SID, so a
	// Network-Specific Prefix and the RFC 6052 Well-Known Prefix can be served
	// together.
	//
	// It has to be installed as its own more-specific route rather than relying
	// on the ::/0 default, because the two are independent: a VRF may have NAT64
	// egress without NAT66 egress, in which case no default route exists for
	// this traffic to fall into. Where both exist they point at the same shard
	// SID and longest-prefix match picks this one, which changes nothing.
	//
	// Unset or empty means this fabric has no NAT64, and a VRF gets no such
	// route -- not an error.
	EnvCNINAT64Prefix = "GALACTIC_CNI_NAT64_PREFIX"

	// EnvCNINAT64PrefixByNode gives individual nodes their own
	// EnvCNINAT64Prefix list: entries separated by semicolons or newlines, each
	// "node=prefix[,prefix...]", the syntax of EnvCNIEgressShardSIDsByNode. A
	// listed node's entry replaces the cell-wide list; other nodes keep it.
	//
	// The cell-wide list is one value for every node, so it cannot describe a
	// cell whose sites translate different prefixes. A node routes one class per
	// prefix in its list, and dedicated egress pins a workload only on a node
	// whose own shard translates every one of them, so each node needs the
	// prefix its own site's shard translates.
	//
	// Read only by galactic-cni init, which writes the node's resolved list into
	// the conflist in place of the cell-wide one; see ResolveNAT64Prefix.
	EnvCNINAT64PrefixByNode = "GALACTIC_CNI_NAT64_PREFIX_BY_NODE"

	// EnvCNIEgressMode selects how a tenant VRF's egress reaches the
	// cluster's egress shards. EgressModeOrdered, the default, sends each VRF
	// to the first shard in EnvCNIEgressShardSIDs that resolves.
	// EgressModeHashed spreads tenants across every healthy EgressShard in the
	// cluster, picking a shard per tenant address in the datapath, and does not
	// read EnvCNIEgressShardSIDs. Read only by galactic-cni run, which owns
	// the shard group CNI ADD then follows.
	EnvCNIEgressMode = "GALACTIC_CNI_EGRESS_MODE"

	// EnvCNIEgressHash selects what hashed mode hashes: "source" (the
	// default) keeps every connection from one tenant address on one shard
	// and one public address, as RFC 4787 REQ-2 asks; "flow" hashes the
	// 5-tuple, spreading one heavy address over every shard at the cost of
	// that pairing.
	EnvCNIEgressHash = "GALACTIC_CNI_EGRESS_HASH"

	// EnvCNIEgressPinIdle is how long, as a Go duration, hashed mode keeps a
	// tenant address on the shard it was first sent to after its last packet,
	// so adding or draining a shard does not move established sessions. A zero
	// duration ("0", "0s", "0m") turns pinning off. The default,
	// DefaultEgressPinIdle, is the egress shard's longest idle timeout.
	EnvCNIEgressPinIdle = "GALACTIC_CNI_EGRESS_PIN_IDLE"

	// EnvCNIEgressDedicatedDrain was how long a workload that holds a
	// dedicated-egress rule stayed on its active shard once that shard was
	// draining. Dedicated egress now uses only the node's own shard and a
	// drain does not move it, so nothing reads this name.
	//
	// Deprecated: no effect.
	EnvCNIEgressDedicatedDrain = "GALACTIC_CNI_EGRESS_DEDICATED_DRAIN"

	// EnvCNIEgressPreferLocal, when true, makes hashed mode send every new
	// tenant address of a VPC with a local NAT shard to that shard while it is
	// alive and not draining, instead of giving it one Maglev share. Otherwise
	// the VPC's tenants hash across the remote shards. A live pin still wins.
	// Accepts strconv.ParseBool values; default false.
	EnvCNIEgressPreferLocal = "GALACTIC_CNI_EGRESS_PREFER_LOCAL"

	// EnvCNIEgressPoolMinActive is the fewest active egress shards the cluster
	// is expected to have. It is exported as a metric for the pool alert to
	// compare against, and does not change forwarding. A NAT64 standby held
	// out of a class counts toward it there. Default 1.
	EnvCNIEgressPoolMinActive = "GALACTIC_CNI_EGRESS_POOL_MIN_ACTIVE"

	// EnvCNITrafficPolicy is the node's interface traffic policy mode: "off"
	// (the default) loads the policy programs but decides nothing, "audit"
	// decides and counts every packet but forwards as before, and "enforce"
	// drops what policy denies. Read by galactic-cni run, which writes it
	// where the datapath and the CNI plugins read it.
	EnvCNITrafficPolicy = "GALACTIC_CNI_TRAFFIC_POLICY"

	// EnvCNIPolicyMark is the skb mark usid_ingress sets on a packet whose
	// ingress policy it already decided and delivers through the host
	// interface, so tp_deliver does not decide it twice. It must not collide
	// with a mark another host component uses; 0 disables it, which counts
	// such packets twice. Default DefaultPolicyMark.
	EnvCNIPolicyMark = "GALACTIC_CNI_POLICY_MARK"

	// EnvCNITrafficPolicyKernelCheck, when "false", skips the traffic policy
	// preflight's kernel version check, for a distribution kernel older than
	// 6.8 that carries the inner-map freeing fix. Default true.
	EnvCNITrafficPolicyKernelCheck = "GALACTIC_CNI_TRAFFIC_POLICY_KERNEL_CHECK"
)

// The EnvCNITrafficPolicy values.
const (
	TrafficPolicyOff     = "off"
	TrafficPolicyAudit   = "audit"
	TrafficPolicyEnforce = "enforce"
)

// DefaultPolicyMark is EnvCNIPolicyMark's default.
const DefaultPolicyMark uint32 = 0x0de10000

// TrafficPolicyConfig is galactic-cni run's traffic policy configuration.
type TrafficPolicyConfig struct {
	Mode        string
	Mark        uint32
	KernelCheck bool
}

// ParseTrafficPolicyConfig reads the traffic policy settings from getenv. A
// set but invalid value is an error, so a typo fails the installer at
// startup instead of silently leaving enforcement off.
func ParseTrafficPolicyConfig(getenv func(string) string) (TrafficPolicyConfig, error) {
	cfg := TrafficPolicyConfig{Mode: TrafficPolicyOff, Mark: DefaultPolicyMark, KernelCheck: true}
	var errs []error
	switch mode := strings.TrimSpace(getenv(EnvCNITrafficPolicy)); mode {
	case "":
	case TrafficPolicyOff, TrafficPolicyAudit, TrafficPolicyEnforce:
		cfg.Mode = mode
	default:
		errs = append(errs, fmt.Errorf("%s=%q: want %q, %q or %q", EnvCNITrafficPolicy, mode,
			TrafficPolicyOff, TrafficPolicyAudit, TrafficPolicyEnforce))
	}
	if raw := strings.TrimSpace(getenv(EnvCNIPolicyMark)); raw != "" {
		mark, err := strconv.ParseUint(raw, 0, 32)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: %w", EnvCNIPolicyMark, raw, err))
		} else {
			cfg.Mark = uint32(mark)
		}
	}
	if raw := strings.TrimSpace(getenv(EnvCNITrafficPolicyKernelCheck)); raw != "" {
		check, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: %w", EnvCNITrafficPolicyKernelCheck, raw, err))
		} else {
			cfg.KernelCheck = check
		}
	}
	return cfg, errors.Join(errs...)
}

// EgressMode is how tenant VRFs reach the cluster's egress shards; see
// EnvCNIEgressMode.
type EgressMode string

// The EgressMode values.
const (
	EgressModeOrdered EgressMode = "ordered"
	EgressModeHashed  EgressMode = "hashed"
)

// The EnvCNIEgressHash values.
const (
	EgressHashSource = "source"
	EgressHashFlow   = "flow"
)

// DefaultEgressPinIdle is EnvCNIEgressPinIdle's default: 2 h 4 min, the
// egress shard's established-TCP idle timeout (RFC 5382 REQ-5).
const DefaultEgressPinIdle = 2*time.Hour + 4*time.Minute

// EgressGroupConfig is galactic-cni run's hashed-mode configuration.
type EgressGroupConfig struct {
	Mode    EgressMode
	Hash    string
	PinIdle time.Duration
	// PreferLocal is EnvCNIEgressPreferLocal.
	PreferLocal bool
	// MinActive is EnvCNIEgressPoolMinActive.
	MinActive int
}

// ParseEgressGroupConfig reads the hashed-mode settings from getenv. Unset
// values take their defaults; a set but invalid one is an error, so a typo
// fails the installer at startup instead of silently running ordered.
func ParseEgressGroupConfig(getenv func(string) string) (EgressGroupConfig, error) {
	cfg := EgressGroupConfig{
		Mode:      EgressModeOrdered,
		Hash:      EgressHashSource,
		PinIdle:   DefaultEgressPinIdle,
		MinActive: 1,
	}
	var errs []error
	switch mode := EgressMode(strings.TrimSpace(getenv(EnvCNIEgressMode))); mode {
	case "":
	case EgressModeOrdered, EgressModeHashed:
		cfg.Mode = mode
	default:
		errs = append(errs, fmt.Errorf("%s=%q: want %q or %q", EnvCNIEgressMode, mode, EgressModeOrdered, EgressModeHashed))
	}
	switch hash := strings.TrimSpace(getenv(EnvCNIEgressHash)); hash {
	case "":
	case EgressHashSource, EgressHashFlow:
		cfg.Hash = hash
	default:
		errs = append(errs, fmt.Errorf("%s=%q: want %q or %q", EnvCNIEgressHash, hash, EgressHashSource, EgressHashFlow))
	}
	if raw := strings.TrimSpace(getenv(EnvCNIEgressPinIdle)); raw != "" {
		idle, err := time.ParseDuration(raw)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s=%q: %w", EnvCNIEgressPinIdle, raw, err))
		case idle == 0:
			cfg.PinIdle = 0
		case idle < time.Second:
			errs = append(errs, fmt.Errorf("%s=%q: want 0 or at least 1s", EnvCNIEgressPinIdle, raw))
		default:
			cfg.PinIdle = idle
		}
	}
	if raw := strings.TrimSpace(getenv(EnvCNIEgressPreferLocal)); raw != "" {
		on, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: want true or false", EnvCNIEgressPreferLocal, raw))
		} else {
			cfg.PreferLocal = on
		}
	}
	if raw := strings.TrimSpace(getenv(EnvCNIEgressPoolMinActive)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			errs = append(errs, fmt.Errorf("%s=%q: want a non-negative integer", EnvCNIEgressPoolMinActive, raw))
		} else {
			cfg.MinActive = n
		}
	}
	return cfg, errors.Join(errs...)
}

// --- CNIConfig -------------------------------------------------------------

// CNIConfig resolves CNI configuration with three-tier precedence: environment
// variable, then conflist field, then compiled-in default. Create one with
// NewCNIConfig and call Resolve with the conflist values.
type CNIConfig struct {
	// Resolved fields (populated by Resolve).
	NodeName   string
	Kubeconfig string
	Namespace  string
	LogFile    string
	LogLevel   string

	// EgressShardSIDs is the raw comma-separated shard SID list, left unparsed
	// here since this package has no IP type of its own to return. The BGP
	// plugin splits and validates it.
	EgressShardSIDs string

	// NAT64Prefix is the raw comma-separated NAT64 prefix list, unparsed for
	// the same reason. Empty means this fabric has no NAT64.
	NAT64Prefix string

	// DANDir is where Directly Attachable Network files are written.
	DANDir string

	// EBPFInterfaces is the raw comma-separated interface list. It needs the
	// same environment-over-conflist-over-default resolution as EgressShardSIDs,
	// not a plain environment read at the call site.
	EBPFInterfaces string

	// EBPFPublicInterface is this node's public interface as the installer
	// resolved it from EnvCNIEBPFPublicInterface: a bare name, or empty.
	EBPFPublicInterface string
}

// NewCNIConfig creates a new CNI config resolver. Callers should invoke this
// once at process startup.
func NewCNIConfig() *CNIConfig {
	return &CNIConfig{}
}

// Resolve populates the exported fields from the conflist values, overridden by
// any matching environment variable. The conflist is the middle tier between
// the environment and the compiled-in defaults.
func (c *CNIConfig) Resolve(conflist *ConflistValues) {
	var (
		cnflistNode, cnflistKube, cnflistNS, cnflistLog, cnflistLevel string
		cnflistShardSIDs, cnflistNAT64Prefix, cnflistEBPFIfaces       string
		cnflistDANDir, cnflistEBPFPublic                              string
	)
	if conflist != nil {
		cnflistNode = conflist.NodeName
		cnflistKube = conflist.Kubeconfig
		cnflistNS = conflist.Namespace
		cnflistLog = conflist.LogFile
		cnflistLevel = conflist.LogLevel
		cnflistShardSIDs = conflist.EgressShardSIDs
		cnflistNAT64Prefix = conflist.NAT64Prefix
		cnflistEBPFIfaces = conflist.EBPFInterfaces
		cnflistDANDir = conflist.DANDir
		cnflistEBPFPublic = conflist.EBPFPublicInterface
	}

	// NodeName: env > conflist > legacy fallback > (no default)
	c.NodeName = resolveEnv(EnvCNINodeName, cnflistNode, "")
	if c.NodeName == "" {
		c.NodeName = os.Getenv(EnvNodeNameLegacy)
	}

	// Kubeconfig: env > conflist > default
	c.Kubeconfig = resolveEnv(EnvCNIKubeconfig, cnflistKube, DefaultKubeconfig)
	if c.Kubeconfig == DefaultKubeconfig {
		c.Kubeconfig = resolveEnv(EnvCNIKubernetesConfig, cnflistKube, DefaultKubeconfig)
	}

	// Namespace: env > conflist > default
	c.Namespace = resolveEnv(EnvNamespace, cnflistNS, DefaultNamespace)

	// LogFile: env > conflist > default
	c.LogFile = resolveEnv(EnvLogFile, cnflistLog, DefaultLogFile)

	// LogLevel: env > conflist > default
	c.LogLevel = resolveEnv(EnvLogLevel, cnflistLevel, DefaultLogLevel)

	// No default: empty means no shard configured, not an error.
	c.EgressShardSIDs = resolveEnv(EnvCNIEgressShardSIDs, cnflistShardSIDs, "")

	// No default: empty means this fabric has no NAT64, not an error.
	c.NAT64Prefix = resolveEnv(EnvCNINAT64Prefix, cnflistNAT64Prefix, "")

	// No default: empty means fall back to the datapath's own interface
	// auto-detection, not an error.
	c.EBPFInterfaces = resolveEnv(EnvCNIEBPFInterfaces, cnflistEBPFIfaces, "")

	// No default: empty means no public side is named.
	c.EBPFPublicInterface = resolveEnv(EnvCNIEBPFPublicInterface, cnflistEBPFPublic, "")

	c.DANDir = resolveEnv(EnvCNIDANDir, cnflistDANDir, dan.DefaultDir)
}

// ConflistValues holds the raw values read from the CNI conflist file.
// Passed to CNIConfig.Resolve() as the middle tier between env vars and defaults.
type ConflistValues struct {
	NodeName        string
	Kubeconfig      string
	Namespace       string
	LogFile         string
	LogLevel        string
	EgressShardSIDs string
	NAT64Prefix     string
	EBPFInterfaces  string
	DANDir          string
	// EBPFPublicInterface is the conflist's ebpf_public_interface.
	EBPFPublicInterface string
}

// ParseEgressShardSIDs splits a comma-separated egress shard SID list into addresses,
// trimming whitespace and skipping blank entries, so a trailing comma or stray
// space in the operator-supplied value does not fail every attachment ADD in
// the cluster. An entry that survives trimming but is not a valid IP address
// is a real misconfiguration and fails loudly.
//
// Shared by CNI ADD, which picks a VRF's shard from this list, and the
// installer's egress route sweep, which keeps that pick honouring the list's
// order afterwards -- both must read one list the same way.
func ParseEgressShardSIDs(raw string) ([]net.IP, error) {
	var sids []net.IP
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		sid := net.ParseIP(part)
		if sid == nil {
			return nil, fmt.Errorf("invalid egress shard SID %q", part)
		}
		sids = append(sids, sid)
	}
	return sids, nil
}

// ResolveEgressShardSIDs returns node's egress shard list: its entry in
// EnvCNIEgressShardSIDsByNode when it has one, otherwise EnvCNIEgressShardSIDs
// verbatim. It reads both through getenv.
//
// A malformed EnvCNIEgressShardSIDsByNode, or one set where node is empty, is
// an error, so a typo stops galactic-cni init instead of quietly giving the
// node the shared order. own reports whether the list came from node's own
// entry.
func ResolveEgressShardSIDs(getenv func(string) string, node string) (sids string, own bool, err error) {
	shared := getenv(EnvCNIEgressShardSIDs)
	raw := getenv(EnvCNIEgressShardSIDsByNode)
	if strings.TrimSpace(raw) == "" {
		return shared, false, nil
	}
	byNode, err := ParseEgressShardSIDsByNode(raw)
	if err != nil {
		return "", false, err
	}
	if node == "" {
		return "", false, fmt.Errorf("%s is set but the node name is unknown", EnvCNIEgressShardSIDsByNode)
	}
	list, ok := byNode[node]
	if !ok {
		return shared, false, nil
	}
	return list, true, nil
}

// ParseEgressShardSIDsByNode parses EnvCNIEgressShardSIDsByNode into each
// node's comma-separated SID list, in the order given. Entries are separated
// by semicolons or newlines, and blank entries are skipped, so a YAML block
// scalar with a trailing newline works. An entry without "=", an empty node
// name, a node listed twice, an entry with no SIDs or an entry that
// ParseEgressShardSIDs rejects is an error.
func ParseEgressShardSIDsByNode(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for entry := range strings.FieldsFuncSeq(raw, func(r rune) bool { return r == ';' || r == '\n' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		node, list, ok := strings.Cut(entry, "=")
		node = strings.TrimSpace(node)
		if !ok || node == "" {
			return nil, fmt.Errorf("%s entry %q is not node=sid[,sid...]", EnvCNIEgressShardSIDsByNode, entry)
		}
		if _, dup := out[node]; dup {
			return nil, fmt.Errorf("%s lists node %q twice", EnvCNIEgressShardSIDsByNode, node)
		}
		sids, err := ParseEgressShardSIDs(list)
		if err != nil {
			return nil, fmt.Errorf("%s entry for node %q: %w", EnvCNIEgressShardSIDsByNode, node, err)
		}
		if len(sids) == 0 {
			return nil, fmt.Errorf("%s entry for node %q names no shard SIDs", EnvCNIEgressShardSIDsByNode, node)
		}
		parts := make([]string, len(sids))
		for i, sid := range sids {
			parts[i] = sid.String()
		}
		out[node] = strings.Join(parts, ",")
	}
	return out, nil
}

// nat64PrefixLen is the only NAT64 prefix length the shard datapath supports.
const nat64PrefixLen = 96

// ResolveNAT64Prefix returns node's NAT64 prefix list: its entry in
// EnvCNINAT64PrefixByNode when it has one, otherwise EnvCNINAT64Prefix
// verbatim. It reads both through getenv.
//
// A malformed EnvCNINAT64PrefixByNode, or one set where node is empty, is an
// error, so a typo stops galactic-cni init instead of quietly giving the node
// the cell-wide list. own reports whether the list came from node's own entry.
func ResolveNAT64Prefix(getenv func(string) string, node string) (prefixes string, own bool, err error) {
	shared := getenv(EnvCNINAT64Prefix)
	raw := getenv(EnvCNINAT64PrefixByNode)
	if strings.TrimSpace(raw) == "" {
		return shared, false, nil
	}
	byNode, err := ParseNAT64PrefixesByNode(raw)
	if err != nil {
		return "", false, err
	}
	if node == "" {
		return "", false, fmt.Errorf("%s is set but the node name is unknown", EnvCNINAT64PrefixByNode)
	}
	list, ok := byNode[node]
	if !ok {
		return shared, false, nil
	}
	return list, true, nil
}

// ParseNAT64PrefixesByNode parses EnvCNINAT64PrefixByNode into each node's
// comma-separated prefix list, in the order given and with host bits masked
// off. Entries are separated by semicolons or newlines, and blank entries are
// skipped, so a YAML block scalar with a trailing newline works. An entry
// without "=", an empty node name, a node listed twice, an entry with no
// prefixes or an entry that ParseNAT64Prefixes rejects is an error.
func ParseNAT64PrefixesByNode(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for entry := range strings.FieldsFuncSeq(raw, func(r rune) bool { return r == ';' || r == '\n' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		node, list, ok := strings.Cut(entry, "=")
		node = strings.TrimSpace(node)
		if !ok || node == "" {
			return nil, fmt.Errorf("%s entry %q is not node=prefix[,prefix...]", EnvCNINAT64PrefixByNode, entry)
		}
		if _, dup := out[node]; dup {
			return nil, fmt.Errorf("%s lists node %q twice", EnvCNINAT64PrefixByNode, node)
		}
		prefixes, err := ParseNAT64Prefixes(list)
		if err != nil {
			return nil, fmt.Errorf("%s entry for node %q: %w", EnvCNINAT64PrefixByNode, node, err)
		}
		if len(prefixes) == 0 {
			return nil, fmt.Errorf("%s entry for node %q names no prefixes", EnvCNINAT64PrefixByNode, node)
		}
		parts := make([]string, len(prefixes))
		for i, p := range prefixes {
			parts[i] = p.String()
		}
		out[node] = strings.Join(parts, ",")
	}
	return out, nil
}

// ParseNAT64Prefixes splits a comma-separated NAT64 prefix list, trimming
// whitespace and skipping blank entries as ParseEgressShardSIDs does. Every
// entry must be an IPv6 /96, and no two may name the same prefix. Host bits are
// masked off, as net.ParseCIDR always did for the single-prefix form.
func ParseNAT64Prefixes(raw string) ([]*net.IPNet, error) {
	var (
		prefixes []*net.IPNet
		seen     = map[netip.Prefix]struct{}{}
	)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("invalid NAT64 prefix %q: %w", part, err)
		}
		if !p.Addr().Is6() || p.Addr().Is4In6() {
			return nil, fmt.Errorf("NAT64 prefix %q is not an IPv6 prefix", part)
		}
		if p.Bits() != nat64PrefixLen {
			return nil, fmt.Errorf("NAT64 prefix %q must be a /%d", part, nat64PrefixLen)
		}
		p = p.Masked()
		if _, dup := seen[p]; dup {
			return nil, fmt.Errorf("duplicate NAT64 prefix %q", part)
		}
		seen[p] = struct{}{}
		prefixes = append(prefixes, &net.IPNet{
			IP:   net.IP(p.Addr().AsSlice()),
			Mask: net.CIDRMask(nat64PrefixLen, 8*net.IPv6len),
		})
	}
	return prefixes, nil
}
