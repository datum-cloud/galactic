// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// --- NAT defaults -----------------------------------------------------

const (
	// DefaultNATMetricsPort and DefaultNATGRPCHealthPort are the next unused
	// values past every other host-network process on a node. This binary runs
	// on the same nodes as the router and CNI and disjoint from the gateway's,
	// but a node's role labels are not mutually exclusive by construction, so
	// these avoid every value already claimed rather than assume no overlap.
	DefaultNATMetricsPort    = 9182
	DefaultNATGRPCHealthPort = 5182
)

// --- NAT environment variable keys ------------------------------------

const (
	EnvNATNodeName       = "GALACTIC_NAT_NODE_NAME"
	EnvNATMetricsPort    = "GALACTIC_NAT_METRICS_PORT"
	EnvNATGRPCHealthPort = "GALACTIC_NAT_GRPC_HEALTH_PORT"

	// EnvNATUplinkInterfaces overrides the fabric-facing uplinks the XDP
	// datapath attaches to, comma-separated. Optional: unset, the uplinks are
	// auto-detected the way the CNI's SRv6 datapath detects its own (see
	// natattach.ResolveUplinks), so the shard and the CNI on one node converge
	// on the same interfaces with no per-node configuration.
	//
	// Set it only on a multi-homed node where that detection cannot be
	// confident, and then name every fabric uplink, not just the one a node's
	// traffic happens to use today. A shard claims a packet only on an
	// interface its program is attached to; an encapsulated tenant packet
	// arriving anywhere else reaches no translation program at all and is
	// forwarded untranslated and uncounted, with nothing on either side
	// reporting a fault.
	//
	// A bonding master may be named in place of its members: it is expanded
	// to its slaves at startup and the program attached to each, never to the
	// master itself.
	//
	// The shard's identity -- its SID, masquerade addresses and NAT64 prefix --
	// is not process configuration: it comes from its EgressShard's spec.
	EnvNATUplinkInterfaces = "GALACTIC_NAT_UPLINK_INTERFACES"

	// EnvNATXDPAttach selects how the datapath reaches its uplinks' XDP hook:
	// NATXDPAttachDirect or NATXDPAttachDispatch. Optional, defaulting to
	// direct. NATXDPAttachChain is still accepted and runs as dispatch.
	//
	// An interface takes one native XDP program. Direct attaches the shard's
	// own program, unpinned, so it detaches when the process exits and every
	// restart bounces each uplink. Dispatch puts the node's shared XDP
	// dispatcher (xdpdispatch) on the uplinks instead and runs the shard from
	// its slot: the attachment is pinned, so a restart swaps the program in
	// place, and the edge gateway can share the same uplinks. Chain, which
	// installed the shard in the gateway's own xdp_chain map, is gone: the
	// gateway now runs from the same dispatcher, so the value is read as
	// dispatch.
	//
	// Switching a node back from dispatch to direct is safe while nothing else
	// uses the dispatcher there: direct mode detaches an idle dispatcher before
	// attaching. While another datapath's slot is live it refuses to start.
	EnvNATXDPAttach = "GALACTIC_NAT_XDP_ATTACH"

	// EnvNATDatapathEnabled turns the shard's datapath on or off. Optional,
	// defaulting to true. Off, the process stays up and healthy but attaches
	// nothing, empties its dispatcher slot, clears its identity and withdraws
	// its BGPAdvertisement, so no traffic is drawn to a shard that does not
	// translate. Every other datapath on the node keeps running.
	EnvNATDatapathEnabled = "GALACTIC_NAT_DATAPATH_ENABLED"

	// EnvNATEchoResponder makes the shard answer an ICMP or ICMPv6 Echo
	// Request addressed to one of its own masquerade addresses. Optional,
	// defaulting to false, under which the datapath drops such a request and
	// counts it as icmp_unsolicited.
	//
	// It exists so an operator can check from the internet that a masquerade
	// address reaches its shard. It is off by default because an
	// internet-facing address that answers pings is a policy decision. Replies
	// are rate-limited in the datapath by a token bucket per CPU, shared with
	// any other ICMP the shard emits on its own behalf.
	EnvNATEchoResponder = "GALACTIC_NAT_ECHO_RESPONDER"

	// EnvNATProcSysPath is the procfs sysctl root the datapath writes its
	// uplinks' forwarding sysctls under. Optional, defaulting to
	// DefaultProcSysPath. An unprivileged pod gets /proc/sys read-only, so the
	// DaemonSet mounts the host's /proc/sys/net at /host/proc/sys/net and sets
	// this to /host/proc/sys.
	EnvNATProcSysPath = "GALACTIC_NAT_PROC_SYS_PATH"
)

// EnvNATXDPAttach's values. NATXDPAttachChain is deprecated and read as
// NATXDPAttachDispatch.
const (
	NATXDPAttachDirect   = "direct"
	NATXDPAttachDispatch = "dispatch"
	NATXDPAttachChain    = "chain"
)

const (
	// EnvNATSRv6SourceFilter selects the datapath's SRv6 source filter mode:
	// off, audit or enforce. Optional, defaulting to off, which leaves the
	// datapath's behaviour unchanged. audit counts every decision without
	// dropping; enforce drops encapsulated tenant packets whose outer source
	// fails the check.
	EnvNATSRv6SourceFilter = "GALACTIC_NAT_SRV6_SOURCE_FILTER"
)

// SRv6 source filter modes accepted by EnvNATSRv6SourceFilter.
const (
	NATSRv6SourceFilterOff     = "off"
	NATSRv6SourceFilterAudit   = "audit"
	NATSRv6SourceFilterEnforce = "enforce"
)

const (
	// EnvNATNodeEgressMode is the egress mode of galactic-cni on this node,
	// ordered or hashed. It must match GALACTIC_CNI_EGRESS_MODE there: a
	// node in hashed mode places no dedicated egress workload on its shard, so
	// a shard that knows it holds no dedicated rule. Optional, defaulting to
	// ordered. Any other value is refused.
	EnvNATNodeEgressMode = "GALACTIC_NAT_NODE_EGRESS_MODE"

	// EnvNATOriginateExitPrefixes turns on unicast origination of the exit
	// prefixes this shard serves: for each, the shard writes a discard
	// BGPStaticRoute and a unicast BGPAdvertisement on the node's fabric
	// router, so the border learns where replies go. Optional, defaulting to
	// false, because announcing tenant prefixes toward the internet is the
	// operator's decision. While it is off the shard creates none and removes
	// any it created earlier.
	EnvNATOriginateExitPrefixes = "GALACTIC_NAT_ORIGINATE_EXIT_PREFIXES"

	// EnvNATExitSessionBudget is the number of dedicated egress sessions one
	// exit rule may hold open. Optional, defaulting to
	// DefaultNATExitSessionBudget. A rule at its budget refuses new dedicated
	// sessions without touching any other rule's or any shared session. Zero,
	// or above NATExitSessionBudgetMax, is refused.
	EnvNATExitSessionBudget = "GALACTIC_NAT_EXIT_SESSION_BUDGET"

	// EnvNATExitDrainLimit is the longest a removed exit prefix may keep
	// claiming its replies, a Go duration. Optional, defaulting to
	// DefaultNATExitDrainLimit. Zero, or above NATExitDrainLimitMax, is
	// refused.
	EnvNATExitDrainLimit = "GALACTIC_NAT_EXIT_DRAIN_LIMIT"

	// EnvNATExitPlacementDrain was how long a draining shard kept advertising a
	// workload's dedicated exit prefixes at the preferred route preference. A
	// draining shard now keeps its rules and their advertisement, so nothing
	// reads the value. It is still validated, and published as
	// status.drainHold, so an existing setting keeps working. Optional. Outside
	// one second to NATExitDrainLimitMax is refused.
	EnvNATExitPlacementDrain = "GALACTIC_NAT_EXIT_HOLD_DRAIN"
)

// Dedicated egress limits. The dedicated session table holds 65536 sessions,
// two rows each; the budget maximum is half of that, so no single rule can
// hold the whole table.
const (
	DefaultNATExitSessionBudget = 4096
	NATExitSessionBudgetMax     = 32768
	DefaultNATExitDrainLimit    = 5 * time.Minute
	NATExitDrainLimitMax        = time.Hour
	// DefaultNATExitPlacementDrain equals the CNI's default dedicated drain.
	DefaultNATExitPlacementDrain = 5 * time.Minute
)

// --- NATConfig ---------------------------------------------------------

// NATConfig resolves galactic-nat configuration with three-tier precedence:
// CLI flag, then environment variable, then compiled-in default. Create one with
// NewNATConfig, call BindFlags to layer CLI flags, then read the exported
// fields.
type NATConfig struct {
	v      *viper.Viper
	prefix string
	// flags is the flag set BindFlags bound, for the settings Viper does not
	// resolve. Nil until then.
	flags *pflag.FlagSet

	// Resolved fields.
	NodeName       string
	MetricsPort    int
	GRPCHealthPort int

	// UplinkInterfaces is the optional override parsed from the
	// comma-separated EnvNATUplinkInterfaces. Empty means auto-detect.
	UplinkInterfaces []string

	// XDPAttach is NATXDPAttachDirect or NATXDPAttachDispatch, from
	// EnvNATXDPAttach.
	XDPAttach string

	// XDPMode is EnvXDPMode as given, and XDPModeSetting its value, parsed by
	// Validate.
	XDPMode        string
	XDPModeSetting xdpmode.Setting

	// XDPAttachDeprecated is set when EnvNATXDPAttach named the retired chain
	// mode, which XDPAttach reads as dispatch, so the caller can warn.
	XDPAttachDeprecated bool

	// DatapathEnabled is EnvNATDatapathEnabled.
	DatapathEnabled bool

	// EchoResponder is EnvNATEchoResponder.
	EchoResponder bool

	// ProcSysPath is EnvNATProcSysPath.
	ProcSysPath string

	// SRv6SourceFilter is the source filter mode, one of the
	// NATSRv6SourceFilter* values, normalised to lower case.
	SRv6SourceFilter string

	// NodeEgressMode is EnvNATNodeEgressMode, normalised to lower case.
	NodeEgressMode EgressMode

	// OriginateExitPrefixes is EnvNATOriginateExitPrefixes.
	OriginateExitPrefixes bool

	// ExitSessionBudget is EnvNATExitSessionBudget.
	ExitSessionBudget int

	// ExitDrainLimit is EnvNATExitDrainLimit.
	ExitDrainLimit time.Duration

	// ExitPlacementDrain is EnvNATExitPlacementDrain.
	ExitPlacementDrain time.Duration

	// WorkerSocket is Galactic Worker's socket. Empty turns local shard
	// delivery through Worker off, leaving the shard reachable over the
	// fabric alone.
	WorkerSocket string

	// WorkerTokenFile is the projected token the shard presents to Worker,
	// workerclient's default when empty.
	WorkerTokenFile string
}

// NewNATConfig creates a config resolver reading the GALACTIC_NAT
// environment prefix. Exported fields are populated from the environment and
// defaults; call BindFlags to layer CLI overrides.
func NewNATConfig() *NATConfig {
	v := viper.New()
	v.SetEnvPrefix("GALACTIC_NAT")
	v.AutomaticEnv()

	v.SetDefault(KeyNodeName, "")
	v.SetDefault(KeyMetricsPort, DefaultNATMetricsPort)
	v.SetDefault(KeyGRPCHealthPort, DefaultNATGRPCHealthPort)
	v.SetDefault("uplink_interfaces", "")
	v.SetDefault("xdp_attach", NATXDPAttachDirect)
	v.SetDefault("datapath_enabled", true)
	v.SetDefault("echo_responder", false)
	v.SetDefault("proc_sys_path", DefaultProcSysPath)
	v.SetDefault("srv6_source_filter", NATSRv6SourceFilterOff)
	v.SetDefault("node_egress_mode", string(EgressModeOrdered))
	v.SetDefault("originate_exit_prefixes", false)
	v.SetDefault("exit_session_budget", DefaultNATExitSessionBudget)
	v.SetDefault("exit_drain_limit", DefaultNATExitDrainLimit)
	v.SetDefault("exit_hold_drain", DefaultNATExitPlacementDrain)
	v.SetDefault(keyWorkerSocket, "")
	v.SetDefault(keyWorkerTokenFile, "")

	cfg := &NATConfig{
		v:      v,
		prefix: "GALACTIC_NAT",
	}
	cfg.readFields()
	return cfg
}

// BindFlags binds the CLI flags to the config resolver and re-reads the
// exported fields.
func (c *NATConfig) BindFlags(flags *pflag.FlagSet) {
	bindings := []struct {
		flag string
		key  string
	}{
		{FlagNodeName, KeyNodeName},
		{FlagMetricsPort, KeyMetricsPort},
		{FlagGRPCHealthPort, KeyGRPCHealthPort},
		{"nat-uplink-interfaces", "uplink_interfaces"},
		{"nat-xdp-attach", "xdp_attach"},
		{"nat-datapath-enabled", "datapath_enabled"},
		{"nat-echo-responder", "echo_responder"},
		{"nat-proc-sys-path", "proc_sys_path"},
		{flagWorkerSocket, keyWorkerSocket},
		{flagWorkerTokenFile, keyWorkerTokenFile},
	}
	c.flags = flags
	for _, b := range bindings {
		if flags.Changed(b.flag) {
			c.v.Set(b.key, flags.Lookup(b.flag).Value.String())
		} else {
			//nolint:errcheck // controlled keys, BindPFlag cannot fail here
			c.v.BindPFlag(b.key, flags.Lookup(b.flag))
		}
	}
	c.readFields()
}

// readFields populates the exported fields from the current Viper state.
func (c *NATConfig) readFields() {
	c.NodeName = c.v.GetString(KeyNodeName)
	c.MetricsPort = c.v.GetInt(KeyMetricsPort)
	c.GRPCHealthPort = c.v.GetInt(KeyGRPCHealthPort)
	c.SRv6SourceFilter = strings.ToLower(strings.TrimSpace(c.v.GetString("srv6_source_filter")))
	c.UplinkInterfaces = splitCommaList(c.v.GetString("uplink_interfaces"))
	c.XDPAttach = c.v.GetString("xdp_attach")
	c.XDPAttachDeprecated = c.XDPAttach == NATXDPAttachChain
	if c.XDPAttachDeprecated {
		c.XDPAttach = NATXDPAttachDispatch
	}
	c.XDPMode = resolveXDPMode(c.flags)
	c.DatapathEnabled = c.v.GetBool("datapath_enabled")
	c.EchoResponder = c.v.GetBool("echo_responder")
	c.ProcSysPath = c.v.GetString("proc_sys_path")
	c.NodeEgressMode = EgressMode(strings.ToLower(strings.TrimSpace(c.v.GetString("node_egress_mode"))))
	c.OriginateExitPrefixes = c.v.GetBool("originate_exit_prefixes")
	c.ExitSessionBudget = c.v.GetInt("exit_session_budget")
	c.ExitDrainLimit = c.v.GetDuration("exit_drain_limit")
	c.ExitPlacementDrain = c.v.GetDuration("exit_hold_drain")
	c.WorkerSocket = c.v.GetString(keyWorkerSocket)
	c.WorkerTokenFile = c.v.GetString(keyWorkerTokenFile)
}

// Validate checks that the required configuration fields are set.
func (c *NATConfig) Validate() error {
	if c.NodeName == "" {
		return fmt.Errorf("node name is required (use --node-name flag or %s env var)", EnvNATNodeName)
	}
	switch c.SRv6SourceFilter {
	case NATSRv6SourceFilterOff, NATSRv6SourceFilterAudit, NATSRv6SourceFilterEnforce:
	default:
		return fmt.Errorf("SRv6 source filter mode %q must be %s, %s or %s (%s env var)",
			c.SRv6SourceFilter, NATSRv6SourceFilterOff, NATSRv6SourceFilterAudit,
			NATSRv6SourceFilterEnforce, EnvNATSRv6SourceFilter)
	}
	switch c.NodeEgressMode {
	case EgressModeOrdered, EgressModeHashed:
	default:
		return fmt.Errorf("%s=%q: want %q or %q", EnvNATNodeEgressMode, c.NodeEgressMode,
			EgressModeOrdered, EgressModeHashed)
	}
	if c.ExitSessionBudget < 1 || c.ExitSessionBudget > NATExitSessionBudgetMax {
		return fmt.Errorf("%s must be between 1 and %d, got %d",
			EnvNATExitSessionBudget, NATExitSessionBudgetMax, c.ExitSessionBudget)
	}
	if c.ExitDrainLimit < time.Second || c.ExitDrainLimit > NATExitDrainLimitMax {
		return fmt.Errorf("%s must be between 1s and %s, got %s",
			EnvNATExitDrainLimit, NATExitDrainLimitMax, c.ExitDrainLimit)
	}
	if c.ExitPlacementDrain < time.Second || c.ExitPlacementDrain > NATExitDrainLimitMax {
		return fmt.Errorf("%s must be between 1s and %s, got %s",
			EnvNATExitPlacementDrain, NATExitDrainLimitMax, c.ExitPlacementDrain)
	}
	if c.MetricsPort < 1 || c.MetricsPort > 65535 {
		return errors.New("metrics port must be between 1 and 65535")
	}
	if c.GRPCHealthPort < 1 || c.GRPCHealthPort > 65535 {
		return errors.New("grpc health port must be between 1 and 65535")
	}
	switch c.XDPAttach {
	case NATXDPAttachDirect, NATXDPAttachDispatch:
	default:
		return fmt.Errorf("%s must be %q or %q, got %q", EnvNATXDPAttach,
			NATXDPAttachDirect, NATXDPAttachDispatch, c.XDPAttach)
	}
	setting, err := xdpmode.ParseSetting(c.XDPMode)
	if err != nil {
		return err
	}
	c.XDPModeSetting = setting
	return nil
}
