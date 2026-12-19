// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// --- Gateway defaults --------------------------------------------------

const (
	// DefaultGatewayMetricsPort and DefaultGatewayGRPCHealthPort differ from
	// every other galactic binary's ports. An edge node runs several of them as
	// separate host-network DaemonSet pods, all sharing that node's network
	// namespace regardless of pod boundaries, so no port any of them binds may
	// collide with another's.
	DefaultGatewayMetricsPort    = 8081
	DefaultGatewayGRPCHealthPort = 5181
)

// --- Gateway environment variable keys -----------------------------------

const (
	EnvGatewayNodeName       = "GALACTIC_GATEWAY_NODE_NAME"
	EnvGatewayMetricsPort    = "GALACTIC_GATEWAY_METRICS_PORT"
	EnvGatewayGRPCHealthPort = "GALACTIC_GATEWAY_GRPC_HEALTH_PORT"

	// EnvGatewayPublicInterfaces names this node's underlay-facing uplinks for
	// the edge gateway datapath, comma-separated: edge_lb is attached to every
	// one, so a node with one routed uplink to each of two upstream routers
	// load-balances VIP traffic arriving on either. One of it or
	// EnvGatewayPublicInterface is required: this binary only ever runs the
	// gateway role, so there is no "not this role, skip the datapath" case.
	// An empty or repeated entry is a configuration error.
	EnvGatewayPublicInterfaces = "GALACTIC_GATEWAY_PUBLIC_INTERFACES"

	// EnvGatewayPublicInterface is the one-interface form of
	// EnvGatewayPublicInterfaces, kept for existing deployments. Setting both
	// is a configuration error.
	EnvGatewayPublicInterface = "GALACTIC_GATEWAY_PUBLIC_INTERFACE"

	// EnvGatewayInternalInterfaces names this node's compute-facing interfaces,
	// comma-separated, for the return path: a backend's reply to a VIP crosses
	// this node on its way to the fabric wherever the compute tier routes
	// through it, and the edge_return program forwards those replies before
	// netfilter sees them. Optional -- a node with no compute tier behind it
	// sets nothing and attaches no return program.
	//
	// Deliberately not the same value as the public uplink, even where an
	// operator could name it: on the uplink an external client could source a
	// packet from a VIP address and have it forwarded unexamined.
	EnvGatewayInternalInterfaces = "GALACTIC_GATEWAY_INTERNAL_INTERFACES"

	// EnvGatewayWorkerSocket is galactic-worker's socket. Set, the gateway
	// hands each backend on its own node to the backend's TAP through
	// Worker's Local handoff (docs/worker/contract.md) instead of
	// encapsulating toward it, and needs the shared XDP dispatcher. Unset,
	// it encapsulates toward every backend, its own node's included.
	EnvGatewayWorkerSocket = "GALACTIC_GATEWAY_WORKER_SOCKET"

	// EnvGatewayWorkerTokenFile is the projected ServiceAccount token the
	// gateway authenticates to galactic-worker with. Empty means the
	// workerclient default.
	EnvGatewayWorkerTokenFile = "GALACTIC_GATEWAY_WORKER_TOKEN_FILE"

	// EnvGatewaySRv6Address is this node's plain SRv6-reachable address, used
	// as the outer-header source for every packet this datapath forwards. It is
	// never a translation source and is never compared against anything on a
	// receive path.
	//
	// Optional. Left unset, galactic-gateway derives it at startup from the
	// BGPRouter targeting this node: the node's locator address, its SRv6
	// locator's Block and its node ID with nothing after them
	// (srv6.NodeLocatorAddress). Set, it wins, for a node that needs an
	// override.
	EnvGatewaySRv6Address = "GALACTIC_GATEWAY_SRV6_ADDRESS"

	// EnvGatewayXDPAttach selects how the datapath reaches its interfaces' XDP
	// hook: GatewayXDPAttachDispatch, the default, or GatewayXDPAttachDirect.
	//
	// Dispatch runs edge_lb and edge_return from the gateway slots of the
	// node's shared XDP dispatcher (xdpdispatch), whose attachments are pinned:
	// a restart swaps the programs in place without detaching anything, and the
	// egress shard can share the same uplinks. Direct attaches the programs
	// themselves, unpinned, so they detach when the process exits; it releases
	// an idle dispatcher first and refuses to start while another datapath's
	// slot is live, since taking the hook would cut that datapath's traffic.
	EnvGatewayXDPAttach = "GALACTIC_GATEWAY_XDP_ATTACH"

	// EnvGatewayDatapathEnabled turns the gateway's load balancing on or off.
	// Optional, defaulting to true. Off, the process stays up and healthy,
	// empties its load-balancing dispatcher slot, and withdraws this node's
	// VIP advertisements, so no traffic is drawn to a node that will not
	// load-balance it. A backend node can still send VIP replies through it,
	// so with EnvGatewayInternalInterfaces set it keeps edge_return on those
	// interfaces, claiming replies from every rule's VIPs; with none set it
	// attaches nothing. Every other datapath on the node keeps running. The
	// public interface is not required while it is off.
	EnvGatewayDatapathEnabled = "GALACTIC_GATEWAY_DATAPATH_ENABLED"

	// EnvGatewayIPv4VIPs turns on serving IPv4 VIPs. Optional, defaulting to
	// false. Off, the gateway leaves every IPv4 VIP out of the datapath and
	// advertises none. On, it loads each rule's IPv4 VIP over the rule's
	// IPv6 backends, whose nodes translate its flows, and advertises it once
	// those backends' ServiceVIPBindings are Bound. The IPv4 forwarding the
	// FIB lookups of edge_return and the Fragmentation Needed reply need is
	// turned on only once the first IPv4 VIP is due to load, and then left
	// on. Turning the switch off withdraws every IPv4 VIP this node
	// advertises and leaves IPv6 VIPs alone. A gateway that cannot list and
	// watch ServiceVIPBindings runs as if it were off.
	EnvGatewayIPv4VIPs = "GALACTIC_GATEWAY_IPV4_VIPS"

	// EnvGatewayBackendHealth turns on taking unhealthy backends out of the
	// Maglev table. Optional, defaulting to false. On, the gateway reads the
	// health galactic-router publishes on each ServiceVIPBinding and, for a
	// NetworkService with a healthCheck, leaves a backend reported Unhealthy
	// out of the rule's table, keeping every backend when all are Unhealthy.
	// It applies health only while every NetworkGateway in its namespace
	// reports doing so, so every gateway builds the same table. A gateway that
	// cannot list and watch ServiceVIPBindings runs as if it were off.
	EnvGatewayBackendHealth = "GALACTIC_GATEWAY_BACKEND_HEALTH"

	// EnvGatewayLocalDelivery turns on delivering flows to a backend on the
	// gateway's own node. Optional, defaulting to false. On, the gateway
	// reports status.localDelivery once its SRv6 address is the node's
	// locator address and usid_ingress is attached to its public interface,
	// and core then sends this node's own backends through it. Off, it never
	// reports it, so core leaves this node's backends out of its rules.
	EnvGatewayLocalDelivery = "GALACTIC_GATEWAY_LOCAL_DELIVERY"

	// EnvGatewayProcSysPath is the procfs sysctl root the datapath writes its
	// interfaces' forwarding sysctls under. Optional, defaulting to
	// DefaultProcSysPath. An unprivileged pod gets /proc/sys read-only, so the
	// DaemonSet mounts the host's /proc/sys/net at /host/proc/sys/net and sets
	// this to /host/proc/sys.
	EnvGatewayProcSysPath = "GALACTIC_GATEWAY_PROC_SYS_PATH"

	// EnvGatewayProjectServices turns on serving NetworkServices in project
	// namespaces. Optional, defaulting to false. Off, a gateway serves only
	// the NetworkServices in its own NetworkGateway's namespace. On, it also
	// serves every NetworkService elsewhere, after checking that its VIP
	// addresses fall in EnvGatewayProjectVIPPrefixes, that a VPC in its
	// namespace carries its vpcRef and that no other service already serves
	// its VIPs, and it trusts only NetworkGateways in EnvGatewayNamespace.
	// On, the gateway needs list and watch on VPCs.
	EnvGatewayProjectServices = "GALACTIC_GATEWAY_PROJECT_SERVICES"

	// EnvGatewayNamespace is the gateway namespace: the one whose
	// NetworkGateways and NetworkServices are trusted. Required with
	// EnvGatewayProjectServices. The DaemonSet sets it to the pod's own
	// namespace.
	EnvGatewayNamespace = "GALACTIC_GATEWAY_NAMESPACE"

	// EnvGatewayProjectVIPPrefixes lists, comma-separated, the prefixes this
	// gateway's site allocates load balancer addresses from: its VIP pool,
	// which it publishes in its NetworkGateway's status.vipPrefixes. Gateways
	// at different sites in one cluster can have different pools. This
	// gateway serves a NetworkService in a project namespace only when its
	// pool holds every VIP address of the service, and the service is
	// refused when no gateway's pool does. Required with
	// EnvGatewayProjectServices.
	EnvGatewayProjectVIPPrefixes = "GALACTIC_GATEWAY_PROJECT_VIP_PREFIXES"
)

// keyGatewayNamespace is EnvGatewayNamespace's key.
const keyGatewayNamespace = "namespace"

// EnvGatewayXDPAttach's values.
const (
	GatewayXDPAttachDispatch = "dispatch"
	GatewayXDPAttachDirect   = "direct"
)

// --- GatewayConfig -----------------------------------------------------

// GatewayConfig resolves galactic-gateway configuration with three-tier
// precedence: CLI flag, then environment variable, then compiled-in default.
// Create one with NewGatewayConfig, call BindFlags to layer CLI flags, then read
// the exported fields.
type GatewayConfig struct {
	v      *viper.Viper
	prefix string
	// flags is the flag set BindFlags bound, for the settings Viper does not
	// resolve. Nil until then.
	flags *pflag.FlagSet

	// Resolved fields.
	NodeName       string
	MetricsPort    int
	GRPCHealthPort int

	// PublicInterface is EnvGatewayPublicInterface as given, and
	// publicInterfaces EnvGatewayPublicInterfaces as given. Validate merges
	// them into PublicInterfaces, which the datapath reads.
	PublicInterface  string
	publicInterfaces string

	// PublicInterfaces are the uplinks edge_lb is attached to, in the order
	// given, set by Validate. At least one is required while the datapath is
	// enabled.
	PublicInterfaces []string

	// SRv6Address configures the edge gateway datapath's encapsulation source.
	// It is optional: empty means derive it from this node's BGPRouter at
	// startup. See EnvGatewaySRv6Address.
	SRv6Address string

	// InternalInterfaces are this node's compute-facing interfaces, parsed from
	// the comma-separated environment value. Empty is valid and means this node
	// carries no return traffic -- see EnvGatewayInternalInterfaces.
	InternalInterfaces []string

	// XDPAttach is one of the GatewayXDPAttach values, from EnvGatewayXDPAttach.
	XDPAttach string

	// XDPMode is EnvXDPMode as given, and XDPModeSetting its value, parsed by
	// Validate.
	XDPMode        string
	XDPModeSetting xdpmode.Setting

	// DatapathEnabled is EnvGatewayDatapathEnabled.
	DatapathEnabled bool

	// IPv4VIPs is EnvGatewayIPv4VIPs.
	IPv4VIPs bool

	// BackendHealth is EnvGatewayBackendHealth.
	BackendHealth bool

	// LocalDelivery is EnvGatewayLocalDelivery.
	LocalDelivery bool

	// ProcSysPath is EnvGatewayProcSysPath.
	ProcSysPath string

	// ProjectServices is EnvGatewayProjectServices.
	ProjectServices bool

	// WorkerSocket is EnvGatewayWorkerSocket and WorkerTokenFile
	// EnvGatewayWorkerTokenFile.
	WorkerSocket    string
	WorkerTokenFile string

	// Namespace is EnvGatewayNamespace.
	Namespace string

	// ProjectVIPPrefixes is EnvGatewayProjectVIPPrefixes, parsed by
	// Validate.
	ProjectVIPPrefixes []netip.Prefix

	// projectVIPPrefixes is EnvGatewayProjectVIPPrefixes as given.
	projectVIPPrefixes []string
}

// NewGatewayConfig creates a config resolver reading the GALACTIC_GATEWAY
// environment prefix. Exported fields are populated from the environment and
// defaults; call BindFlags to layer CLI overrides.
func NewGatewayConfig() *GatewayConfig {
	v := viper.New()
	v.SetEnvPrefix("GALACTIC_GATEWAY")
	v.AutomaticEnv()

	v.SetDefault(KeyNodeName, "")
	v.SetDefault(KeyMetricsPort, DefaultGatewayMetricsPort)
	v.SetDefault(KeyGRPCHealthPort, DefaultGatewayGRPCHealthPort)
	v.SetDefault("public_interface", "")
	v.SetDefault("public_interfaces", "")
	v.SetDefault("srv6_address", "")
	v.SetDefault("xdp_attach", GatewayXDPAttachDispatch)
	v.SetDefault("datapath_enabled", true)
	v.SetDefault("ipv4_vips", false)
	v.SetDefault("backend_health", false)
	v.SetDefault("local_delivery", false)
	v.SetDefault("proc_sys_path", DefaultProcSysPath)
	v.SetDefault("project_services", false)
	v.SetDefault(keyGatewayNamespace, "")
	v.SetDefault("project_vip_prefixes", "")
	v.SetDefault(keyWorkerSocket, "")
	v.SetDefault(keyWorkerTokenFile, "")

	cfg := &GatewayConfig{
		v:      v,
		prefix: "GALACTIC_GATEWAY",
	}
	cfg.readFields()
	return cfg
}

// BindFlags binds Cobra/pflag flags to the config resolver and re-reads the
// exported fields. Each flag is bound to a Viper key using the key argument.
func (c *GatewayConfig) BindFlags(flags *pflag.FlagSet) {
	bindings := []struct {
		flag string
		key  string
	}{
		{FlagNodeName, KeyNodeName},
		{FlagMetricsPort, KeyMetricsPort},
		{FlagGRPCHealthPort, KeyGRPCHealthPort},
		{"gateway-public-interface", "public_interface"},
		{"gateway-public-interfaces", "public_interfaces"},
		{"gateway-internal-interfaces", "internal_interfaces"},
		{"gateway-srv6-address", "srv6_address"},
		{"gateway-xdp-attach", "xdp_attach"},
		{"gateway-datapath-enabled", "datapath_enabled"},
		{"gateway-ipv4-vips", "ipv4_vips"},
		{"gateway-backend-health", "backend_health"},
		{"gateway-local-delivery", "local_delivery"},
		{"gateway-proc-sys-path", "proc_sys_path"},
		{"gateway-project-services", "project_services"},
		{"gateway-namespace", keyGatewayNamespace},
		{"gateway-project-vip-prefixes", "project_vip_prefixes"},
		{"gateway-worker-socket", keyWorkerSocket},
		{"gateway-worker-token-file", keyWorkerTokenFile},
	}
	c.flags = flags
	for _, b := range bindings {
		if flags.Changed(b.flag) {
			c.v.Set(b.key, flags.Lookup(b.flag).Value.String())
		} else if f := flags.Lookup(b.flag); f != nil {
			//nolint:errcheck // controlled keys, BindPFlag cannot fail here
			c.v.BindPFlag(b.key, f)
		}
	}
	c.readFields()
}

// readFields populates the exported fields from the current Viper state.
func (c *GatewayConfig) readFields() {
	c.NodeName = c.v.GetString(KeyNodeName)
	c.MetricsPort = c.v.GetInt(KeyMetricsPort)
	c.GRPCHealthPort = c.v.GetInt(KeyGRPCHealthPort)
	c.PublicInterface = c.v.GetString("public_interface")
	c.publicInterfaces = c.v.GetString("public_interfaces")
	c.InternalInterfaces = splitCommaList(c.v.GetString("internal_interfaces"))
	c.SRv6Address = c.v.GetString("srv6_address")
	c.XDPAttach = c.v.GetString("xdp_attach")
	c.XDPMode = resolveXDPMode(c.flags)
	c.DatapathEnabled = c.v.GetBool("datapath_enabled")
	c.IPv4VIPs = c.v.GetBool("ipv4_vips")
	c.BackendHealth = c.v.GetBool("backend_health")
	c.LocalDelivery = c.v.GetBool("local_delivery")
	c.ProcSysPath = c.v.GetString("proc_sys_path")
	c.ProjectServices = c.v.GetBool("project_services")
	c.Namespace = c.v.GetString(keyGatewayNamespace)
	c.projectVIPPrefixes = splitCommaList(c.v.GetString("project_vip_prefixes"))
	c.WorkerSocket = c.v.GetString(keyWorkerSocket)
	c.WorkerTokenFile = c.v.GetString(keyWorkerTokenFile)
}

// splitCommaList parses a comma-separated list, such as interface names or BMP
// stations, dropping blank entries so a trailing comma or a stray space does
// not produce an entry nothing could ever resolve.
func splitCommaList(raw string) []string {
	var names []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			names = append(names, part)
		}
	}
	return names
}

// Validate checks that the required configuration fields are set.
func (c *GatewayConfig) Validate() error {
	if c.NodeName == "" {
		return fmt.Errorf("node name is required (use --node-name flag or %s env var)", EnvGatewayNodeName)
	}
	switch c.XDPAttach {
	case GatewayXDPAttachDispatch, GatewayXDPAttachDirect:
	default:
		return fmt.Errorf("%s must be %q or %q, got %q", EnvGatewayXDPAttach,
			GatewayXDPAttachDispatch, GatewayXDPAttachDirect, c.XDPAttach)
	}
	setting, err := xdpmode.ParseSetting(c.XDPMode)
	if err != nil {
		return err
	}
	c.XDPModeSetting = setting
	if c.MetricsPort < 1 || c.MetricsPort > 65535 {
		return errors.New(errMetricsPortRange)
	}
	if c.GRPCHealthPort < 1 || c.GRPCHealthPort > 65535 {
		return errors.New("grpc health port must be between 1 and 65535")
	}
	if err := c.validateProjectServices(); err != nil {
		return err
	}
	if err := c.validatePublicInterfaces(); err != nil {
		return err
	}
	if !c.DatapathEnabled {
		return nil
	}
	if len(c.PublicInterfaces) == 0 {
		return fmt.Errorf(
			"public interface is required (use --gateway-public-interfaces flag or %s env var)",
			EnvGatewayPublicInterfaces)
	}
	if c.WorkerSocket != "" && c.XDPAttach != GatewayXDPAttachDispatch {
		// Worker's local_rx takes the gateway's packets from the metadata a
		// dispatcher slot sets, and its readiness waits for that slot.
		return fmt.Errorf("%s needs %s=%q", EnvGatewayWorkerSocket, EnvGatewayXDPAttach, GatewayXDPAttachDispatch)
	}
	if c.SRv6Address == "" {
		return nil
	}
	addr, err := netip.ParseAddr(c.SRv6Address)
	if err != nil {
		return fmt.Errorf("SRv6 address %q is not a valid IP address: %w", c.SRv6Address, err)
	}
	// The datapath catches the same thing eventually, but only after it has
	// been loaded and attached. Rejecting it at startup names the actual
	// problem instead of surfacing as a deeper kernel-datapath error.
	if !addr.Is6() || addr.Is4In6() {
		return fmt.Errorf("SRv6 address %q must be a native IPv6 address, not IPv4", c.SRv6Address)
	}
	return nil
}

// validatePublicInterfaces merges EnvGatewayPublicInterfaces and its
// one-entry alias EnvGatewayPublicInterface into PublicInterfaces. Setting
// both is rejected, since which one was meant cannot be told. So is an empty
// or repeated entry in the list: unlike the optional lists, a stray comma here
// most likely means an uplink left out, and a node that silently drops it
// loses the VIP traffic that uplink carries.
func (c *GatewayConfig) validatePublicInterfaces() error {
	c.PublicInterfaces = nil
	single := strings.TrimSpace(c.PublicInterface)
	list := strings.TrimSpace(c.publicInterfaces)
	switch {
	case single != "" && list != "":
		return fmt.Errorf("set %s or %s, not both", EnvGatewayPublicInterfaces, EnvGatewayPublicInterface)
	case single != "":
		c.PublicInterfaces = []string{single}
		return nil
	case list == "":
		return nil
	}
	for _, part := range strings.Split(list, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			return fmt.Errorf("%s %q has an empty entry", EnvGatewayPublicInterfaces, c.publicInterfaces)
		}
		if slices.Contains(c.PublicInterfaces, name) {
			return fmt.Errorf("%s %q names %q more than once", EnvGatewayPublicInterfaces, c.publicInterfaces, name)
		}
		c.PublicInterfaces = append(c.PublicInterfaces, name)
	}
	return nil
}

// validateProjectServices checks the settings EnvGatewayProjectServices
// needs and parses ProjectVIPPrefixes.
func (c *GatewayConfig) validateProjectServices() error {
	c.ProjectVIPPrefixes = nil
	if !c.ProjectServices {
		return nil
	}
	for _, raw := range c.projectVIPPrefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("%s: %q is not a valid prefix: %w", EnvGatewayProjectVIPPrefixes, raw, err)
		}
		if p.Bits() == 0 {
			return fmt.Errorf("%s: %q covers every address, so it would accept any VIP",
				EnvGatewayProjectVIPPrefixes, raw)
		}
		c.ProjectVIPPrefixes = append(c.ProjectVIPPrefixes, p.Masked())
	}
	if c.Namespace == "" {
		return fmt.Errorf("%s is required with %s", EnvGatewayNamespace, EnvGatewayProjectServices)
	}
	if len(c.ProjectVIPPrefixes) == 0 {
		return fmt.Errorf("%s is required with %s", EnvGatewayProjectVIPPrefixes, EnvGatewayProjectServices)
	}
	if len(c.ProjectVIPPrefixes) > MaxGatewayProjectVIPPrefixes {
		return fmt.Errorf("%s lists %d prefixes, more than the %d a NetworkGateway's status.vipPrefixes holds",
			EnvGatewayProjectVIPPrefixes, len(c.ProjectVIPPrefixes), MaxGatewayProjectVIPPrefixes)
	}
	return nil
}

// MaxGatewayProjectVIPPrefixes is the most prefixes EnvGatewayProjectVIPPrefixes
// may list: the gateway publishes them in its NetworkGateway's
// status.vipPrefixes, which holds at most this many, and a longer list would
// fail every status write.
const MaxGatewayProjectVIPPrefixes = 16
