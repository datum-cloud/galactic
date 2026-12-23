// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/labels"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
)

// --- VRF sidecar defaults ---------------------------------------------

const (
	// DefaultVRFMetricsPort avoids the ports the other binaries here use. This
	// binary runs as a second container sharing its pod's network namespace
	// with Envoy rather than the host's, so it only has to avoid Envoy's own
	// ports within that pod, not every other process on the node.
	DefaultVRFMetricsPort = 9182

	// DefaultVRFTeardownGracePeriod is a conservative placeholder, not a tuned
	// value: long enough to plausibly cover a config-push and drain window,
	// short enough not to wedge normal-churn testing.
	DefaultVRFTeardownGracePeriod = 30 * time.Second

	// DefaultVRFSweepInterval controls how often pending teardowns are
	// re-checked. It is the granularity of the grace-period clock, not the
	// grace period itself, so it is deliberately much shorter than
	// DefaultVRFTeardownGracePeriod.
	DefaultVRFSweepInterval = 5 * time.Second

	// DefaultVRFHealthPort serves /healthz and /readyz, beside the metrics
	// port in the proxy pod.
	DefaultVRFHealthPort = 9183

	// DefaultVRFWorkerTokenFile is where the pod mounts its projected
	// Galactic Worker token.
	DefaultVRFWorkerTokenFile = "/var/run/secrets/galactic-worker/token"

	// DefaultVRFInPodEncapsulation leaves SRv6 encapsulation to the host:
	// every proxy connection goes over Worker's routed link into the VPC's
	// host VRF. A primary CNI that checks a pod's source address drops a
	// packet the pod encapsulated itself.
	DefaultVRFInPodEncapsulation = false
)

// --- VRF sidecar environment variable keys -----------------------------

const (
	EnvVRFMetricsPort         = "GALACTIC_VRF_METRICS_PORT"
	EnvVRFHealthPort          = "GALACTIC_VRF_HEALTH_PORT"
	EnvVRFTeardownGracePeriod = "GALACTIC_VRF_TEARDOWN_GRACE_PERIOD"
	EnvVRFSweepInterval       = "GALACTIC_VRF_SWEEP_INTERVAL"

	// EnvVRFNodeName names this node, and EnvVRFNamespace the namespace of
	// its BGPRouter, which gives the node's SRv6 source address.
	EnvVRFNodeName  = "GALACTIC_VRF_NODE_NAME"
	EnvVRFNamespace = "GALACTIC_VRF_NAMESPACE"

	// EnvVRFPodNamespace is the proxy pod's namespace, which holds its
	// VPCAttachments, and EnvVRFAttachmentSelector the label selector that
	// picks them out.
	EnvVRFPodNamespace       = "GALACTIC_VRF_POD_NAMESPACE"
	EnvVRFAttachmentSelector = "GALACTIC_VRF_ATTACHMENT_SELECTOR"

	// EnvVRFWorkerSocket and EnvVRFWorkerTokenFile reach Galactic Worker.
	EnvVRFWorkerSocket    = "GALACTIC_VRF_WORKER_SOCKET"
	EnvVRFWorkerTokenFile = "GALACTIC_VRF_WORKER_TOKEN_FILE"

	// EnvVRFAPISocket configures a unix socket to reach the Kubernetes API
	// through instead of the in-cluster address. Unset by default.
	EnvVRFAPISocket = "GALACTIC_VRF_API_SOCKET"
	// EnvVRFInPodEncapsulation selects the in-pod SRv6 encapsulation.
	EnvVRFInPodEncapsulation = "GALACTIC_VRF_IN_POD_ENCAPSULATION"
	// EnvVRFReadyWithoutAPI selects readiness for a sidecar that started
	// without the Kubernetes API.
	EnvVRFReadyWithoutAPI = "GALACTIC_VRF_READY_WITHOUT_API"
)

// FlagVRFInPodEncapsulation and keyVRFInPodEncapsulation configure
// VRFConfig.InPodEncapsulation.
const (
	FlagVRFInPodEncapsulation = "in-pod-encapsulation"
	keyVRFInPodEncapsulation  = "in_pod_encapsulation"
)

// --- VRFConfig -----------------------------------------------------------

// VRFConfig resolves galactic-vrf configuration with three-tier precedence: CLI
// flag, then environment variable, then compiled-in default. Create one with
// NewVRFConfig, call BindFlags to layer CLI flags, then read the exported
// fields.
type VRFConfig struct {
	v      *viper.Viper
	prefix string

	// Resolved fields.
	MetricsPort         int
	HealthPort          int
	TeardownGracePeriod time.Duration
	SweepInterval       time.Duration
	// NodeName is this node's name, as Worker, the proxy's VPCAttachments and
	// the node's BGPRouter record it. Resolved from EnvVRFNodeName, falling
	// back to the same downward-API variable the CNI config uses. Required.
	NodeName string
	// Namespace is where this sidecar reads the node's BGPRouter. Defaults to
	// DefaultNamespace, matching every other binary here.
	Namespace string
	// PodNamespace is the proxy pod's namespace, where its VPCAttachments
	// are. Required.
	PodNamespace string
	// AttachmentSelector is the label selector of the proxy's own
	// VPCAttachments, one per VPC and node it serves. NSO creates them; the
	// replacement of a proxy pod keeps the same attachments, which is what
	// serializes the replacement in Worker. Required.
	AttachmentSelector string
	// WorkerSocket is Galactic Worker's unix socket, mounted from the host.
	WorkerSocket string
	// WorkerTokenFile is the pod's projected token for Worker.
	WorkerTokenFile string
	// APISocket is an absolute path to a unix socket served by a per-node
	// proxy that forwards bytes to the Kubernetes API server. When set, every
	// API connection is dialed through it while the rest of the client config
	// (host, CA, TLS server name, ServiceAccount token) stays as resolved, so
	// the sidecar keeps its own identity and verifies the API server's
	// certificate end to end. This lets the pod it shares drop network access
	// to the API server. "" keeps the default in-cluster transport.
	APISocket string
	// ReadyWithoutAPI reports a sidecar that started while the Kubernetes API
	// was unreachable as ready, so the proxy serves traffic that needs no VPC
	// route while VPC backends fail. When false, the pod takes no traffic until
	// its routes are in place.
	ReadyWithoutAPI bool
	// InPodEncapsulation selects the in-pod SRv6 datapath: the sidecar
	// watches EndpointSlices, encapsulates traffic to a backend on another
	// node inside the pod, and routes only Local backends over Worker's
	// routed link. When false, the sidecar creates each VPC's pod VRF itself
	// and routes all of its traffic over the routed link into the host VRF.
	InPodEncapsulation bool
}

// NewVRFConfig creates a config resolver reading the GALACTIC_VRF environment
// prefix. Exported fields are populated from the environment and defaults; call
// BindFlags to layer CLI overrides.
func NewVRFConfig() *VRFConfig {
	v := viper.New()
	v.SetEnvPrefix("GALACTIC_VRF")
	v.AutomaticEnv()

	v.SetDefault(keyMetricsPort, DefaultVRFMetricsPort)
	v.SetDefault("health_port", DefaultVRFHealthPort)
	v.SetDefault("teardown_grace_period", DefaultVRFTeardownGracePeriod.String())
	v.SetDefault("sweep_interval", DefaultVRFSweepInterval.String())
	v.SetDefault("namespace", DefaultNamespace)
	v.SetDefault(keyWorkerSocket, workerv1alpha1.DefaultSocketPath)
	v.SetDefault(keyWorkerTokenFile, DefaultVRFWorkerTokenFile)
	v.SetDefault(keyVRFInPodEncapsulation, DefaultVRFInPodEncapsulation)

	cfg := &VRFConfig{
		v:      v,
		prefix: "GALACTIC_VRF",
	}
	cfg.readFields()
	return cfg
}

// BindFlags binds Cobra/pflag flags to the config resolver and re-reads the
// exported fields. Each flag is bound to a Viper key using the key argument.
func (c *VRFConfig) BindFlags(flags *pflag.FlagSet) {
	bindings := []struct {
		flag string
		key  string
	}{
		{flagMetricsPort, keyMetricsPort},
		{"health-port", "health_port"},
		{"teardown-grace-period", "teardown_grace_period"},
		{"sweep-interval", "sweep_interval"},
		{"node-name", "node_name"},
		{"namespace", "namespace"},
		{"pod-namespace", "pod_namespace"},
		{"attachment-selector", "attachment_selector"},
		{flagWorkerSocket, keyWorkerSocket},
		{flagWorkerTokenFile, keyWorkerTokenFile},
		{"api-socket", "api_socket"},
		{"ready-without-api", "ready_without_api"},
		{FlagVRFInPodEncapsulation, keyVRFInPodEncapsulation},
	}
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
func (c *VRFConfig) readFields() {
	c.MetricsPort = c.v.GetInt(keyMetricsPort)
	c.HealthPort = c.v.GetInt("health_port")
	c.TeardownGracePeriod = c.v.GetDuration("teardown_grace_period")
	c.SweepInterval = c.v.GetDuration("sweep_interval")
	c.Namespace = c.v.GetString("namespace")
	c.PodNamespace = c.v.GetString("pod_namespace")
	c.AttachmentSelector = c.v.GetString("attachment_selector")
	c.WorkerSocket = c.v.GetString(keyWorkerSocket)
	c.WorkerTokenFile = c.v.GetString(keyWorkerTokenFile)
	c.InPodEncapsulation = c.v.GetBool(keyVRFInPodEncapsulation)

	c.NodeName = c.v.GetString("node_name")
	if c.NodeName == "" {
		// The same downward-API fallback the CNI config uses. A plain Getenv
		// rather than viper, since this variable carries no prefix for the
		// automatic binding to match.
		c.NodeName = os.Getenv(EnvNodeNameLegacy)
	}
	c.APISocket = c.v.GetString("api_socket")
	c.ReadyWithoutAPI = c.v.GetBool("ready_without_api")
}

// Validate checks that the resolved configuration is usable.
func (c *VRFConfig) Validate() error {
	if c.MetricsPort < 1 || c.MetricsPort > 65535 {
		return errors.New(errMetricsPortRange)
	}
	if c.HealthPort < 1 || c.HealthPort > 65535 || c.HealthPort == c.MetricsPort {
		return errors.New("health port must be in 1-65535 and differ from the metrics port")
	}
	if c.TeardownGracePeriod <= 0 {
		return errors.New("teardown grace period must be positive")
	}
	if c.SweepInterval <= 0 {
		return errors.New("sweep interval must be positive")
	}
	if c.SweepInterval > c.TeardownGracePeriod {
		return errors.New("sweep interval must not be greater than the teardown grace period")
	}
	if c.NodeName == "" {
		return fmt.Errorf("node name is required (%s)", EnvVRFNodeName)
	}
	if c.PodNamespace == "" {
		return fmt.Errorf("pod namespace is required (%s)", EnvVRFPodNamespace)
	}
	if c.AttachmentSelector == "" {
		return fmt.Errorf("attachment selector is required (%s)", EnvVRFAttachmentSelector)
	}
	sel, err := labels.Parse(c.AttachmentSelector)
	if err != nil {
		return fmt.Errorf("attachment selector %q: %w", c.AttachmentSelector, err)
	}
	if sel.Empty() {
		return fmt.Errorf("attachment selector %q selects every VPCAttachment", c.AttachmentSelector)
	}
	if c.WorkerSocket == "" {
		return errors.New("worker socket must not be empty")
	}
	// Only the path's form is checked. The socket need not exist yet: the
	// node proxy may start after this container, and client-go retries.
	if c.APISocket != "" && !filepath.IsAbs(c.APISocket) {
		return fmt.Errorf("API socket %q must be an absolute path", c.APISocket)
	}
	return nil
}
