package endpoints

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// secondNamespace and secondProvider are a second MASQUE stack's, as
// tests/manifests/masque/second-stack renders it.
const (
	secondNamespace = "masque-b-system"
	secondProvider  = "masque-b"
	// endpointWriter is the ClusterRole and binding that let every
	// identity write every endpoint.
	endpointWriter = "endpoint-writer"
	verbUpdate     = "update"
)

// stack is one MASQUE stack: its namespace, its provider and one endpoint of
// that provider in the namespace.
type stack struct {
	namespace, provider string
	endpoint            *galacticv1alpha1.MASQUEEndpoint
}

// TestEndpointPoliciesPerStack runs config/masque's endpoint admission
// policies with two stacks, the default one in masque-system and a second
// one in masque-b-system. RBAC lets both stacks' identities write every
// endpoint, so every refusal below is the policies'. Each stack's provider
// and authority may make the writes the default stack makes, for their own
// endpoints only, and neither may write the other stack's endpoints.
func TestEndpointPoliciesPerStack(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set")
	}
	root := filepath.Join("..", "..", "..", "..")
	environment := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join(root, "config", "crd")},
		ErrorIfCRDPathMissing: true}
	config, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := galacticv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	admin, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	applyEndpointPolicies(t, ctx, admin, root)

	stacks := []stack{
		{namespace: testNamespace, provider: testProvider},
		{namespace: secondNamespace, provider: secondProvider},
	}
	subjects := make([]rbacv1.Subject, 0, 2*len(stacks))
	for i := range stacks {
		s := &stacks[i]
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: s.namespace}}); err != nil {
			t.Fatal(err)
		}
		endpoint, _ := testEndpoint(t, "endpoint-"+s.provider, time.Now().Add(time.Hour))
		endpoint.UID = ""
		endpoint.Namespace = s.namespace
		endpoint.Spec.Provider = s.provider
		if err := admin.Create(ctx, endpoint); err != nil {
			t.Fatal(err)
		}
		s.endpoint = endpoint
		for _, name := range []string{"masque-provider", "masque-authority"} {
			subjects = append(subjects, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: s.namespace, Name: name})
		}
	}
	// RBAC lets every identity write every endpoint, so only the policies
	// stand between a stack and the other stack's endpoints.
	if err := admin.Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: endpointWriter},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{galacticv1alpha1.GroupVersion.Group},
			Resources: []string{"masqueendpoints", "masqueendpoints/status"},
			Verbs:     []string{"get", verbList, verbUpdate, "patch"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: endpointWriter},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: endpointWriter},
		Subjects: subjects}); err != nil {
		t.Fatal(err)
	}

	for i, own := range stacks {
		other := stacks[1-i]
		t.Run(own.namespace, func(t *testing.T) {
			pod := "pod-" + own.namespace
			provider := impersonate(t, config, scheme, "system:serviceaccount:"+own.namespace+":masque-provider", pod)
			authority := impersonate(t, config, scheme, "system:serviceaccount:"+own.namespace+":masque-authority", "")
			acknowledge := func(endpoint *galacticv1alpha1.MASQUEEndpoint, instance string) error {
				var current galacticv1alpha1.MASQUEEndpoint
				if err := admin.Get(ctx, client.ObjectKeyFromObject(endpoint), &current); err != nil {
					return err
				}
				current.Status.Instances = []galacticv1alpha1.MASQUEEndpointInstanceStatus{{
					InstanceName: instance, ObservedRevision: 1, AppliedRevision: 1, State: stateDisabled,
					ForwardingStopped: true, LastHeartbeatTime: metav1.Now()}}
				return provider.Status().Update(ctx, &current, client.DryRunAll)
			}
			patch := func(endpoint *galacticv1alpha1.MASQUEEndpoint, change func(*galacticv1alpha1.MASQUEEndpoint)) error {
				var current galacticv1alpha1.MASQUEEndpoint
				if err := admin.Get(ctx, client.ObjectKeyFromObject(endpoint), &current); err != nil {
					return err
				}
				base := client.MergeFrom(current.DeepCopy())
				change(&current)
				return authority.Patch(ctx, &current, base, client.DryRunAll)
			}
			fence := func(e *galacticv1alpha1.MASQUEEndpoint) {
				e.Annotations = map[string]string{FenceAnnotation: "7"}
			}

			// Wait for the policies, then check that each refuses the other
			// stack's endpoint.
			refusedBy(t, "the provider's acknowledgment on the other stack's endpoint",
				"a provider may acknowledge only endpoints in its own namespace",
				func() error { return acknowledge(other.endpoint, "ei-"+pod) })
			refusedBy(t, "the authority's fence annotation on the other stack's endpoint",
				"the authority may patch only endpoints in its own namespace",
				func() error { return patch(other.endpoint, fence) })

			if err := acknowledge(own.endpoint, "ei-"+pod); err != nil {
				t.Errorf("the provider's own acknowledgment was refused: %v", err)
			}
			if err := patch(own.endpoint, fence); err != nil {
				t.Errorf("the authority's fence annotation was refused: %v", err)
			}
			refusedBy(t, "another pod's acknowledgment", "a provider may acknowledge only its own instance",
				func() error { return acknowledge(own.endpoint, "ei-pod-other") })
			refusedBy(t, "the authority's label change", "the authority may not change an endpoint's labels",
				func() error {
					return patch(own.endpoint, func(e *galacticv1alpha1.MASQUEEndpoint) {
						e.Labels = map[string]string{otherName: "x"}
					})
				})
			refusedBy(t, "the authority's spec change", "the authority may not change an endpoint's spec",
				func() error {
					return patch(own.endpoint, func(e *galacticv1alpha1.MASQUEEndpoint) { e.Spec.Revision++ })
				})
		})
	}
}

// applyEndpointPolicies creates config/masque's admission policies and
// their bindings.
func applyEndpointPolicies(t *testing.T, ctx context.Context, admin client.Client, root string) {
	t.Helper()
	rendered, err := exec.CommandContext(ctx, "kubectl", "kustomize", filepath.Join(root, "config", "masque")).Output()
	if err != nil {
		t.Fatal(err)
	}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	for {
		var object unstructured.Unstructured
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		switch object.GetKind() {
		case "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding":
			if err := admin.Create(ctx, &object); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// impersonate returns a client that authenticates as user, with a pod-bound
// token's pod UID when pod is set.
func impersonate(t *testing.T, config *rest.Config, scheme *runtime.Scheme, user, pod string) client.Client {
	t.Helper()
	impersonated := rest.CopyConfig(config)
	impersonated.Impersonate = rest.ImpersonationConfig{UserName: user,
		Groups: []string{"system:authenticated", "system:serviceaccounts"}}
	if pod != "" {
		impersonated.Impersonate.Extra = map[string][]string{"authentication.kubernetes.io/pod-uid": {pod}}
	}
	c, err := client.New(impersonated, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// refusedBy waits up to 10 s, while RBAC and the policies load, for write
// to be refused with message.
func refusedBy(t *testing.T, what, message string, write func() error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := write()
		if err != nil && strings.Contains(err.Error(), message) {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%s: want the refusal %q, got %v", what, message, err)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}
