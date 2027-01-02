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

	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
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

const (
	firstTLS  = "first-tls"
	verbList  = "list"
	verbWatch = "watch"
	otherName = "other"
)

func TestEndpointSchemaAndPodAcknowledgments(t *testing.T) {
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
	for _, name := range []string{testNamespace, certificateNamespace} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil {
			t.Fatal(err)
		}
	}
	endpoint, _ := testEndpoint(t, "registered", time.Now().Add(time.Hour))
	endpoint.UID = ""
	if err := admin.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*galacticv1alpha1.MASQUEEndpoint){
		func(endpoint *galacticv1alpha1.MASQUEEndpoint) {
			endpoint.Spec.Hostname = "other.example.com"
			endpoint.Spec.Revision++
		},
		func(endpoint *galacticv1alpha1.MASQUEEndpoint) { endpoint.Spec.Enabled = false },
		func(endpoint *galacticv1alpha1.MASQUEEndpoint) { endpoint.Spec.Revision = 0 },
		func(endpoint *galacticv1alpha1.MASQUEEndpoint) {
			endpoint.Spec.CertificateRef.Revision = "bad"
			endpoint.Spec.Revision++
		},
	} {
		changed := endpoint.DeepCopy()
		mutate(changed)
		if err := admin.Update(ctx, changed); err == nil {
			t.Fatal("invalid schema update accepted")
		}
	}
	endpoint.Spec.Revision++
	endpoint.Spec.Enabled = false
	if err := admin.Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	checkEndpointAccess(t, ctx, admin, root)
	providerConfig := rest.CopyConfig(config)
	providerConfig.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:masque-system:masque-provider",
		Extra: map[string][]string{"authentication.kubernetes.io/pod-uid": {"pod-a"}}}
	provider, err := client.New(providerConfig, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	endpoint.Status.Instances = []galacticv1alpha1.MASQUEEndpointInstanceStatus{{
		InstanceName:     "ei-pod-a",
		ObservedRevision: 2, AppliedRevision: 2, State: stateDisabled,
		ForwardingStopped: true, LastHeartbeatTime: metav1.Now()}}
	deadline := time.After(10 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		probe := endpoint.DeepCopy()
		probe.Status.Instances[0].InstanceName = "ei-pod-b"
		err = provider.Status().Update(ctx, probe, client.DryRunAll)
		if err != nil && strings.Contains(err.Error(), "a provider may acknowledge only its own instance") {
			break
		}
		select {
		case <-deadline:
			t.Fatal(err)
		case <-ticker.C:
		}
	}
	if err := provider.Status().Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	checkAuthorityMayOnlyAnnotate(t, ctx, config, scheme, endpoint)
	for _, mutate := range []func(*galacticv1alpha1.MASQUEEndpoint){
		func(endpoint *galacticv1alpha1.MASQUEEndpoint) {
			endpoint.Status.Instances[0].InstanceName = "ei-pod-b"
		},
	} {
		changed := endpoint.DeepCopy()
		mutate(changed)
		if err := provider.Status().Update(ctx, changed); err == nil {
			t.Fatal("cross-pod status forgery accepted")
		}
	}
}

// certificateNamespace is where the access overlay puts the certificates.
const certificateNamespace = "masque-certificates"

func checkEndpointAccess(t *testing.T, ctx context.Context, admin client.Client, root string) {
	t.Helper()
	manifest := filepath.Join(root, "tests/manifests/masque/endpoint-access")
	rendered, err := exec.CommandContext(ctx, "kubectl", "kustomize", manifest).Output()
	if err != nil {
		t.Fatal(err)
	}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	for {
		var object unstructured.Unstructured
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		switch object.GetKind() {
		case "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding",
			"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding":
		default:
			continue
		}
		if err := admin.Create(ctx, &object); err != nil {
			t.Fatal(err)
		}
	}
	checkIn := func(namespace, identity, verb, resource, name string, allowed bool) {
		t.Helper()
		review := authv1.SubjectAccessReview{Spec: authv1.SubjectAccessReviewSpec{
			User: "system:serviceaccount:masque-system:" + identity,
			ResourceAttributes: &authv1.ResourceAttributes{
				Namespace: namespace, Verb: verb, Resource: resource, Name: name,
			},
		}}
		if err := admin.Create(ctx, &review); err != nil {
			t.Fatal(err)
		}
		if review.Status.Allowed != allowed {
			t.Errorf("%s %s %s/%s in %s: allowed=%v, want %v", identity, verb, resource, name, namespace,
				review.Status.Allowed, allowed)
		}
	}
	check := func(identity, verb, resource, name string, allowed bool) {
		t.Helper()
		checkIn(testNamespace, identity, verb, resource, name, allowed)
	}
	// The provider reads no Secret in the endpoints' namespace, which holds
	// the grant records and the authority's key, and only the named ones in
	// the namespace the certificates have to themselves.
	for _, name := range []string{
		firstTLS, "other-provider-tls", "masque-authority-tls", "masque-authority-root", "grant-record",
	} {
		check("masque-provider", "get", "secrets", name, false)
		checkIn(certificateNamespace, "masque-provider", "get", "secrets", name, name == firstTLS)
	}
	// The provider watches each Secret its endpoints name by name, with a
	// metadata.name field selector, which RBAC authorizes against the same
	// names it grants get on. It may list or watch neither collection, and
	// reads no Secret in the endpoints' namespace.
	for _, name := range []string{firstTLS, "other-provider-tls", "masque-authority-tls", "grant-record"} {
		for _, verb := range []string{verbList, verbWatch} {
			check("masque-provider", verb, "secrets", name, false)
			checkIn(certificateNamespace, "masque-provider", verb, "secrets", name, name == firstTLS)
		}
	}
	for _, resource := range []string{"secrets", "configmaps"} {
		for _, verb := range []string{verbList, verbWatch} {
			check("masque-provider", verb, resource, "", false)
		}
	}
	for _, verb := range []string{verbList, verbWatch} {
		check("masque-provider", verb, "configmaps", FenceName("first.connect.example"), false)
	}
	for _, name := range []string{FenceName("first.connect.example"), FenceName("other.connect.example"), "ledger"} {
		check("masque-provider", "get", "configmaps", name, name == FenceName("first.connect.example"))
		for _, verb := range []string{"create", "update", "patch", "delete"} {
			check("masque-provider", verb, "configmaps", name, false)
		}
		for _, verb := range []string{"get", "create", "update"} {
			check("masque-authority", verb, "configmaps", name, true)
		}
	}
}

// checkAuthorityMayOnlyAnnotate patches an endpoint as the grant authority:
// RBAC lets it patch, and the admission policy lets it change the fence
// revision annotation and nothing else.
func checkAuthorityMayOnlyAnnotate(t *testing.T, ctx context.Context, config *rest.Config, scheme *runtime.Scheme,
	endpoint *galacticv1alpha1.MASQUEEndpoint) {
	t.Helper()
	authorityConfig := rest.CopyConfig(config)
	authorityConfig.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:masque-system:masque-authority"}
	authority, err := client.New(authorityConfig, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	patch := func(change func(*galacticv1alpha1.MASQUEEndpoint)) error {
		var current galacticv1alpha1.MASQUEEndpoint
		if err := authority.Get(ctx, client.ObjectKeyFromObject(endpoint), &current); err != nil {
			return err
		}
		base := client.MergeFrom(current.DeepCopy())
		change(&current)
		return authority.Patch(ctx, &current, base, client.DryRunAll)
	}
	// The policy applies once the API server has loaded it.
	deadline := time.After(10 * time.Second)
	for {
		err := patch(func(e *galacticv1alpha1.MASQUEEndpoint) { e.Spec.Revision++ })
		if err != nil && strings.Contains(err.Error(), "the authority may not change an endpoint's spec") {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("the authority's spec patch was not refused by the policy: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := patch(func(e *galacticv1alpha1.MASQUEEndpoint) {
		e.Annotations = map[string]string{FenceAnnotation: "7"}
	}); err != nil {
		t.Fatalf("the authority could not set the fence annotation: %v", err)
	}
	for name, change := range map[string]func(*galacticv1alpha1.MASQUEEndpoint){
		"another annotation": func(e *galacticv1alpha1.MASQUEEndpoint) { e.Annotations = map[string]string{otherName: "x"} },
		"a label":            func(e *galacticv1alpha1.MASQUEEndpoint) { e.Labels = map[string]string{otherName: "x"} },
		"a finalizer":        func(e *galacticv1alpha1.MASQUEEndpoint) { e.Finalizers = []string{"example.com/hold"} },
		"the certificate": func(e *galacticv1alpha1.MASQUEEndpoint) {
			e.Spec.Revision++
			e.Spec.CertificateRef.Name = otherName
		},
		"the hostname": func(e *galacticv1alpha1.MASQUEEndpoint) {
			e.Spec.Revision++
			e.Spec.Hostname = "hijacked.connect.example"
		},
		"the fence annotation and the hostname": func(e *galacticv1alpha1.MASQUEEndpoint) {
			e.Annotations = map[string]string{FenceAnnotation: "8"}
			e.Spec.Revision++
			e.Spec.Hostname = "hijacked.connect.example"
		},
	} {
		// The refusal must be the policy's: RBAC lets the authority patch,
		// so any other error means the policy was not what stopped it.
		// The fence annotation stays allowed in the combined case only if
		// the spec change is the sole reason for the refusal.
		err := patch(change)
		if err == nil {
			t.Errorf("the authority could change %s", name)
		} else if !strings.Contains(name, "hostname") && !strings.Contains(err.Error(), "masque-endpoint-fence") {
			// The CRD makes the hostname immutable as well, so a hostname
			// change is refused twice over.
			t.Errorf("the authority's change of %s was refused, but not by the policy: %v", name, err)
		}
	}
}
