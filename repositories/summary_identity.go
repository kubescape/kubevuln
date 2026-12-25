package repositories

import (
	"context"
	"fmt"
	"strings"

	"github.com/armosec/utils-k8s-go/wlid"
	"github.com/kubescape/go-logger/helpers"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Short workload names and container names can both contain '-'. Preserve
// the legacy key for its first owner. On collision use the same unambiguous
// input as long workloads, with '/' separating the name and container.
func alternateSummaryName(workload domain.ScanCommand) string {
	kind := strings.ToLower(wlid.GetKindFromWlid(workload.Wlid))
	name := strings.ToLower(wlid.GetNameFromWlid(workload.Wlid))
	container := strings.ToLower(workload.ContainerName)
	if kind == "" || kind == "host" || name == "" || container == "" ||
		len(validation.IsValidLabelValue(name)) != 0 ||
		(!strings.Contains(name, "-") && !strings.Contains(container, "-")) {
		return ""
	}
	return sanitizeResourceName(kind + "." + name + "/" + container)
}

func ownsSummary(workload domain.ScanCommand, summary *v1beta1.VulnerabilityManifestSummary) bool {
	stored := summary.Annotations[helpersv1.WlidMetadataKey]
	return strings.EqualFold(wlid.GetNamespaceFromWlid(stored), wlid.GetNamespaceFromWlid(workload.Wlid)) &&
		strings.EqualFold(wlid.GetKindFromWlid(stored), wlid.GetKindFromWlid(workload.Wlid)) &&
		strings.EqualFold(wlid.GetNameFromWlid(stored), wlid.GetNameFromWlid(workload.Wlid)) &&
		strings.EqualFold(summary.Annotations[helpersv1.ContainerNameMetadataKey], workload.ContainerName)
}

// Once a workload has moved, keep using its alternate key even after the
// previous owner disappears. Do not guess if a stored identity is unknown.
func (a *APIServerStore) alternateSummary(ctx context.Context, ns string, workload domain.ScanCommand, name string, opts metav1.GetOptions) (*v1beta1.VulnerabilityManifestSummary, error) {
	summary, err := a.StorageClient.VulnerabilityManifestSummaries(ns).Get(ctx, name, opts)
	if errors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !ownsSummary(workload, summary) {
		return nil, fmt.Errorf("cannot verify ownership of alternate workload summary %q", name)
	}
	return summary, nil
}

func (a *APIServerStore) writeSummary(ctx context.Context, ns, kind string, manifest *v1beta1.VulnerabilityManifestSummary, opts metav1.GetOptions, merge func(*v1beta1.VulnerabilityManifestSummary) bool, details ...helpers.IDetails) error {
	store := a.StorageClient.VulnerabilityManifestSummaries(ns)
	workload, _ := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	alternate := alternateSummaryName(workload)
	if alternate == "" {
		return createOrUpdate(ctx, store, kind, manifest.Name, manifest, opts, merge, details...)
	}
	existing, err := a.alternateSummary(ctx, ns, workload, alternate, metav1.GetOptions{ResourceVersion: resourceVersionMetadata})
	if err != nil {
		return err
	}
	if existing != nil {
		manifest.Name = alternate
	}
	// createOrUpdate invokes merge again after every resourceVersion
	// conflict. The owner may have changed since the previous attempt.
	for {
		collision := false
		err := createOrUpdate(ctx, store, kind, manifest.Name, manifest, opts, func(current *v1beta1.VulnerabilityManifestSummary) bool {
			collision = !ownsSummary(workload, current)
			return !collision && merge(current)
		}, details...)
		if err != nil || !collision {
			return err
		}
		if manifest.Name == alternate {
			return fmt.Errorf("cannot overwrite another owner's workload summary %q", alternate)
		}
		manifest.Name = alternate
	}
}
