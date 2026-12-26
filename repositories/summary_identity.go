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
	"k8s.io/client-go/util/retry"
)

// A hyphen in either component can make two short names indistinguishable.
// Keep existing reports at their legacy key, but give new ambiguous summaries
// the same unambiguous encoding as long workloads.
func ambiguousSummary(kind, name, container string) bool {
	return kind != "" && kind != "host" && name != "" && container != "" &&
		(strings.Contains(name, "-") || strings.Contains(container, "-"))
}

func legacySummaryName(workload domain.ScanCommand) string {
	kind := strings.ToLower(wlid.GetKindFromWlid(workload.Wlid))
	name := strings.ToLower(wlid.GetNameFromWlid(workload.Wlid))
	container := strings.ToLower(workload.ContainerName)
	if !ambiguousSummary(kind, name, container) || len(validation.IsValidLabelValue(name)) > 0 {
		return ""
	}
	return sanitizeResourceName(fmt.Sprintf(vulnSummaryContNameFormat, kind, name, container))
}

func ownsSummary(workload domain.ScanCommand, summary *v1beta1.VulnerabilityManifestSummary) bool {
	stored := summary.Annotations[helpersv1.WlidMetadataKey]
	return strings.EqualFold(wlid.GetNamespaceFromWlid(stored), wlid.GetNamespaceFromWlid(workload.Wlid)) &&
		strings.EqualFold(wlid.GetKindFromWlid(stored), wlid.GetKindFromWlid(workload.Wlid)) &&
		strings.EqualFold(wlid.GetNameFromWlid(stored), wlid.GetNameFromWlid(workload.Wlid)) &&
		strings.EqualFold(summary.Annotations[helpersv1.ContainerNameMetadataKey], workload.ContainerName)
}

func (a *APIServerStore) writeSummary(ctx context.Context, ns, kind string, manifest *v1beta1.VulnerabilityManifestSummary, opts metav1.GetOptions, merge func(*v1beta1.VulnerabilityManifestSummary) bool, details ...helpers.IDetails) error {
	store := a.StorageClient.VulnerabilityManifestSummaries(ns)
	workload, _ := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	legacy := legacySummaryName(workload)
	if legacy == "" {
		return createOrUpdate(ctx, store, kind, manifest.Name, manifest, opts, merge, details...)
	}

	// Never create an ambiguous legacy key, even after a deletion. Otherwise
	// two scans racing with the previous owner's deletion could successfully
	// create different keys for the same workload. Only update the legacy
	// object if its current resourceVersion still belongs to this owner.
	useAlternate := false
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current, err := store.Get(ctx, legacy, metav1.GetOptions{})
		if errors.IsNotFound(err) || (err == nil && !ownsSummary(workload, current)) {
			useAlternate = true
			return nil
		}
		if err != nil || !merge(current) {
			return err
		}
		_, err = store.Update(ctx, current, metav1.UpdateOptions{})
		if errors.IsNotFound(err) {
			useAlternate = true
			return nil
		}
		return err
	})
	if err != nil || !useAlternate {
		return err
	}

	var collision bool
	err = createOrUpdate(ctx, store, kind, manifest.Name, manifest, opts, func(current *v1beta1.VulnerabilityManifestSummary) bool {
		collision = !ownsSummary(workload, current)
		return !collision && merge(current)
	}, details...)
	if collision {
		return fmt.Errorf("cannot overwrite another owner's workload summary %q", manifest.Name)
	}
	return err
}
