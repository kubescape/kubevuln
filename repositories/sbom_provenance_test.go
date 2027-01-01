package repositories

import (
	"context"
	"strings"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestImportedSBOMStoragePreservesProducerAndRequiresPolicyCheck(t *testing.T) {
	s := NewFakeAPIServerStorage("kubescape")
	ctx := context.Background()
	b := domain.SBOM{Name: "image", SBOMCreatorName: "syft", SBOMCreatorVersion: "1.32.0", Content: &v1beta1.SyftDocument{}, Status: helpersv1.Completed, Annotations: map[string]string{domain.SBOMImportSource: "oci-attestation-v1", domain.SBOMImportPolicy: "old", "user.annotation": "keep"}}
	require.NoError(t, s.StoreSBOM(ctx, b, false))
	got, err := s.GetSBOM(ctx, "image", "1.32.0")
	require.ErrorIs(t, err, domain.ErrOutdatedSBOM)
	require.True(t, got.Imported())
	require.Equal(t, "syft", got.SBOMCreatorName)
	require.Equal(t, "1.32.0", got.SBOMCreatorVersion)
	b.Annotations = map[string]string{}
	b.SBOMCreatorVersion = "1.42.0"
	require.NoError(t, s.StoreSBOM(ctx, b, false))
	got, err = s.GetSBOM(ctx, "image", "1.42.0")
	require.NoError(t, err)
	require.False(t, got.Imported())
	require.Equal(t, "keep", got.Annotations["user.annotation"])
}

func TestImportedCVEDoesNotBypassTrustRevalidation(t *testing.T) {
	s := NewFakeAPIServerStorage("kubescape")
	ctx := context.Background()
	c := domain.CVEManifest{Name: "image", Content: &v1beta1.GrypeDocument{}, Annotations: map[string]string{domain.SBOMImportSource: "oci-attestation-v1"}}
	require.NoError(t, s.StoreCVE(ctx, c, false))
	got, err := s.GetCVE(ctx, "image", "", "", "")
	require.NoError(t, err)
	require.Nil(t, got.Content)
	c.Annotations = map[string]string{}
	require.NoError(t, s.StoreCVE(ctx, c, false))
	got, err = s.GetCVE(ctx, "image", "", "", "")
	require.NoError(t, err)
	require.NotNil(t, got.Content)
	require.Empty(t, got.Annotations[domain.SBOMImportSource])
}

func TestAPKOwnershipFollowsInventory(t *testing.T) {
	ctx := t.Context()
	store := NewFakeAPIServerStorage("kubescape")
	scan := domain.SBOM{Name: "example", Status: helpersv1.Learning, Content: &v1beta1.SyftDocument{}}
	save := func(scan domain.SBOM, expected string) {
		t.Helper()
		require.NoError(t, store.StoreSBOM(ctx, scan, false))
		got, err := store.StorageClient.SBOMSyfts("kubescape").Get(ctx, scan.Name, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, expected, got.Annotations[domain.APKOwnershipAnnotation])
	}
	save(scan, "")
	scan.Annotations = map[string]string{domain.APKOwnershipAnnotation: domain.APKOwnershipSizeChecked}
	status := scan
	status.Content = nil
	status.Status = helpersv1.TooLarge
	save(status, "")
	require.Equal(t, domain.APKOwnershipSizeChecked, scan.Annotations[domain.APKOwnershipAnnotation])
	save(scan, domain.APKOwnershipSizeChecked)
	status.Annotations = nil
	save(status, domain.APKOwnershipSizeChecked)
	scan.Annotations = nil
	save(scan, "")
}

func TestAPKOwnershipRefreshInvalidatesCachedReport(t *testing.T) {
	ctx := t.Context()
	store := NewFakeAPIServerStorage("kubescape")
	inventory := domain.SBOM{Name: "image", Content: &v1beta1.SyftDocument{}}
	report := domain.CVEManifest{Name: "image", Content: &v1beta1.GrypeDocument{}, Annotations: map[string]string{domain.APKOwnershipAnnotation: domain.APKOwnershipUnknown}}
	check := func(hit bool) {
		t.Helper()
		got, err := store.GetCVE(ctx, "image", "", "", "")
		require.NoError(t, err)
		require.Equal(t, hit, got.Content != nil)
	}
	require.NoError(t, store.StoreSBOM(ctx, inventory, false))
	require.NoError(t, store.StoreCVE(ctx, report, false))
	check(true)
	inventory.Annotations = map[string]string{domain.APKOwnershipAnnotation: domain.APKOwnershipSizeChecked}
	require.NoError(t, store.StoreSBOM(ctx, inventory, false))
	check(false)
	report.Annotations = inventory.Annotations
	require.NoError(t, store.StoreCVE(ctx, report, false))
	check(true)
	inventory.Annotations = nil
	require.NoError(t, store.StoreSBOM(ctx, inventory, false))
	check(false)
}

func TestAPKOwnershipClearedByPreviousWriter(t *testing.T) {
	// Older writers replace inventory provenance but preserve other annotations.
	annotations := map[string]string{domain.APKOwnershipAnnotation: domain.APKOwnershipSizeChecked}
	for key := range annotations {
		if strings.HasPrefix(key, "kubescape.io/sbom-import-") {
			delete(annotations, key)
		}
	}
	require.NotContains(t, annotations, domain.APKOwnershipAnnotation)
}
