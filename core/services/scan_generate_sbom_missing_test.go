package services

import (
	"context"
	"testing"

	"github.com/kubescape/kubevuln/adapters"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/repositories"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With SBOM generation left to the node agent, GenerateSBOM has nothing to generate. When
// storage holds no SBOM for the image it must fail like ScanCVE does instead of reporting
// a job that produced nothing as succeeded.
func TestScanService_GenerateSBOM_FailsWithoutStoredSBOMWhenGenerationIsOff(t *testing.T) {
	sbomAdapter := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	storage := repositories.NewMemoryStorage(false, false)
	s := NewScanService(sbomAdapter, storage, adapters.NewMockCVEAdapter(), storage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), true, false, false, false, false)

	workload := domain.ScanCommand{
		ImageSlug: "imageSlug",
		ImageHash: "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
	}
	ctx, _ := s.ValidateGenerateSBOM(context.TODO(), workload)
	err := s.GenerateSBOM(ctx)

	var scanErr *domain.ScanError
	require.ErrorAs(t, err, &scanErr)
	assert.ErrorIs(t, scanErr.Err, domain.ErrMissingSBOM)
	assert.Equal(t, 0, sbomAdapter.calls, "nothing is generated when generation is off")
}
