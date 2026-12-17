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

// A 429 is retried by the adapters around the registry pull (and by go-containerregistry
// under them). The service must not add a round of its own on top: it pulls once, lets
// the adapter's retries run, then opens the circuit breaker.
func TestScanService_RateLimitedImageIsPulledOnceByTheService(t *testing.T) {
	sbomAdapter := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, true)}
	storage := repositories.NewMemoryStorage(false, false)
	s := NewScanService(sbomAdapter, storage, adapters.NewMockCVEAdapter(), storage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)

	workload := domain.ScanCommand{
		ImageSlug: "imageSlug",
		ImageHash: "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
	}
	ctx, _ := s.ValidateGenerateSBOM(context.TODO(), workload)
	err := s.GenerateSBOM(ctx)

	var scanErr *domain.ScanError
	require.ErrorAs(t, err, &scanErr)
	assert.Equal(t, ReasonRateLimitExceeded, scanErr.Reason)
	assert.Equal(t, 1, sbomAdapter.calls, "the service must not retry a 429 on top of the adapter")
	_, open := s.tooManyRequests.Get(rateLimitCacheKey(workload))
	assert.True(t, open, "the circuit breaker opens after the adapter gives up")
}
