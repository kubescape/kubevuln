package services

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	stereoimage "github.com/anchore/stereoscope/pkg/image"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/scanfailure"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/kubescape/k8s-interface/instanceidhandler"
	instanceidhandlerv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/names"
	"github.com/kubescape/kubevuln/adapters"
	v1 "github.com/kubescape/kubevuln/adapters/v1"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/core/ports"
	"github.com/kubescape/kubevuln/internal/metrics"
	"github.com/kubescape/kubevuln/internal/safefetch"
	"github.com/kubescape/kubevuln/internal/testfixture"
	"github.com/kubescape/kubevuln/internal/tools"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	"github.com/kubescape/kubevuln/internal/vexsource"
	sev1beta1 "github.com/kubescape/kubevuln/pkg/securityexception/v1beta1"
	"github.com/kubescape/kubevuln/repositories"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	fakespdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1/fake"
	"github.com/kubescape/storage/pkg/registry/file/dynamicpathdetector"
	"github.com/moby/moby/api/types/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"
)

func TestScanService_GenerateSBOM(t *testing.T) {
	tests := []struct {
		createSBOMError bool
		name            string
		sbom            domain.SBOM
		storage         bool
		getError        bool
		storeError      bool
		timeout         bool
		toomanyrequests bool
		workload        bool
		wantErr         bool
		// wantReason, when non-empty, asserts the error GenerateSBOM returns is a
		// *domain.ScanError carrying this scanfailure.Reason* value (see #540).
		wantReason string
	}{
		{
			name:     "phase 1, no workload",
			workload: false,
			wantErr:  true,
		},
		{
			name:     "phase 1",
			workload: true,
			wantErr:  false,
		},
		{
			name:            "phase 1, createSBOM error",
			createSBOMError: true,
			workload:        true,
			wantErr:         true,
			wantReason:      scanfailure.ReasonSBOMGenerationFailed,
		},
		{
			name:       "phase 1, timeout",
			timeout:    true,
			workload:   true,
			wantErr:    true,
			wantReason: scanfailure.ReasonSBOMIncomplete,
		},
		{
			name:            "phase 1, too many requests",
			toomanyrequests: true,
			workload:        true,
			wantErr:         true,
			wantReason:      ReasonRateLimitExceeded,
		},
		{
			name:     "phase 2, get SBOM failed",
			storage:  true,
			getError: true,
			workload: true,
			wantErr:  false,
		},
		{
			name:       "phase 2, store SBOM failed",
			storage:    true,
			storeError: true,
			workload:   true,
			wantErr:    true,
			wantReason: scanfailure.ReasonSBOMStorageFailed,
		},
		{
			name:     "phase 2, create and store SBOM",
			storage:  true,
			workload: true,
			wantErr:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbomAdapter := adapters.NewMockSBOMAdapter(tt.createSBOMError, tt.timeout, tt.toomanyrequests)
			storage := repositories.NewMemoryStorage(tt.getError, tt.storeError)
			s := NewScanService(sbomAdapter, storage, adapters.NewMockCVEAdapter(), storage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), tt.storage, false, true, false, false)
			ctx := context.TODO()

			workload := domain.ScanCommand{
				ImageSlug: "imageSlug",
				ImageHash: "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
			}
			workload.CredentialsList = []registry.AuthConfig{
				{
					Username: "test",
					Password: "test",
				},
				{
					RegistryToken: "test",
				},
				{
					Auth: "test",
				},
			}
			workload.Args = map[string]interface{}{
				domain.AttributeUseHTTP:       false,
				domain.AttributeSkipTLSVerify: false,
			}
			if tt.workload {
				ctx, _ = s.ValidateGenerateSBOM(ctx, workload)
			}
			err := s.GenerateSBOM(ctx)
			if (err != nil) != tt.wantErr {
				t.Errorf("GenerateSBOM() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.toomanyrequests {
				_, err := s.ValidateGenerateSBOM(ctx, workload)
				assert.Equal(t, domain.ErrTooManyRequests, err)
			}
			if tt.wantReason != "" {
				var scanErr *domain.ScanError
				require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
				assert.Equal(t, tt.wantReason, scanErr.Reason)
			}
			if tt.timeout {
				// a timed-out/too-large SBOM must be surfaced as a failure (see #540), not
				// silently stored and reported as success like every other scan flow already does
				assert.ErrorIs(t, err, domain.ErrIncompleteSBOM)
			}
		})
	}
}

// perImageSBOMCreator names each SBOM after the slug it was asked for, and holds every
// caller inside CreateSBOM until all of them have arrived, so the callers provably contend
// rather than finishing one after another.
type perImageSBOMCreator struct {
	calls   int32
	arrived int32
	total   int32
	all     chan struct{}
}

func (c *perImageSBOMCreator) CreateSBOM(_ context.Context, name, _, _ string, _ domain.RegistryOptions) (domain.SBOM, error) {
	atomic.AddInt32(&c.calls, 1)
	if atomic.AddInt32(&c.arrived, 1) == c.total {
		close(c.all)
	}
	// Bounded, because the point of the test is that both callers get here. If they are
	// merged onto one key only one ever does, and an unbounded wait would hang instead of
	// failing on the assertion below.
	select {
	case <-c.all:
	case <-time.After(2 * time.Second):
	}
	return domain.SBOM{Name: name, SBOMCreatorVersion: c.Version(), Content: &v1beta1.SyftDocument{}}, nil
}

func (c *perImageSBOMCreator) Version() string        { return "Mock SBOM 1.0" }
func (c *perImageSBOMCreator) GetMaxImageSize() int64 { return 0 }
func (c *perImageSBOMCreator) GetMaxSBOMSize() int    { return 0 }
func (c *perImageSBOMCreator) GetMemoryLimit() string { return "" }

// A mutable tag can point at two digests at once, mid-rollout or after a repush. Those are
// different images, stored under different slugs, so they must not be deduplicated into one
// another: the loser would be handed an SBOM for an image it is not scanning, and since the
// CVE manifest takes its name from the SBOM, its findings would be filed under the other
// image's slug.
func TestScanService_getOrCreateSBOM_SameTagDifferentDigestsAreNotShared(t *testing.T) {
	creator := &perImageSBOMCreator{total: 2, all: make(chan struct{})}
	store := repositories.NewMemoryStorage(false, false)
	// storage off: this is about which callers share a key, and MemoryStore's maps are
	// unguarded, so two workers storing at once race the double rather than the code.
	s := NewScanService(creator, store, adapters.NewMockCVEAdapter(), store, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)

	workloads := []domain.ScanCommand{
		{ImageTagNormalized: "repo/app:latest", ImageHash: "sha256:aaaaaaaaaaaa", ImageSlug: "repo-app-latest-aaaaaaaaaaaa"},
		{ImageTagNormalized: "repo/app:latest", ImageHash: "sha256:bbbbbbbbbbbb", ImageSlug: "repo-app-latest-bbbbbbbbbbbb"},
	}

	names := make([]string, len(workloads))
	var wg sync.WaitGroup
	for i := range workloads {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sbom, _, err := s.getOrCreateSBOM(context.TODO(), workloads[i])
			assert.NoError(t, err)
			names[i] = sbom.Name
		}(i)
	}
	wg.Wait()

	for i, w := range workloads {
		assert.Equal(t, w.ImageSlug, names[i], "each workload must get the SBOM for its own image")
	}
	assert.Equal(t, int32(2), atomic.LoadInt32(&creator.calls), "two digests are two images, not one")
}

// sizeCappedSBOMCreator mirrors the TooLarge path in adapters/v1/syft.go, which returns
// before Content is ever assigned: the SBOM carries a status and the annotations getSBOM
// re-checks against the current limits, but no document. NewMockSBOMAdapter cannot stand in
// here, as it always fills Content.
type sizeCappedSBOMCreator struct {
	calls int
	// status is what the adapter settled on, TooLarge or Incomplete. Both come back with no
	// document; only TooLarge carries the limit annotations getSBOM re-checks.
	status string
}

func (c *sizeCappedSBOMCreator) CreateSBOM(_ context.Context, name, _, _ string, _ domain.RegistryOptions) (domain.SBOM, error) {
	c.calls++
	sbom := domain.SBOM{
		Name:               name,
		SBOMCreatorVersion: c.Version(),
		Status:             c.status,
	}
	if c.status == helpersv1.TooLarge {
		sbom.Annotations = map[string]string{
			domain.StatusReasonAnnotationKey: domain.ReasonImageTooLarge,
			domain.MaxImageSizeAnnotationKey: "512",
		}
	}
	return sbom, nil
}

func (c *sizeCappedSBOMCreator) Version() string        { return "Mock SBOM 1.0" }
func (c *sizeCappedSBOMCreator) GetMaxImageSize() int64 { return 512 }
func (c *sizeCappedSBOMCreator) GetMaxSBOMSize() int    { return 0 }
func (c *sizeCappedSBOMCreator) GetMemoryLimit() string { return "" }

func generateSBOMContext(t *testing.T, s *ScanService) context.Context {
	t.Helper()
	ctx, err := s.ValidateGenerateSBOM(context.TODO(), domain.ScanCommand{
		ImageSlug: "imageSlug",
		ImageHash: "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
	})
	require.NoError(t, err)
	return ctx
}

// A TooLarge or Incomplete SBOM has no Content, so gating the store on Content meant the
// verdict was never written and every later scan of that image pulled it again to reach the
// same answer. StoreSBOM persists it as a status-only marker precisely so it can be reused.
func TestScanService_GenerateSBOM_RemembersTooLargeVerdict(t *testing.T) {
	creator := &sizeCappedSBOMCreator{status: helpersv1.TooLarge}
	storage := repositories.NewMemoryStorage(false, false)
	s := NewScanService(creator, storage, adapters.NewMockCVEAdapter(), storage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), true, false, true, false, false)
	ctx := generateSBOMContext(t, s)

	assert.ErrorIs(t, s.GenerateSBOM(ctx), domain.ErrIncompleteSBOM)
	require.Equal(t, 1, storage.SBOMStores(), "the verdict must be persisted")
	require.Equal(t, 1, creator.calls)

	assert.ErrorIs(t, s.GenerateSBOM(ctx), domain.ErrIncompleteSBOM, "still a failure")
	assert.Equal(t, 1, creator.calls, "the stored verdict must be reused, not recomputed")
	assert.Equal(t, 1, storage.SBOMStores(), "and not written again on the way through")
}

// Incomplete is the other status that comes back without a document, but it means the scan
// timed out, and getSBOM has no staleness rule for it. Stored, it would read back as a
// cache hit at the same scanner version forever and no retry would ever happen.
func TestScanService_GenerateSBOM_DoesNotPersistIncompleteVerdict(t *testing.T) {
	creator := &sizeCappedSBOMCreator{status: helpersv1.Incomplete}
	storage := repositories.NewMemoryStorage(false, false)
	s := NewScanService(creator, storage, adapters.NewMockCVEAdapter(), storage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), true, false, true, false, false)
	ctx := generateSBOMContext(t, s)

	assert.ErrorIs(t, s.GenerateSBOM(ctx), domain.ErrIncompleteSBOM)
	assert.Equal(t, 0, storage.SBOMStores(), "a timeout must not be persisted")

	assert.ErrorIs(t, s.GenerateSBOM(ctx), domain.ErrIncompleteSBOM)
	assert.Equal(t, 2, creator.calls, "and must be retried on the next scan")
}

// getOrCreateSBOM stores what it creates, so storing again in the flow wrote the same
// document to the apiserver twice.
func TestScanService_GenerateSBOM_StoresCreatedSBOMOnce(t *testing.T) {
	storage := repositories.NewMemoryStorage(false, false)
	s := NewScanService(adapters.NewMockSBOMAdapter(false, false, false), storage, adapters.NewMockCVEAdapter(), storage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), true, false, true, false, false)
	ctx := generateSBOMContext(t, s)

	require.NoError(t, s.GenerateSBOM(ctx))
	assert.Equal(t, 1, storage.SBOMStores(), "a newly created SBOM must be stored once")

	// the second call is served from storage, and StoreSBOM is a Create that falls back to
	// Get plus a full Update of the spec, so writing it back is not free
	require.NoError(t, s.GenerateSBOM(ctx))
	assert.Equal(t, 1, storage.SBOMStores(), "an SBOM read back from storage must not be stored again")
}

func TestScanService_ScanCP(t *testing.T) {
	tests := []struct {
		createSBOMError bool
		name            string
		slug            string
		emptyWlid       bool
		cveManifest     bool
		sbom            bool
		storage         bool
		getErrorCVE     bool
		getErrorSBOM    bool
		storeErrorCVE   bool
		storeErrorSBOM  bool
		timeout         bool
		toomanyrequests bool
		workload        bool
		wantCvep        bool
		wantEmptyReport bool
		wantErr         bool
		wantReason      string
	}{
		{
			name:    "no workload",
			wantErr: true,
		},
		{
			name:     "no storage",
			workload: true,
		},
		{
			// regression test for #816: ScanCP used to swallow this failure and return nil
			name:            "create SBOM error",
			createSBOMError: true,
			workload:        true,
			wantErr:         true,
			wantReason:      scanfailure.ReasonSBOMGenerationFailed,
		},
		{
			// regression test for #816: ScanCP used to swallow this failure and return nil
			name:            "create SBOM too many requests",
			toomanyrequests: true,
			workload:        true,
			wantErr:         true,
			wantReason:      ReasonRateLimitExceeded,
		},
		{
			name:      "empty wlid",
			emptyWlid: true,
			storage:   true,
			workload:  true,
		},
		{
			name:     "first scan",
			storage:  true,
			workload: true,
		},
		{
			name:        "second scan",
			storage:     true,
			cveManifest: true,
			sbom:        true,
			workload:    true,
		},
		{
			name:         "get SBOM failed",
			getErrorSBOM: true,
			storage:      true,
			workload:     true,
		},
		{
			name:           "store SBOM failed",
			storeErrorSBOM: true,
			storage:        true,
			workload:       true,
		},
		{
			name:        "get CVE failed",
			getErrorCVE: true,
			storage:     true,
			workload:    true,
		},
		{
			name:          "store CVE failed",
			storeErrorCVE: true,
			storage:       true,
			workload:      true,
			wantErr:       true,
			wantReason:    "result_storage_failed",
		},
		{
			// regression test for #816: ScanCP used to swallow this failure and return nil
			name:       "timeout SBOM",
			sbom:       true,
			storage:    true,
			timeout:    true,
			workload:   true,
			wantErr:    true,
			wantReason: scanfailure.ReasonSBOMIncomplete,
		},
		{
			name:     "with SBOMp",
			sbom:     true,
			slug:     "daemonset-kube-proxy-kube-proxy-4e8b-ad45",
			storage:  true,
			workload: true,
			wantCvep: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imageHash := "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
			wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"
			if tt.emptyWlid {
				wlid = ""
			}
			sbomAdapter := adapters.NewMockSBOMAdapter(tt.createSBOMError, tt.timeout, tt.toomanyrequests)
			cveAdapter := adapters.NewMockCVEAdapter()
			storageCP := repositories.NewMemoryStorage(false, false)
			storageSBOM := repositories.NewMemoryStorage(tt.getErrorSBOM, tt.storeErrorSBOM)
			storageCVE := repositories.NewMemoryStorage(tt.getErrorCVE, tt.storeErrorCVE)
			s := NewScanService(sbomAdapter, storageSBOM, cveAdapter, storageCVE, adapters.NewMockPlatform(tt.wantEmptyReport, nil), v1.NewContainerProfileAdapter(storageCP), tt.storage, false, true, false, false)
			ctx := context.TODO()
			s.Ready(ctx)

			workload := domain.ScanCommand{
				Args: map[string]interface{}{
					domain.ArgsName:      "daemonset-kube-proxy",
					domain.ArgsNamespace: "kube-system",
				},
				Wlid: wlid,
			}
			imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
			imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
			if tt.workload {
				var err error
				ctx, err = s.ValidateScanCP(ctx, workload)
				require.NoError(t, err)
			}
			if tt.sbom {
				sbom, err := sbomAdapter.CreateSBOM(ctx, "imageSlug", imageHash, "", domain.RegistryOptions{})
				require.NoError(t, err)
				_ = storageSBOM.StoreSBOM(ctx, sbom, false)
				if tt.cveManifest {
					cve, err := cveAdapter.ScanSBOM(ctx, sbom)
					require.NoError(t, err)
					_ = storageCVE.StoreCVE(ctx, cve, false)
				}
			}
			ap := v1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "daemonset-kube-proxy",
					Namespace: "kube-system",
					Annotations: map[string]string{
						helpersv1.CompletionMetadataKey: helpersv1.Full,
						helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy",
						helpersv1.StatusMetadataKey:     helpersv1.Learning,
						helpersv1.WlidMetadataKey:       wlid,
					},
					Labels: map[string]string{"foo": "bar"},
				},
				Spec: v1beta1.ContainerProfileSpec{
					Execs: []v1beta1.ExecCalls{
						{Path: "/usr/local/bin/kube-proxy"},
					},
					Opens: []v1beta1.OpenCalls{
						{Path: "/etc/kubernetes/kube-proxy.conf"},
					},
					ImageID:  imageID,
					ImageTag: imageTag,
				},
			}
			err := storageCP.StoreContainerProfile(ctx, ap)
			require.NoError(t, err)

			scanCPErr := s.ScanCP(ctx)
			if (scanCPErr != nil) != tt.wantErr {
				t.Errorf("ScanCP() error = %v, wantErr %v", scanCPErr, tt.wantErr)
			}
			if tt.wantReason != "" {
				// regression coverage for #816: a per-container failure inside ScanCP must
				// come back as a classified *domain.ScanError, exactly like the single-image
				// scan flows already do, so the HTTP layer can resolve a bounded reason
				// label instead of collapsing every failure into "unexpected_error".
				var scanErr *domain.ScanError
				require.ErrorAsf(t, scanCPErr, &scanErr, "expected a *domain.ScanError, got %T: %v", scanCPErr, scanCPErr)
				assert.Equal(t, tt.wantReason, scanErr.Reason)
			}
			if tt.toomanyrequests {
				// the 429 marker must be recorded under the same canonical key every
				// other flow uses (ImageTagNormalized, see rateLimitCacheKey), not the raw
				// container-profile ImageID, otherwise nothing will ever read it back
				_, ok := s.tooManyRequests.Get(tools.NormalizeReference(imageTag))
				assert.True(t, ok, "expected image to be recorded as rate limited under its normalized image reference")
			}
			if tt.wantCvep {
				cvep, err := storageCVE.GetCVE(ctx, tt.slug, sbomAdapter.Version(), cveAdapter.Version(), cveAdapter.DBVersion(ctx))
				require.NoError(t, err)
				assert.NotNil(t, cvep.Labels)
			}
		})
	}
}

// stubRelevancyProvider is a ports.Relevancy test double that returns a fixed list of scans,
// letting tests exercise ScanCP's per-container loop with more than one container -- something
// the real ContainerProfileAdapter never does today (one ContainerProfile resolves to at most
// one scan), but that the ports.Relevancy contract and ScanCP's loop are both written for.
type stubRelevancyProvider struct {
	scans []ports.ContainerRelevancyScan
}

func (s stubRelevancyProvider) GetContainerRelevancyScans(_ context.Context, _, _ string, _ bool) ([]ports.ContainerRelevancyScan, error) {
	return s.scans, nil
}

// TestScanService_ScanCP_PartialContainerFailure is a regression test for #816. When a
// ContainerProfile fans out to multiple containers, one container succeeding must not mask
// another container failing: that is a real scan failure, not the "come back once relevancy
// data is complete" signal domain.ErrPartialContainerProfile carries from the relevancy lookup,
// so it has to surface the same way a total failure does -- as a non-nil, classified error --
// rather than being reported as a plain success because at least one container scanned cleanly.
func TestScanService_ScanCP_PartialContainerFailure(t *testing.T) {
	sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
	cveAdapter := adapters.NewMockCVEAdapter()
	storageSBOM := repositories.NewMemoryStorage(false, false)
	storageCVE := repositories.NewMemoryStorage(false, false)

	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
	require.NoError(t, err)

	goodImageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	goodImageTag := "k8s.gcr.io/kube-proxy:v1.24.3"

	relevancy := stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{
		{
			ContainerName: "kube-proxy",
			ImageID:       goodImageID,
			ImageTag:      goodImageTag,
			InstanceID:    instanceID,
			Labels:        map[string]string{},
			RelevantFiles: mapset.NewSet[string](),
			Wlid:          wlid,
		},
		{
			// an empty ImageID fails names.ImageInfoToSlug (see ImageInfoToSlug's
			// imageIDSlugHashLength check) before this container ever reaches SBOM
			// creation -- a deterministic, adapter-independent way to fail just this
			// one container without touching the mock SBOM adapter's shared state.
			ContainerName: "sidecar",
			ImageID:       "",
			ImageTag:      "k8s.gcr.io/sidecar:v1",
			InstanceID:    instanceID,
			Labels:        map[string]string{},
			RelevantFiles: mapset.NewSet[string](),
			Wlid:          wlid,
		},
	}}

	s := NewScanService(sbomAdapter, storageSBOM, cveAdapter, storageCVE, adapters.NewMockPlatform(false, nil), relevancy, true, false, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err = s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	scanCPErr := s.ScanCP(ctx)
	require.Error(t, scanCPErr, "one container failing must not be hidden just because another container succeeded")

	var scanErr *domain.ScanError
	require.ErrorAsf(t, scanCPErr, &scanErr, "expected a *domain.ScanError, got %T: %v", scanCPErr, scanCPErr)
	assert.NotEmpty(t, scanErr.Reason)

	slug, err := names.ImageInfoToSlug(tools.NormalizeReference(goodImageTag), goodImageID)
	require.NoError(t, err)
	_, getErr := storageCVE.GetCVE(ctx, slug, sbomAdapter.Version(), cveAdapter.Version(), cveAdapter.DBVersion(ctx))
	assert.NoError(t, getErr, "the container that scanned successfully must still have had its result stored")
}

// countingSBOMCreator wraps a ports.SBOMCreator and counts CreateSBOM invocations, so tests can
// assert a pull was (or wasn't) attempted without depending on ScanCP's returned error.
type countingSBOMCreator struct {
	ports.SBOMCreator
	calls int
}

func (c *countingSBOMCreator) CreateSBOM(ctx context.Context, name, imageID, imageTag string, options domain.RegistryOptions) (domain.SBOM, error) {
	c.calls++
	return c.SBOMCreator.CreateSBOM(ctx, name, imageID, imageTag, options)
}

// TestScanService_ScanCP_SkipsPullForAlreadyRateLimitedImage verifies that once an image has been
// recorded as rate limited (matching the key ScanCP itself writes under, see the
// "create SBOM too many requests" case above), a later ScanCP call for that same image does not
// attempt another pull. This is the read side of the bug: ValidateScanCP has no image identity to
// check ahead of time, so the gate has to live at the point ScanCP actually knows which image it's
// about to pull.
func TestScanService_ScanCP_SkipsPullForAlreadyRateLimitedImage(t *testing.T) {
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"

	sbomAdapter := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	cveAdapter := adapters.NewMockCVEAdapter()
	storageCP := repositories.NewMemoryStorage(false, false)
	storageSBOM := repositories.NewMemoryStorage(false, false)
	storageCVE := repositories.NewMemoryStorage(false, false)
	platform := &failureRecordingPlatform{}
	s := NewScanService(sbomAdapter, storageSBOM, cveAdapter, storageCVE, platform, v1.NewContainerProfileAdapter(storageCP), true, false, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err := s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	ap := v1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "daemonset-kube-proxy",
			Namespace: "kube-system",
			Annotations: map[string]string{
				helpersv1.CompletionMetadataKey: helpersv1.Full,
				helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       wlid,
			},
			Labels: map[string]string{"foo": "bar"},
		},
		Spec: v1beta1.ContainerProfileSpec{
			ImageID:  imageID,
			ImageTag: imageTag,
		},
	}
	require.NoError(t, storageCP.StoreContainerProfile(ctx, ap))

	// simulate a prior pull of this exact image having already come back 429, recorded under
	// the canonical key ScanCP writes to (ImageTagNormalized, see rateLimitCacheKey)
	s.tooManyRequests.Set(tools.NormalizeReference(imageTag), true, ttl)

	// skipping the pull still means this container produced no scan result, so ScanCP must
	// report the failure (see #816) even though the skip itself worked correctly.
	err = s.ScanCP(ctx)
	var scanErr *domain.ScanError
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonRateLimitExceeded, scanErr.Reason)
	assert.Equal(t, 0, sbomAdapter.calls, "ScanCP should not attempt to pull an image already known to be rate limited")
	assert.Equal(t, []string{ReasonRateLimitExceeded}, platform.reasons, "expected ReportScanFailure to record ReasonRateLimitExceeded")
}

// rejectingCVERepository fails StoreCVE with the API server's response for an oversized
// request body (HTTP 413) and counts the attempts, so tests can assert ScanCP stops retrying.
type rejectingCVERepository struct {
	*repositories.MemoryStore
	storeCalls   int
	fullStores   int
	summaryCalls int
	onlyFiltered bool
	onlySummary  bool
}

func (r *rejectingCVERepository) StoreCVE(ctx context.Context, cve domain.CVEManifest, withRelevancy bool) error {
	r.storeCalls++
	if !withRelevancy {
		r.fullStores++
	}
	if r.onlySummary || (r.onlyFiltered && !withRelevancy) {
		return r.MemoryStore.StoreCVE(ctx, cve, withRelevancy)
	}
	return apierrors.NewGenericServerResponse(
		http.StatusRequestEntityTooLarge, "post",
		schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "vulnerabilitymanifests"},
		"manifest", "", 0, true)
}

func (r *rejectingCVERepository) StoreCVESummary(ctx context.Context, cve, cvep domain.CVEManifest, withRelevancy bool) error {
	r.summaryCalls++
	if r.onlySummary {
		return apierrors.NewGenericServerResponse(
			http.StatusRequestEntityTooLarge, "post",
			schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "vulnerabilitymanifests"},
			"manifest", "", 0, true)
	}
	return r.MemoryStore.StoreCVESummary(ctx, cve, cvep, withRelevancy)
}

// countingMutableScanner lets a test change the DB version between ScanCP runs, one of the
// inputs the too-large marker is keyed on, and counts the grype match evaluations.
type countingMutableScanner struct {
	ports.CVEScanner
	dbVersion string
	scanCalls int
}

func (m *countingMutableScanner) DBVersion(context.Context) string { return m.dbVersion }

func (m *countingMutableScanner) ScanSBOM(ctx context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	m.scanCalls++
	return m.CVEScanner.ScanSBOM(ctx, sbom)
}

// TestScanService_ScanCP_DoesNotRescanTooLargeCVEManifest is a regression test for #1268: a
// CVE manifest that storage rejects with 413 used to be rescanned in full on every ScanCP of
// the same workload, repeating the grype match and the backend upload only to hit the same
// rejection. The rejection is deterministic for the image and tool versions, so ScanCP must
// remember it, report it as its own reason, and only retry once one of those inputs changes.
func TestScanService_ScanCP_DoesNotRescanTooLargeCVEManifest(t *testing.T) {
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"

	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
	require.NoError(t, err)

	sbomCreator := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	scanner := &countingMutableScanner{CVEScanner: adapters.NewMockCVEAdapter(), dbVersion: "v1.0.0"}
	cveRepo := &rejectingCVERepository{MemoryStore: repositories.NewMemoryStorage(false, false)}
	relevancy := stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
		ContainerName: "kube-proxy",
		ImageID:       imageID,
		ImageTag:      imageTag,
		InstanceID:    instanceID,
		Labels:        map[string]string{},
		RelevantFiles: mapset.NewSet[string](),
		Wlid:          wlid,
	}}}
	platform := &failureRecordingPlatform{}
	s := NewScanService(sbomCreator, repositories.NewMemoryStorage(false, false), scanner, cveRepo, platform, relevancy, true, false, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err = s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	// first pass: the store fails with 413 and the scan is classified accordingly
	err = s.ScanCP(ctx)
	var scanErr *domain.ScanError
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	require.Equal(t, 1, cveRepo.storeCalls)
	// the primary manifest plus the filtered one, both matched from the same SBOM
	require.Equal(t, 2, scanner.scanCalls)
	firstPassMatches := scanner.scanCalls

	// second pass for the same image and tool versions must not repeat the match or store
	err = s.ScanCP(ctx)
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	assert.Equal(t, 1, cveRepo.storeCalls, "a manifest storage already rejected must not be stored again")
	assert.Equal(t, firstPassMatches, scanner.scanCalls, "a manifest storage already rejected must not be matched again")
	assert.Contains(t, platform.reasons, ReasonResultTooLarge)

	// a new DB version changes the manifest, so the marker no longer applies
	scanner.dbVersion = "v2.0.0"
	err = s.ScanCP(ctx)
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	assert.Equal(t, 2*firstPassMatches, scanner.scanCalls, "a changed DB version must be matched again")
	assert.Equal(t, 2, cveRepo.storeCalls, "a changed DB version must be stored again")
}

// flakySubmitPlatform fails SubmitCVE a fixed number of times, then delegates to the mock.
type flakySubmitPlatform struct {
	failureRecordingPlatform
	mu       sync.Mutex
	failures int
	submits  int
}

func (p *flakySubmitPlatform) SubmitCVE(ctx context.Context, cve, cvep domain.CVEManifest) error {
	p.mu.Lock()
	p.submits++
	fail := p.failures > 0
	if fail {
		p.failures--
	}
	p.mu.Unlock()
	if fail {
		return errors.New("backend unavailable")
	}
	return p.failureRecordingPlatform.SubmitCVE(ctx, cve, cvep)
}

// TestScanService_ScanCP_FailedUploadRetriesNextPass is a regression test for the review on
// #1289: a 413 marker set in the same pass where SubmitCVE fails must not outlive the failure.
// Otherwise one transient backend error suppresses the upload for the image until the key
// changes or the process restarts, and the manifest never reaches the platform.
func TestScanService_ScanCP_FailedUploadRetriesNextPass(t *testing.T) {
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"

	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
	require.NoError(t, err)

	sbomCreator := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	scanner := &countingMutableScanner{CVEScanner: adapters.NewMockCVEAdapter(), dbVersion: "v1.0.0"}
	cveRepo := &rejectingCVERepository{MemoryStore: repositories.NewMemoryStorage(false, false)}
	relevancy := stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
		ContainerName: "kube-proxy",
		ImageID:       imageID,
		ImageTag:      imageTag,
		InstanceID:    instanceID,
		Labels:        map[string]string{},
		RelevantFiles: mapset.NewSet[string](),
		Wlid:          wlid,
	}}}
	platform := &flakySubmitPlatform{failures: 1}
	s := NewScanService(sbomCreator, repositories.NewMemoryStorage(false, false), scanner, cveRepo, platform, relevancy, true, false, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err = s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	// first pass: the store is rejected and the upload fails, so the marker must not survive
	err = s.ScanCP(ctx)
	var scanErr *domain.ScanError
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	require.Equal(t, 1, cveRepo.fullStores)
	require.Equal(t, 1, platform.submits)
	firstPassMatches := scanner.scanCalls

	// second pass: the upload did not land, so the image is scanned and uploaded again
	err = s.ScanCP(ctx)
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, 2, platform.submits, "a failed upload must be retried on the next pass")
	assert.Greater(t, scanner.scanCalls, firstPassMatches, "the retry needs a fresh match")
	assert.Equal(t, 2, cveRepo.fullStores)

	// third pass: the upload landed on the second pass, so the marker holds and skips
	matchesAfterRetry := scanner.scanCalls
	err = s.ScanCP(ctx)
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	assert.Equal(t, 2, platform.submits, "a successful upload leaves the marker in place")
	assert.Equal(t, matchesAfterRetry, scanner.scanCalls)
}

// TestScanService_ScanCP_FilteredStoreTooLargeKeepsImageScannable is a regression test for the
// review on #1289: a 413 from the per-instance filtered manifest is not an image-wide fact. The
// full manifest stored fine, so a workload whose filtered manifest is too large must not set the
// marker that makes every other workload of the same image report result_too_large without
// running. The next pass has to do the work again instead of taking the skip path.
func TestScanService_ScanCP_FilteredStoreTooLargeKeepsImageScannable(t *testing.T) {
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"

	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
	require.NoError(t, err)

	sbomCreator := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	scanner := &countingMutableScanner{CVEScanner: adapters.NewMockCVEAdapter(), dbVersion: "v1.0.0"}
	// the full manifest stores fine, only the per-instance filtered one is rejected
	cveRepo := &rejectingCVERepository{
		MemoryStore:  repositories.NewMemoryStorage(false, false),
		onlyFiltered: true,
	}
	relevancy := stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
		ContainerName: "kube-proxy",
		ImageID:       imageID,
		ImageTag:      imageTag,
		InstanceID:    instanceID,
		Labels:        map[string]string{},
		RelevantFiles: mapset.NewSet[string](),
		Wlid:          wlid,
	}}}
	platform := &failureRecordingPlatform{}
	s := NewScanService(sbomCreator, repositories.NewMemoryStorage(false, false), scanner, cveRepo, platform, relevancy, true, false, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err = s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	// first pass: the full manifest is stored, the filtered one is rejected
	err = s.ScanCP(ctx)
	var scanErr *domain.ScanError
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	assert.Equal(t, 1, cveRepo.fullStores)
	assert.Equal(t, 2, cveRepo.storeCalls)
	assert.Equal(t, 1, cveRepo.summaryCalls, "publish the stored image when relevancy storage fails")
	firstPassMatches := scanner.scanCalls

	// second pass: no image-wide marker, so the workload is scanned again rather than skipped
	err = s.ScanCP(ctx)
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	assert.Equal(t, 1, cveRepo.fullStores, "the full manifest stored on the first pass stays stored")
	assert.Equal(t, 3, cveRepo.storeCalls, "a filtered-only rejection must not skip the image")
	assert.Greater(t, scanner.scanCalls, firstPassMatches, "a filtered-only rejection must not skip the match")
}

// TestScanService_ScanCP_SummaryStoreTooLargeDoesNotSkipImage covers the other half of the same
// review point on #1289: a 413 from StoreCVESummary, on the first store and on the
// cached-summary refresh, must not mark the image. The full manifest is stored, so every later
// pass has to do the work again instead of taking the skip path.
func TestScanService_ScanCP_SummaryStoreTooLargeDoesNotSkipImage(t *testing.T) {
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"

	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
	require.NoError(t, err)

	sbomCreator := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	scanner := &countingMutableScanner{CVEScanner: adapters.NewMockCVEAdapter(), dbVersion: "v1.0.0"}
	// the manifest stores fine, only its summary is rejected
	cveRepo := &rejectingCVERepository{
		MemoryStore: repositories.NewMemoryStorage(false, false),
		onlySummary: true,
	}
	relevancy := stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
		ContainerName: "kube-proxy",
		ImageID:       imageID,
		ImageTag:      imageTag,
		InstanceID:    instanceID,
		Labels:        map[string]string{},
		RelevantFiles: mapset.NewSet[string](),
		Wlid:          wlid,
	}}}
	platform := &failureRecordingPlatform{}
	s := NewScanService(sbomCreator, repositories.NewMemoryStorage(false, false), scanner, cveRepo, platform, relevancy, true, false, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err = s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	// first pass: the manifest is stored, only the summary is refused
	err = s.ScanCP(ctx)
	var scanErr *domain.ScanError
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	assert.Equal(t, 1, cveRepo.fullStores)
	assert.Equal(t, 1, cveRepo.summaryCalls)
	firstPassMatches := scanner.scanCalls

	// second pass: the cached-summary refresh is refused too, and the image is still scanned
	err = s.ScanCP(ctx)
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, ReasonResultTooLarge, scanErr.Reason)
	assert.Equal(t, 2, cveRepo.summaryCalls, "a summary-only rejection must not skip the image")
	assert.Greater(t, scanner.scanCalls, firstPassMatches, "a summary-only rejection must not skip the match")

	// third pass: still no marker, so the refresh is attempted again
	err = s.ScanCP(ctx)
	require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
	assert.Equal(t, 3, cveRepo.summaryCalls)
}

// TestScanService_RememberOversizedCVE_OnlyTagsManifestStore pins the marker's contract. Only a
// 413 from the image-wide StoreCVE may set it. The cached-manifest rewrite in
// reconcileCachedCVE returns a plain error on purpose: that manifest is already stored, only
// stale, and marking the image would skip it on every later pass, so a removed exception would
// never reach storage.
func TestScanService_RememberOversizedCVE_OnlyTagsManifestStore(t *testing.T) {
	tooLarge := apierrors.NewGenericServerResponse(
		http.StatusRequestEntityTooLarge, "post",
		schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "vulnerabilitymanifests"},
		"manifest", "", 0, true)
	s := NewScanService(
		&countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)},
		repositories.NewMemoryStorage(false, false),
		&countingMutableScanner{CVEScanner: adapters.NewMockCVEAdapter(), dbVersion: "v1"},
		&rejectingCVERepository{MemoryStore: repositories.NewMemoryStorage(false, false)},
		&failureRecordingPlatform{}, stubRelevancyProvider{}, true, false, true, false, false)
	remembered := func(slug, dbVersion string) bool {
		_, ok := s.oversizedCVE.Get(s.oversizedCVEKey(slug, dbVersion))
		return ok
	}

	// a plain 413 is what a cached rewrite returns: no marker
	s.rememberOversizedCVE("image-a", "v1", tooLarge)
	assert.False(t, remembered("image-a", "v1"))

	// a tagged full-manifest store 413 sets the marker for that DB version only
	s.rememberOversizedCVE("image-b", "v1", &manifestStoreError{err: tooLarge})
	assert.True(t, remembered("image-b", "v1"))
	assert.False(t, remembered("image-b", "v2"))
}

func TestReconcileCachedCVERechecksSupersededManifest(t *testing.T) {
	repo := repositories.NewFakeAPIServerStorage("kubescape")
	s, _, _, _, ctx := newScanCVETestService(t, &recordingPlatform{}, repo, nil)
	store := repo.StorageClient.VulnerabilityManifests("kubescape")
	original := &v1beta1.VulnerabilityManifest{ObjectMeta: metav1.ObjectMeta{
		Name: "image", ResourceVersion: "1", Annotations: map[string]string{incompleteExceptions: "true"},
	}}
	_, err := store.Create(ctx, original, metav1.CreateOptions{})
	require.NoError(t, err)
	cached, err := repo.GetCVE(ctx, "image", "", "", "")
	require.NoError(t, err)
	require.NotNil(t, cached.Content)

	// A second scan commits a newer result while the first confirms its exceptions.
	newer := original.DeepCopy()
	newer.ResourceVersion = "2"
	newer.Spec.Payload.Matches = []v1beta1.Match{matchForTest("CVE-B")}
	_, err = store.Update(ctx, newer, metav1.UpdateOptions{})
	require.NoError(t, err)
	_, filtered, _, _, err := s.reconcileCachedCVE(ctx, cached, "image", false)
	require.NoError(t, err)
	require.Equal(t, []string{"CVE-B"}, matchIDs(filtered.Content.Matches))
	got, err := store.Get(ctx, "image", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, newer.Spec, got.Spec)
	require.Equal(t, "false", got.Annotations[incompleteExceptions])
}

// TestScanService_ReconcileCachedCVE_StoreTooLargeStaysRetryable covers the call site, not just
// the helper: a 413 while rewriting an already-stored cached manifest must not mark the image as
// unscannable, otherwise the skip at the top of ScanCP would keep a removed exception from ever
// reaching storage.
func TestScanService_ReconcileCachedCVE_StoreTooLargeStaysRetryable(t *testing.T) {
	platform := &recordingPlatform{}
	repo := &rejectingCVERepository{MemoryStore: repositories.NewMemoryStorage(false, false)}
	s, _, _, dbVersion, ctx := newScanCVETestService(t, platform, repo, nil)

	cve := domain.CVEManifest{
		Name: "imageSlug",
		Content: &v1beta1.GrypeDocument{
			Matches:        []v1beta1.Match{matchForTest("CVE-B")},
			IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")},
		},
	}

	_, _, _, _, err := s.reconcileCachedCVE(ctx, cve, "imageSlug", true)
	require.Error(t, err)
	assert.True(t, isResultTooLargeError(err), "the 413 must still be reported to the caller")

	s.rememberOversizedCVE("imageSlug", dbVersion, err)
	_, remembered := s.oversizedCVE.Get(s.oversizedCVEKey("imageSlug", dbVersion))
	assert.False(t, remembered, "a cached-manifest rewrite failure must not mark the image as unscannable")
}

// TestIsRegistryRateLimitedErr is a regression test: checkCreateSBOM's rate-limit detection
// must not rely on errors.As(err, &transport.Error{}) alone, since a real pull error never
// reaches it in that shape. stereoscope's registry provider formats the go-containerregistry
// pull error with %+v, not %w, which severs the errors.As chain before CreateSBOM's error
// ever gets here — so a text fallback is required (mirrors
// pkg/sbomscanner/v1.isRegistryRateLimited, which has the identical problem on the sidecar
// side of the same pull path). This also covers the sidecar adapter's own signal:
// domain.ErrTooManyRequests, which adapters/v1 SidecarSBOMAdapter.CreateSBOM wraps instead of
// trying to reconstruct a *transport.Error across the gRPC boundary.
func TestIsRegistryRateLimitedErr(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "429 transport error",
			err:  &transport.Error{StatusCode: http.StatusTooManyRequests},
			want: true,
		},
		{
			name: "401 transport error is not rate limiting",
			err:  &transport.Error{StatusCode: http.StatusUnauthorized},
			want: false,
		},
		{
			name: "domain.ErrTooManyRequests sentinel wrapped (sidecar path)",
			err:  fmt.Errorf("sidecar reported 429: %w", domain.ErrTooManyRequests),
			want: true,
		},
		{
			name: "wrapped via stereoscope's real %+v formatting (in-process syft path)",
			err:  fmt.Errorf("failed to get image descriptor from registry: %+v", &transport.Error{StatusCode: http.StatusTooManyRequests}),
			want: true,
		},
		{
			name: "generic message mentioning status code 429",
			err:  errors.New("received status code: 429"),
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tools.IsRateLimitError(tt.err))
		})
	}
}

func TestScanService_ScanCVE(t *testing.T) {
	tests := []struct {
		createSBOMError bool
		name            string
		slug            string
		emptyWlid       bool
		cveManifest     bool
		sbom            bool
		storage         bool
		getErrorCVE     bool
		getErrorSBOM    bool
		storeErrorCVE   bool
		storeErrorSBOM  bool
		timeout         bool
		toomanyrequests bool
		workload        bool
		wantEmptyReport bool
		wantErr         bool
		// wantReason, when non-empty, asserts the error ScanCVE returns is a
		// *domain.ScanError carrying this scanfailure.Reason* value (see #540).
		wantReason string
	}{
		{
			name:     "no workload",
			workload: false,
			wantErr:  true,
		},
		{
			name:     "no storage",
			workload: true,
			wantErr:  false,
		},
		{
			name:            "create SBOM error",
			createSBOMError: true,
			workload:        true,
			wantErr:         true,
			wantReason:      scanfailure.ReasonSBOMGenerationFailed,
		},
		{
			name:            "create SBOM too many requests",
			toomanyrequests: true,
			workload:        true,
			wantErr:         true,
			wantReason:      ReasonRateLimitExceeded,
		},
		{
			name:      "empty wlid",
			emptyWlid: true,
			storage:   true,
			workload:  true,
			wantErr:   false,
		},
		{
			name:     "first scan",
			storage:  true,
			workload: true,
			wantErr:  false,
		},
		{
			name:            "second scan",
			storage:         true,
			cveManifest:     true,
			sbom:            true,
			workload:        true,
			wantEmptyReport: false,
			wantErr:         false,
		},
		{
			name:         "get SBOM failed",
			getErrorSBOM: true,
			storage:      true,
			workload:     true,
			wantErr:      false,
		},
		{
			name:           "store SBOM failed",
			storeErrorSBOM: true,
			storage:        true,
			workload:       true,
			wantErr:        false,
		},
		{
			name:        "get CVE failed",
			getErrorCVE: true,
			storage:     true,
			workload:    true,
			wantErr:     false,
		},
		{
			name:          "store CVE failed",
			storeErrorCVE: true,
			storage:       true,
			workload:      true,
			wantErr:       true,
			wantReason:    "result_storage_failed",
		},
		{
			name:       "timeout SBOM",
			sbom:       true,
			storage:    true,
			timeout:    true,
			workload:   true,
			wantErr:    true,
			wantReason: scanfailure.ReasonSBOMIncomplete,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imageHash := "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
			wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"
			if tt.emptyWlid {
				wlid = ""
			}
			sbomAdapter := adapters.NewMockSBOMAdapter(tt.createSBOMError, tt.timeout, tt.toomanyrequests)
			cveAdapter := adapters.NewMockCVEAdapter()
			storageCP := repositories.NewMemoryStorage(false, false)
			storageSBOM := repositories.NewMemoryStorage(tt.getErrorSBOM, tt.storeErrorSBOM)
			storageCVE := repositories.NewMemoryStorage(tt.getErrorCVE, tt.storeErrorCVE)
			s := NewScanService(sbomAdapter, storageSBOM, cveAdapter, storageCVE, adapters.NewMockPlatform(tt.wantEmptyReport, nil), v1.NewContainerProfileAdapter(storageCP), tt.storage, false, true, false, false)
			ctx := context.TODO()
			s.Ready(ctx)

			workload := domain.ScanCommand{
				ImageSlug:     "imageSlug",
				ContainerName: "kube-proxy",
				ImageHash:     imageHash,
				Wlid:          wlid,
			}
			if tt.workload {
				var err error
				ctx, err = s.ValidateScanCVE(ctx, workload)
				require.NoError(t, err)
			}
			if tt.sbom {
				sbom, err := sbomAdapter.CreateSBOM(ctx, "imageSlug", imageHash, "", domain.RegistryOptions{})
				require.NoError(t, err)
				_ = storageSBOM.StoreSBOM(ctx, sbom, false)
				if tt.cveManifest {
					cve, err := cveAdapter.ScanSBOM(ctx, sbom)
					require.NoError(t, err)
					_ = storageCVE.StoreCVE(ctx, cve, false)
				}
			}
			err := s.ScanCVE(ctx)
			if (err != nil) != tt.wantErr {
				t.Errorf("ScanCVE() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.toomanyrequests {
				_, verr := s.ValidateScanCVE(ctx, workload)
				assert.Equal(t, domain.ErrTooManyRequests, verr)
			}
			if tt.wantReason != "" {
				var scanErr *domain.ScanError
				require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
				assert.Equal(t, tt.wantReason, scanErr.Reason)
			}
			if tt.timeout {
				assert.ErrorIs(t, err, domain.ErrIncompleteSBOM)
			}
		})
	}
}

// schemaUnsupportedSBOMAdapter is a mock SBOMCreator that always fails with a
// registry schema-unsupported error, used to exercise the per-workload stub summary path.
type schemaUnsupportedSBOMAdapter struct{}

func (schemaUnsupportedSBOMAdapter) CreateSBOM(_ context.Context, _, _, _ string, _ domain.RegistryOptions) (domain.SBOM, error) {
	return domain.SBOM{}, fmt.Errorf("creating SBOM: oci-registry: failed to get image descriptor from registry: MANIFEST_SCHEMA_UNSUPPORTED: manifest schema unsupported")
}

func (schemaUnsupportedSBOMAdapter) Version() string { return "schema-unsupported-mock" }

func (schemaUnsupportedSBOMAdapter) GetMaxImageSize() int64 { return 0 }
func (schemaUnsupportedSBOMAdapter) GetMaxSBOMSize() int    { return 0 }
func (schemaUnsupportedSBOMAdapter) GetMemoryLimit() string { return "" }

func TestScanService_ScanCVE_SchemaUnsupportedStub(t *testing.T) {
	imageHash := "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"
	workload := domain.ScanCommand{
		ImageSlug:     "imageSlug",
		ContainerName: "kube-proxy",
		ImageHash:     imageHash,
		Wlid:          wlid,
	}

	t.Run("schema-unsupported error writes a stub summary", func(t *testing.T) {
		storageCVE := repositories.NewMemoryStorage(false, false)
		s := NewScanService(schemaUnsupportedSBOMAdapter{}, repositories.NewMemoryStorage(false, false), adapters.NewMockCVEAdapter(), storageCVE, adapters.NewMockPlatform(false, nil), v1.NewContainerProfileAdapter(repositories.NewMemoryStorage(false, false)), true, false, true, false, false)
		ctx := context.TODO()
		s.Ready(ctx)
		ctx, err := s.ValidateScanCVE(ctx, workload)
		require.NoError(t, err)
		require.Error(t, s.ScanCVE(ctx))
		assert.Equal(t, []string{helpersv1.UnsupportedSchema}, storageCVE.CVESummaryStubs())
	})

	t.Run("generic SBOM error does not write a stub summary", func(t *testing.T) {
		storageCVE := repositories.NewMemoryStorage(false, false)
		s := NewScanService(adapters.NewMockSBOMAdapter(true, false, false), repositories.NewMemoryStorage(false, false), adapters.NewMockCVEAdapter(), storageCVE, adapters.NewMockPlatform(false, nil), v1.NewContainerProfileAdapter(repositories.NewMemoryStorage(false, false)), true, false, true, false, false)
		ctx := context.TODO()
		s.Ready(ctx)
		ctx, err := s.ValidateScanCVE(ctx, workload)
		require.NoError(t, err)
		require.Error(t, s.ScanCVE(ctx))
		assert.Empty(t, storageCVE.CVESummaryStubs())
	})

	t.Run("image-only scan (empty wlid) does not write a stub summary", func(t *testing.T) {
		storageCVE := repositories.NewMemoryStorage(false, false)
		s := NewScanService(schemaUnsupportedSBOMAdapter{}, repositories.NewMemoryStorage(false, false), adapters.NewMockCVEAdapter(), storageCVE, adapters.NewMockPlatform(false, nil), v1.NewContainerProfileAdapter(repositories.NewMemoryStorage(false, false)), true, false, true, false, false)
		ctx := context.TODO()
		s.Ready(ctx)
		imageOnly := domain.ScanCommand{
			ImageSlug: "imageSlug",
			ImageHash: imageHash,
		}
		ctx, err := s.ValidateScanCVE(ctx, imageOnly)
		require.NoError(t, err)
		require.Error(t, s.ScanCVE(ctx))
		assert.Empty(t, storageCVE.CVESummaryStubs(), "image-only scan must not attempt a per-workload stub")
	})
}

func TestScanService_ValidateGenerateSBOM(t *testing.T) {
	tests := []struct {
		name     string
		workload domain.ScanCommand
		wantErr  bool
	}{
		{
			name:     "missing imageSlug",
			workload: domain.ScanCommand{},
			wantErr:  true,
		},
		{
			name: "with imageSlug",
			workload: domain.ScanCommand{
				ImageSlug: "imageSlug",
				ImageHash: "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewScanService(adapters.NewMockSBOMAdapter(false, false, false), repositories.NewMemoryStorage(false, false), adapters.NewMockCVEAdapter(), repositories.NewMemoryStorage(false, false), adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)
			_, err := s.ValidateGenerateSBOM(context.TODO(), tt.workload)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateGenerateSBOM() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

func TestScanService_ValidateScanCP(t *testing.T) {
	tests := []struct {
		name     string
		workload domain.ScanCommand
		wantErr  error
	}{
		{
			name:     "missing args",
			workload: domain.ScanCommand{},
			wantErr:  domain.ErrMissingCpInfo,
		},
		{
			name: "non-string name and namespace",
			workload: domain.ScanCommand{
				Args: map[string]interface{}{
					domain.ArgsName:      123,
					domain.ArgsNamespace: true,
				},
			},
			wantErr: domain.ErrMissingCpInfo,
		},
		{
			name: "non-string name only",
			workload: domain.ScanCommand{
				Args: map[string]interface{}{
					domain.ArgsName:      123,
					domain.ArgsNamespace: "kube-system",
				},
			},
			wantErr: domain.ErrMissingCpInfo,
		},
		{
			name: "non-string namespace only",
			workload: domain.ScanCommand{
				Args: map[string]interface{}{
					domain.ArgsName:      "daemonset-kube-proxy",
					domain.ArgsNamespace: true,
				},
			},
			wantErr: domain.ErrMissingCpInfo,
		},
		{
			name: "missing name only",
			workload: domain.ScanCommand{
				Args: map[string]interface{}{
					domain.ArgsNamespace: "kube-system",
				},
			},
			wantErr: domain.ErrMissingCpInfo,
		},
		{
			name: "missing namespace only",
			workload: domain.ScanCommand{
				Args: map[string]interface{}{
					domain.ArgsName: "daemonset-kube-proxy",
				},
			},
			wantErr: domain.ErrMissingCpInfo,
		},
		{
			name: "with name and namespace",
			workload: domain.ScanCommand{
				Args: map[string]interface{}{
					domain.ArgsName:      "daemonset-kube-proxy",
					domain.ArgsNamespace: "kube-system",
				},
			},
			wantErr: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewScanService(adapters.NewMockSBOMAdapter(false, false, false), repositories.NewMemoryStorage(false, false), adapters.NewMockCVEAdapter(), repositories.NewMemoryStorage(false, false), adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)
			_, err := s.ValidateScanCP(context.TODO(), tt.workload)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestScanService_ValidateScanCVE(t *testing.T) {
	tests := []struct {
		name     string
		workload domain.ScanCommand
		wantErr  bool
	}{
		{
			name:     "missing Wlid",
			workload: domain.ScanCommand{},
			wantErr:  true,
		},
		{
			name: "missing ImageHash",
			workload: domain.ScanCommand{
				Wlid: "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy",
			},
			wantErr: true,
		},
		{
			name: "with Wlid and ImageHash",
			workload: domain.ScanCommand{
				ImageSlug: "imageSlug",
				ImageHash: "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
				Wlid:      "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy",
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewScanService(adapters.NewMockSBOMAdapter(false, false, false), repositories.NewMemoryStorage(false, false), adapters.NewMockCVEAdapter(), repositories.NewMemoryStorage(false, false), adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)
			_, err := s.ValidateScanCVE(context.TODO(), tt.workload)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateScanCVE() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

func TestScanService_ScanRegistry(t *testing.T) {
	tests := []struct {
		createSBOMError bool
		name            string
		timeout         bool
		toomanyrequests bool
		workload        bool
		wantErr         bool
		// wantReason, when non-empty, asserts the error ScanRegistry returns is a
		// *domain.ScanError carrying this scanfailure.Reason* value (see #540).
		wantReason string
	}{
		{
			name:     "no workload",
			workload: false,
			wantErr:  true,
		},
		{
			name:            "create SBOM error",
			createSBOMError: true,
			workload:        true,
			wantErr:         true,
			wantReason:      scanfailure.ReasonSBOMGenerationFailed,
		},
		{
			name:       "timeout SBOM",
			timeout:    true,
			workload:   true,
			wantErr:    true,
			wantReason: scanfailure.ReasonSBOMIncomplete,
		},
		{
			name:            "toomanyrequests SBOM",
			toomanyrequests: true,
			workload:        true,
			wantErr:         true,
			wantReason:      ReasonRateLimitExceeded,
		},
		{
			name:     "scan",
			workload: true,
			wantErr:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbomAdapter := adapters.NewMockSBOMAdapter(tt.createSBOMError, tt.timeout, tt.toomanyrequests)
			storage := repositories.NewMemoryStorage(false, false)
			s := NewScanService(sbomAdapter, storage, adapters.NewMockCVEAdapter(), storage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)
			ctx := context.TODO()
			workload := domain.ScanCommand{
				ImageSlug:          "imageSlug",
				ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
			}
			workload.CredentialsList = []registry.AuthConfig{
				{
					Username: "test",
					Password: "test",
				},
				{
					RegistryToken: "test",
				},
				{
					Auth: "test",
				},
			}
			if tt.workload {
				var err error
				ctx, _ = s.ValidateScanRegistry(ctx, workload)
				require.NoError(t, err)
			}
			err := s.ScanRegistry(ctx)
			if (err != nil) != tt.wantErr {
				t.Errorf("ScanRegistry() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.toomanyrequests {
				_, verr := s.ValidateScanRegistry(ctx, workload)
				assert.Equal(t, domain.ErrTooManyRequests, verr)
			}
			if tt.wantReason != "" {
				var scanErr *domain.ScanError
				require.ErrorAsf(t, err, &scanErr, "expected a *domain.ScanError, got %T: %v", err, err)
				assert.Equal(t, tt.wantReason, scanErr.Reason)
			}
			if tt.timeout {
				assert.ErrorIs(t, err, domain.ErrIncompleteSBOM)
			}
		})
	}
}

type mockSecurityExceptionRepo struct {
	exceptions        []sev1beta1.SecurityException
	clusterExceptions []sev1beta1.ClusterSecurityException
}

func (m *mockSecurityExceptionRepo) GetSecurityExceptions(ctx context.Context, namespace string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
	return m.exceptions, m.clusterExceptions, nil
}

func (m *mockSecurityExceptionRepo) GetWorkloadLabels(ctx context.Context, namespace, kind, name string) (map[string]string, error) {
	return nil, nil
}

func (m *mockSecurityExceptionRepo) GetNamespaceLabels(ctx context.Context, name string) (map[string]string, error) {
	return nil, nil
}

type fakeCVEScannerWithVuln struct {
	ports.CVEScanner
}

func (f *fakeCVEScannerWithVuln) DBVersion(context.Context) string { return "v1.0.0" }
func (f *fakeCVEScannerWithVuln) Ready(context.Context) bool       { return true }
func (f *fakeCVEScannerWithVuln) Version() string                  { return "v1.0.0" }
func (f *fakeCVEScannerWithVuln) ScanSBOM(ctx context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	return domain.CVEManifest{
		Name:               sbom.Name,
		SBOMCreatorVersion: sbom.SBOMCreatorVersion,
		CVEScannerVersion:  "v1.0.0",
		CVEDBVersion:       "v1.0.0",
		Annotations:        sbom.Annotations,
		Labels:             sbom.Labels,
		Content: &v1beta1.GrypeDocument{
			Matches: []v1beta1.Match{
				{
					Vulnerability: v1beta1.Vulnerability{
						VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
							ID: "CVE-2023-9999",
						},
					},
				},
			},
		},
	}, nil
}

func TestScanService_ScanRegistry_StorageAndExceptions(t *testing.T) {
	t.Run("ScanRegistry applies exceptions and persists to storage", func(t *testing.T) {
		mockRepo := &mockSecurityExceptionRepo{
			exceptions: []sev1beta1.SecurityException{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
					Spec: sev1beta1.SecurityExceptionSpec{
						Reason: "test exception",
						Vulnerabilities: []sev1beta1.VulnerabilityException{
							{
								Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-2023-9999"},
								Status:        sev1beta1.VulnerabilityStatusNotAffected,
							},
						},
					},
				},
			},
		}
		mockPlatform := adapters.NewMockPlatform(false, mockRepo)
		storage := repositories.NewMemoryStorage(false, false)
		sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
		cveAdapter := &fakeCVEScannerWithVuln{}

		s := NewScanService(
			sbomAdapter,
			storage,
			cveAdapter,
			storage,
			mockPlatform,
			adapters.NewMockRelevancyAdapter(),
			true,  // storage enabled
			true,  // vexGeneration enabled
			true,  // sbomGeneration enabled
			false, // storeFilteredSbom
			false, // partialRelevancy
		)

		workload := domain.ScanCommand{
			ImageSlug:          "test-registry-image",
			ImageTagNormalized: "docker.io/library/test-registry-image:latest",
			JobID:              "job-123",
		}

		ctx, err := s.ValidateScanRegistry(context.Background(), workload)
		require.NoError(t, err)

		err = s.ScanRegistry(ctx)
		require.NoError(t, err)

		// Verify CVE is stored in storage with SecurityExceptions applied
		storedCVE, err := storage.GetCVE(ctx, workload.ImageSlug, sbomAdapter.Version(), cveAdapter.Version(), cveAdapter.DBVersion(ctx))
		require.NoError(t, err)
		assert.NotNil(t, storedCVE.Content)
		assert.Empty(t, storedCVE.Content.Matches, "matched vulnerability should be ignored by SecurityException")
		assert.Len(t, storedCVE.Content.IgnoredMatches, 1, "ignored match should be populated in stored CVE")
		assert.Equal(t, "CVE-2023-9999", storedCVE.Content.IgnoredMatches[0].Vulnerability.VulnerabilityMetadata.ID)
	})
}

type storeCVESummaryCall struct {
	cve           domain.CVEManifest
	cvep          domain.CVEManifest
	withRelevancy bool
}

// summaryCapturingRepo wraps a ports.CVERepository and records every StoreCVESummary call
// verbatim, so a test can inspect exactly which manifest a scan flow handed to the summary
// write. MemoryStore alone can't answer that: StoreCVE and StoreCVESummary key their map off
// the same cveID, so a later call silently overwrites an earlier one's entry.
type summaryCapturingRepo struct {
	ports.CVERepository
	calls []storeCVESummaryCall
}

func (r *summaryCapturingRepo) StoreCVESummary(ctx context.Context, cve domain.CVEManifest, cvep domain.CVEManifest, withRelevancy bool) error {
	r.calls = append(r.calls, storeCVESummaryCall{cve: cve, cvep: cvep, withRelevancy: withRelevancy})
	return r.CVERepository.StoreCVESummary(ctx, cve, cvep, withRelevancy)
}

// TestScanService_ScanCP_SummaryExcludesSuppressedCVEFromTotals is a regression test for #819.
// ScanCP's relevancy branch used to pass the *unfiltered* CVE manifest as StoreCVESummary's
// first argument, so a SecurityException-suppressed CVE stayed in severities.*.all even though
// every other StoreCVESummary call site (ScanCP's own non-relevancy branch above it,
// storeFilteredCVE used by ScanCVE/ScanRegistry, and the cache-hit path in reconcileCachedCVE)
// already excludes it there. Asserts every StoreCVESummary call ScanCP makes -- both the
// non-relevancy and relevancy branches -- agrees that the suppressed CVE belongs in
// IgnoredMatches, never in Matches.
func TestScanService_ScanCP_SummaryExcludesSuppressedCVEFromTotals(t *testing.T) {
	const suppressedCVE = "CVE-2023-9999"
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"

	mockRepo := &mockSecurityExceptionRepo{
		exceptions: []sev1beta1.SecurityException{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system"},
				Spec: sev1beta1.SecurityExceptionSpec{
					Reason: "test exception",
					Vulnerabilities: []sev1beta1.VulnerabilityException{
						{
							Vulnerability: sev1beta1.VulnerabilityRef{ID: suppressedCVE},
							Status:        sev1beta1.VulnerabilityStatusNotAffected,
						},
					},
				},
			},
		},
	}
	mockPlatform := adapters.NewMockPlatform(false, mockRepo)
	storageCP := repositories.NewMemoryStorage(false, false)
	cveRepo := &summaryCapturingRepo{CVERepository: repositories.NewMemoryStorage(false, false)}

	s := NewScanService(
		adapters.NewMockSBOMAdapter(false, false, false),
		repositories.NewMemoryStorage(false, false),
		&fakeCVEScannerWithVuln{},
		cveRepo,
		mockPlatform,
		v1.NewContainerProfileAdapter(storageCP),
		true,  // storage
		false, // vexGeneration
		true,  // sbomGeneration
		false, // storeFilteredSbom
		false, // partialRelevancy
	)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err := s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	ap := v1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "daemonset-kube-proxy",
			Namespace: "kube-system",
			Annotations: map[string]string{
				helpersv1.CompletionMetadataKey: helpersv1.Full,
				helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       wlid,
			},
			Labels: map[string]string{"foo": "bar"},
		},
		Spec: v1beta1.ContainerProfileSpec{
			ImageID:  "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
			ImageTag: "k8s.gcr.io/kube-proxy:v1.24.3",
		},
	}
	require.NoError(t, storageCP.StoreContainerProfile(ctx, ap))

	require.NoError(t, s.ScanCP(ctx))
	require.NotEmpty(t, cveRepo.calls, "ScanCP should have called StoreCVESummary")

	relevancyCall := cveRepo.calls[len(cveRepo.calls)-1]
	require.True(t, relevancyCall.withRelevancy, "expected the relevancy-branch StoreCVESummary call last")
	require.NotNil(t, relevancyCall.cve.Content)
	assert.Empty(t, relevancyCall.cve.Content.Matches, "suppressed CVE must not be counted toward severities.*.all")
	require.Len(t, relevancyCall.cve.Content.IgnoredMatches, 1)
	assert.Equal(t, suppressedCVE, relevancyCall.cve.Content.IgnoredMatches[0].Vulnerability.VulnerabilityMetadata.ID)

	for _, call := range cveRepo.calls {
		if call.cve.Content == nil {
			continue
		}
		for _, m := range call.cve.Content.Matches {
			assert.NotEqual(t, suppressedCVE, m.Vulnerability.VulnerabilityMetadata.ID,
				"a StoreCVESummary call included the suppressed CVE in its unfiltered totals")
		}
	}
}

func TestScanService_ValidateScanRegistry(t *testing.T) {
	tests := []struct {
		name     string
		workload domain.ScanCommand
		wantErr  bool
	}{
		{
			name:     "missing imageID",
			workload: domain.ScanCommand{},
			wantErr:  true,
		},
		{
			name: "with imageID",
			workload: domain.ScanCommand{
				ImageSlug:          "imageSlug",
				ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
			},
			wantErr: false,
		},
		{
			name: "with a platform that parses",
			workload: domain.ScanCommand{
				ImageSlug:          "imageSlug-linux-arm64",
				ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
				Args:               map[string]interface{}{domain.ArgsPlatform: "linux/arm64"},
			},
			wantErr: false,
		},
		{
			name: "with a platform that does not parse",
			workload: domain.ScanCommand{
				ImageSlug:          "imageSlug",
				ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
				Args:               map[string]interface{}{domain.ArgsPlatform: "linux:amd64"},
			},
			wantErr: true,
		},
		{
			name: "with a variant that would fold onto another",
			workload: domain.ScanCommand{
				ImageSlug:          "imageSlug",
				ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
				Args:               map[string]interface{}{domain.ArgsPlatform: "linux/arm/v7-"},
			},
			wantErr: true,
		},
		{
			name: "with a platform that does not fit a slug",
			workload: domain.ScanCommand{
				ImageSlug:          "imageSlug",
				ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
				Args:               map[string]interface{}{domain.ArgsPlatform: "linux/arm/" + strings.Repeat("v", 300)},
			},
			wantErr: true,
		},
		{
			name: "with a platform that is not a string",
			workload: domain.ScanCommand{
				ImageSlug:          "imageSlug",
				ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
				Args:               map[string]interface{}{domain.ArgsPlatform: 7},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewScanService(adapters.NewMockSBOMAdapter(false, false, false), repositories.NewMemoryStorage(false, false), adapters.NewMockCVEAdapter(), repositories.NewMemoryStorage(false, false), adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)
			_, err := s.ValidateScanRegistry(context.TODO(), tt.workload)
			if tt.wantErr && tt.workload.Args != nil {
				assert.ErrorIs(t, err, domain.ErrInvalidPlatform)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateScanRegistry() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

func Test_generateScanID(t *testing.T) {
	type args struct {
		workload domain.ScanCommand
		version  string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "generate scanID with imageHash",
			args: args{
				workload: domain.ScanCommand{
					ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
					ImageHash:          "sha256:6f9c1c5b5b1b2b3b4b5b6b7b8b9b0b1b2b3b4b5b6b7b8b9b0b1b2b3b4b5b6b7b",
				},
			},
			want: "2d0ee020566e8ff66542c5cd9e324111731c6a49d237fea3bd880448dac1a37f",
		},
		{
			name: "generate scanID with instanceID",
			args: args{
				workload: domain.ScanCommand{
					InstanceID: "InstanceID",
				},
				version: "1.0.0",
			},
			want: "InstanceID-1-0-0",
		},
		{
			name: "generate scanID with instanceID without version",
			args: args{
				workload: domain.ScanCommand{
					InstanceID: "InstanceID",
				},
				version: "",
			},
			want: "InstanceID",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generateScanID(tt.args.workload, tt.args.version); got != tt.want {
				t.Errorf("generateScanID() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_registryCredentialsFromCredentialsList(t *testing.T) {
	creds := []registry.AuthConfig{
		{
			ServerAddress: "quay.io",
			Auth:          "YXJtb3NlYyt0ZXN0cm9ib3QxOmR1bW15UGFzc3dvcmQ=",
			Username:      "armosec+testrobot1",
			Password:      "dummyPassword",
		},
		{
			ServerAddress: "https://index.docker.io/v1/",
			Username:      "test_user",
			Password:      "dummyPassword",
			Auth:          "dGVzdF91c2VyOmR1bW15UGFzc3dvcmQ=",
		},
		{
			ServerAddress: "quay.io",
			Auth:          "YXJtb3NlYyt0ZXN0cm9ib3QyOmR1bW15UGFzc3dvcmQxMTE=",
			Username:      "armosec+testrobot2",
			Password:      "dummyPassword111",
		},
		{
			// Mirrors a .dockerconfigjson entry produced by reusing an existing
			// `docker login` (kubectl create secret generic --from-file=.dockerconfigjson=...):
			// only Auth is set, Username/Password are empty. See #611.
			ServerAddress: "registry.example.com",
			Auth:          base64.StdEncoding.EncodeToString([]byte("registryuser:registrypass")),
		},
	}
	registryCredentials := registryCredentialsFromCredentialsList(creds)
	assert.Equal(t, 4, len(registryCredentials))
	assert.Equal(t, "quay.io", registryCredentials[0].Authority)
	assert.Equal(t, "armosec+testrobot1", registryCredentials[0].Username)
	assert.Equal(t, "dummyPassword", registryCredentials[0].Password)
	assert.Equal(t, "index.docker.io", registryCredentials[1].Authority)
	assert.Equal(t, "test_user", registryCredentials[1].Username)
	assert.Equal(t, "dummyPassword", registryCredentials[1].Password)
	assert.Equal(t, "quay.io", registryCredentials[2].Authority)
	assert.Equal(t, "armosec+testrobot2", registryCredentials[2].Username)
	assert.Equal(t, "dummyPassword111", registryCredentials[2].Password)
	assert.Equal(t, "registry.example.com", registryCredentials[3].Authority)
	assert.Equal(t, "registryuser", registryCredentials[3].Username)
	assert.Equal(t, "registrypass", registryCredentials[3].Password)
}

func Test_credentialsFromAuth(t *testing.T) {
	tests := []struct {
		name         string
		auth         string
		wantUsername string
		wantPassword string
	}{
		{
			name:         "valid base64 user:pass",
			auth:         base64.StdEncoding.EncodeToString([]byte("user:pass")),
			wantUsername: "user",
			wantPassword: "pass",
		},
		{
			name:         "password containing a colon is preserved",
			auth:         base64.StdEncoding.EncodeToString([]byte("user:pass:word")),
			wantUsername: "user",
			wantPassword: "pass:word",
		},
		{
			name: "empty auth",
			auth: "",
		},
		{
			name: "not valid base64",
			auth: "not-base64!!!",
		},
		{
			name: "decodes but has no colon separator",
			auth: base64.StdEncoding.EncodeToString([]byte("userpass")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			username, password := credentialsFromAuth(tt.auth)
			assert.Equal(t, tt.wantUsername, username)
			assert.Equal(t, tt.wantPassword, password)
		})
	}
}

func Test_parseAuthorityFromServerAddress(t *testing.T) {
	assert.Equal(t, "", parseAuthorityFromServerAddress(""))
	assert.Equal(t, "index.docker.io", parseAuthorityFromServerAddress("https://index.docker.io/v1/"))
	assert.Equal(t, "quay.io", parseAuthorityFromServerAddress("quay.io"))
	assert.Equal(t, "x.quay.io", parseAuthorityFromServerAddress("https://x.quay.io"))
	assert.Equal(t, "europe-docker.pkg.dev", parseAuthorityFromServerAddress("europe-docker.pkg.dev/xxx/xxx"))
	assert.Equal(t, "quay.io:5000", parseAuthorityFromServerAddress("quay.io:5000"))

	// A host is not a URL just because it starts with those four letters. These went to
	// url.Parse, which reports an empty Host for a string with no scheme, so the whole
	// address came back with its path still attached and matched no registry.
	assert.Equal(t, "http-registry.internal", parseAuthorityFromServerAddress("http-registry.internal/v2/"))
	assert.Equal(t, "httpsregistry.example.com", parseAuthorityFromServerAddress("httpsregistry.example.com/v2/"))
	assert.Equal(t, "index.docker.io", parseAuthorityFromServerAddress("HTTPS://index.docker.io/v1/"))
	assert.Equal(t, "registry.example.com", parseAuthorityFromServerAddress("HTTP://registry.example.com/v2/"))
	assert.Equal(t, "quay.io:5000", parseAuthorityFromServerAddress("HttPs://quay.io:5000/v2/"))

	// Leading and trailing whitespace must be stripped before scheme detection and URL
	// parsing. A server address copied from a config file or credential helper may carry
	// surrounding spaces; without trimming, " https://..." fails the HasPrefix check and
	// is cut at the first slash, returning " https:" instead of the host.
	assert.Equal(t, "", parseAuthorityFromServerAddress("   "))
	assert.Equal(t, "index.docker.io", parseAuthorityFromServerAddress("  https://index.docker.io/v1/  "))
	assert.Equal(t, "ghcr.io", parseAuthorityFromServerAddress("ghcr.io "))
	assert.Equal(t, "quay.io", parseAuthorityFromServerAddress(" quay.io"))
}

// The auth field is the canonical one; username and password are supplementary and an entry
// may carry one without the other. The fallback used to require both halves to be missing,
// so an entry with a username but no password fell through it and then failed the
// "both non-empty" check below it, and its credentials were dropped entirely: the pull went
// out anonymous and came back 401.
func Test_registryCredentialsFromCredentialsList_incompletePair(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("realuser:realpass"))
	tests := []struct {
		name     string
		cred     registry.AuthConfig
		wantUser string
		wantPass string
	}{
		{
			name:     "username without password falls back to auth",
			cred:     registry.AuthConfig{ServerAddress: "reg.example.com", Username: "realuser", Auth: auth},
			wantUser: "realuser",
			wantPass: "realpass",
		},
		{
			name:     "password without username falls back to auth",
			cred:     registry.AuthConfig{ServerAddress: "reg.example.com", Password: "realpass", Auth: auth},
			wantUser: "realuser",
			wantPass: "realpass",
		},
		{
			name:     "a complete pair is kept over auth",
			cred:     registry.AuthConfig{ServerAddress: "reg.example.com", Username: "explicit", Password: "explicitpass", Auth: auth},
			wantUser: "explicit",
			wantPass: "explicitpass",
		},
		{
			name:     "a malformed auth does not clobber the username that was set",
			cred:     registry.AuthConfig{ServerAddress: "reg.example.com", Username: "realuser", Auth: "not-base64!!"},
			wantUser: "",
			wantPass: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := registryCredentialsFromCredentialsList([]registry.AuthConfig{tt.cred})
			require.Len(t, got, 1)
			assert.Equal(t, tt.wantUser, got[0].Username)
			assert.Equal(t, tt.wantPass, got[0].Password)
		})
	}
}

func Test_registryCredentialsFromCredentialsList_identityToken(t *testing.T) {
	tests := []struct {
		name              string
		cred              registry.AuthConfig
		wantToken         string
		wantIdentityToken string
	}{
		{
			name: "identityToken is kept separate and not used as a bearer token",
			cred: registry.AuthConfig{
				ServerAddress: "myacr.azurecr.io",
				Username:      "00000000-0000-0000-0000-000000000000",
				IdentityToken: "refresh-token",
			},
			wantToken:         "",
			wantIdentityToken: "refresh-token",
		},
		{
			name: "registryToken and identityToken are both carried",
			cred: registry.AuthConfig{
				ServerAddress: "myacr.azurecr.io",
				RegistryToken: "access-token",
				IdentityToken: "refresh-token",
			},
			wantToken:         "access-token",
			wantIdentityToken: "refresh-token",
		},
		{
			name: "no identityToken leaves the field empty",
			cred: registry.AuthConfig{
				ServerAddress: "myacr.azurecr.io",
				Username:      "user",
				Password:      "pass",
			},
			wantToken:         "",
			wantIdentityToken: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := registryCredentialsFromCredentialsList([]registry.AuthConfig{tt.cred})
			require.Len(t, got, 1)
			assert.Equal(t, tt.wantToken, got[0].Token)
			assert.Equal(t, tt.wantIdentityToken, got[0].IdentityToken)
		})
	}
}

// An entry's Authority decides which registries stereoscope sends it to, and an empty one
// matches every registry. These cases run the converted credentials through the same
// selection the scanners use, so a supplied address that yields no host is caught by what
// would actually be sent, not just by what the parser returns.
func Test_registryCredentialsFromCredentialsList_selection(t *testing.T) {
	tests := []struct {
		name     string
		creds    []registry.AuthConfig
		registry string
		wantLen  int
		wantUser string
		wantPass string
		wantTok  string
	}{
		{
			name:     "whitespace-only address with basic credentials is not sent to other registries",
			creds:    []registry.AuthConfig{{ServerAddress: "   ", Username: "u", Password: "p"}},
			registry: "unrelated.example",
		},
		{
			name:     "whitespace-only address with a token is not sent to other registries",
			creds:    []registry.AuthConfig{{ServerAddress: "\t", RegistryToken: "tok"}},
			registry: "unrelated.example",
		},
		{
			name:     "address with no host is not sent to other registries",
			creds:    []registry.AuthConfig{{ServerAddress: "/v2/", Username: "u", Password: "p"}},
			registry: "unrelated.example",
		},
		{
			name:     "padded host is used for that host",
			creds:    []registry.AuthConfig{{ServerAddress: " ghcr.io ", Username: "u", Password: "p"}},
			registry: "ghcr.io",
			wantLen:  1,
			wantUser: "u",
			wantPass: "p",
		},
		{
			name:     "padded host is not used for another host",
			creds:    []registry.AuthConfig{{ServerAddress: " ghcr.io ", Username: "u", Password: "p"}},
			registry: "unrelated.example",
			wantLen:  1,
		},
		{
			name:     "padded URL with a token is used for its host",
			creds:    []registry.AuthConfig{{ServerAddress: "  https://quay.io/v2/  ", RegistryToken: "tok"}},
			registry: "quay.io",
			wantLen:  1,
			wantTok:  "tok",
		},
		{
			name:     "omitted address still applies to every registry",
			creds:    []registry.AuthConfig{{Username: "u", Password: "p"}},
			registry: "unrelated.example",
			wantLen:  1,
			wantUser: "u",
			wantPass: "p",
		},
		{
			name: "blank entry is dropped without affecting a valid one",
			creds: []registry.AuthConfig{
				{ServerAddress: " ", Username: "blank", Password: "blank"},
				{ServerAddress: "ghcr.io", Username: "u", Password: "p"},
			},
			registry: "ghcr.io",
			wantLen:  1,
			wantUser: "u",
			wantPass: "p",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := registryCredentialsFromCredentialsList(tt.creds)
			require.Len(t, got, tt.wantLen)

			opts := stereoimage.RegistryOptions{}
			for _, c := range got {
				opts.Credentials = append(opts.Credentials, stereoimage.RegistryCredentials{
					Authority: c.Authority,
					Username:  c.Username,
					Password:  c.Password,
					Token:     c.Token,
				})
			}
			authenticator := opts.Authenticator(tt.registry)
			if tt.wantUser == "" && tt.wantTok == "" {
				assert.Nil(t, authenticator)
				return
			}
			require.NotNil(t, authenticator)
			cfg, err := authenticator.Authorization()
			require.NoError(t, err)
			assert.Equal(t, tt.wantUser, cfg.Username)
			assert.Equal(t, tt.wantPass, cfg.Password)
			assert.Equal(t, tt.wantTok, cfg.RegistryToken)
		})
	}
}

func Test_filterSBOM(t *testing.T) {
	nginxSBOM := domain.SBOM{
		Name: "nginx-sbom",
		Annotations: map[string]string{
			helpersv1.ImageIDMetadataKey:  "docker.io/library/nginx@sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3",
			helpersv1.ImageTagMetadataKey: "nginx:1.14.1",
			helpersv1.StatusMetadataKey:   helpersv1.Learning,
		},
		Content: testfixture.Load[v1beta1.SyftDocument]("../../adapters/v1/testdata/nginx-sbom.json"),
	}
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-default/kind-Deployment/name-nginx/containerName-nginx",
	)
	require.NoError(t, err)
	labels := map[string]string{
		helpersv1.ContainerNameMetadataKey: "nginx",
	}
	wlid := "wlid://cluster-test/namespace-default/deployment-nginx"

	type args struct {
		sbom          domain.SBOM
		instanceID    instanceidhandler.IInstanceID
		wlid          string
		relevantFiles mapset.Set[string]
		labels        map[string]string
		completion    string
	}
	tests := []struct {
		name    string
		args    args
		want    func(*testing.T, domain.SBOM)
		wantErr assert.ErrorAssertionFunc
	}{
		{
			name: "empty relevantFiles produces empty filtered content",
			args: args{
				sbom:          nginxSBOM,
				instanceID:    instanceID,
				wlid:          wlid,
				relevantFiles: mapset.NewSet[string](),
				labels:        labels,
				completion:    helpersv1.Full,
			},
			want: func(t *testing.T, got domain.SBOM) {
				assert.Empty(t, got.Content.Files)
				assert.Empty(t, got.Content.Artifacts)
				assert.Empty(t, got.Content.ArtifactRelationships)
			},
			wantErr: assert.NoError,
		},
		{
			name: "direct file match includes owning artifact",
			args: args{
				sbom:          nginxSBOM,
				instanceID:    instanceID,
				wlid:          wlid,
				relevantFiles: mapset.NewSet[string]("/etc/nginx/nginx.conf"),
				labels:        labels,
				completion:    helpersv1.Full,
			},
			want: func(t *testing.T, got domain.SBOM) {
				require.Len(t, got.Content.Files, 1)
				assert.Equal(t, "/etc/nginx/nginx.conf", got.Content.Files[0].Location.RealPath)
				// nginx.conf belongs to the nginx package; the relationship traversal
				// also pulls in nginx's transitive dependencies (libc6, openssl, etc.)
				assert.NotEmpty(t, got.Content.Artifacts)
				var artifactNames []string
				for _, a := range got.Content.Artifacts {
					artifactNames = append(artifactNames, a.Name)
				}
				assert.Contains(t, artifactNames, "nginx")
				assert.NotEmpty(t, got.Content.ArtifactRelationships)
			},
			wantErr: assert.NoError,
		},
		{
			// DynamicIdentifier (⋯, U+22EF) acts as a single-segment wildcard.
			// "/etc/nginx/⋯" matches all direct children of /etc/nginx/.
			name: "DynamicIdentifier matches multiple files and pulls in nginx artifact",
			args: args{
				sbom:          nginxSBOM,
				instanceID:    instanceID,
				wlid:          wlid,
				relevantFiles: mapset.NewSet[string]("/etc/nginx/" + dynamicpathdetector.DynamicIdentifier),
				labels:        labels,
				completion:    helpersv1.Full,
			},
			want: func(t *testing.T, got domain.SBOM) {
				// nginx-sbom has 8 files directly under /etc/nginx/
				assert.Equal(t, 8, len(got.Content.Files), "expected all /etc/nginx/* files to match")
				var artifactNames []string
				for _, a := range got.Content.Artifacts {
					artifactNames = append(artifactNames, a.Name)
				}
				assert.Contains(t, artifactNames, "nginx")
				assert.NotEmpty(t, got.Content.ArtifactRelationships)
			},
			wantErr: assert.NoError,
		},
		{
			name: "non-matching relevantFiles produces empty content",
			args: args{
				sbom:          nginxSBOM,
				instanceID:    instanceID,
				wlid:          wlid,
				relevantFiles: mapset.NewSet[string]("/nonexistent/path/file.txt"),
				labels:        labels,
				completion:    helpersv1.Full,
			},
			want: func(t *testing.T, got domain.SBOM) {
				assert.Empty(t, got.Content.Files)
				assert.Empty(t, got.Content.Artifacts)
				assert.Empty(t, got.Content.ArtifactRelationships)
			},
			wantErr: assert.NoError,
		},
		{
			name: "metadata annotations and labels are propagated correctly",
			args: args{
				sbom:          nginxSBOM,
				instanceID:    instanceID,
				wlid:          wlid,
				relevantFiles: mapset.NewSet[string](),
				labels:        labels,
				completion:    helpersv1.Full,
			},
			want: func(t *testing.T, got domain.SBOM) {
				assert.Equal(t, helpersv1.Full, got.Annotations[helpersv1.CompletionMetadataKey])
				assert.Equal(t, wlid, got.Annotations[helpersv1.WlidMetadataKey])
				assert.Equal(t, nginxSBOM.Annotations[helpersv1.ImageIDMetadataKey], got.Annotations[helpersv1.ImageIDMetadataKey])
				assert.Equal(t, "nginx", got.Annotations[helpersv1.ContainerNameMetadataKey])
				assert.Equal(t, helpersv1.ContainerArtifactType, got.Labels[helpersv1.ArtifactTypeMetadataKey])
			},
			wantErr: assert.NoError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := filterSBOM(tt.args.sbom, tt.args.instanceID, tt.args.wlid, tt.args.relevantFiles, tt.args.labels, tt.args.completion)
			if !tt.wantErr(t, err, fmt.Sprintf("filterSBOM(%v, %v, %v, %v, %v, %v)", tt.args.sbom, tt.args.instanceID, tt.args.wlid, tt.args.relevantFiles, tt.args.labels, tt.args.completion)) {
				return
			}
			tt.want(t, got)
		})
	}
}

func BenchmarkFilterSBOM(b *testing.B) {
	nginxSBOM := domain.SBOM{
		Name: "nginx-sbom",
		Annotations: map[string]string{
			helpersv1.ImageIDMetadataKey:  "docker.io/library/nginx@sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3",
			helpersv1.ImageTagMetadataKey: "nginx:1.14.1",
			helpersv1.StatusMetadataKey:   helpersv1.Learning,
		},
		Content: testfixture.Load[v1beta1.SyftDocument]("../../adapters/v1/testdata/nginx-sbom.json"),
	}
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-default/kind-Deployment/name-nginx/containerName-nginx",
	)
	require.NoError(b, err)
	labels := map[string]string{
		helpersv1.ContainerNameMetadataKey: "nginx",
	}
	wlid := "wlid://cluster-test/namespace-default/deployment-nginx"

	for _, dynamicPathCount := range []int{10, 100, 1000} {
		dynamicPathCount := dynamicPathCount
		b.Run(fmt.Sprintf("dynamicPaths=%d", dynamicPathCount), func(b *testing.B) {
			relevantFiles := mapset.NewSet[string]()
			for i := 0; i < dynamicPathCount; i++ {
				relevantFiles.Add(fmt.Sprintf("/var/lib/%s/segment-%d/data", dynamicpathdetector.DynamicIdentifier, i))
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, err := filterSBOM(nginxSBOM, instanceID, wlid, relevantFiles, labels, helpersv1.Full)
				require.NoError(b, err)
			}
		})
	}
}

func TestOptionsFromWorkload(t *testing.T) {
	tests := []struct {
		name                string
		args                map[string]interface{}
		wantInsecureUseHTTP bool
		wantInsecureSkipTLS bool
		wantPlatform        string
	}{
		{
			name: "platform string is applied",
			args: map[string]interface{}{
				domain.ArgsPlatform: "linux/arm64",
			},
			wantPlatform: "linux/arm64",
		},
		{
			name: "bare arch platform string is passed through as-is",
			args: map[string]interface{}{
				domain.ArgsPlatform: "arm64",
			},
			wantPlatform: "arm64",
		},
		{
			name: "non-string platform value is ignored without panic",
			args: map[string]interface{}{
				domain.ArgsPlatform: float64(1),
			},
			wantPlatform: "",
		},
		{
			name:         "missing platform key defaults to empty (pod-less scans resolve whatever the manifest provides)",
			args:         map[string]interface{}{},
			wantPlatform: "",
		},
		{
			name: "bool true values are applied",
			args: map[string]interface{}{
				domain.AttributeUseHTTP:       true,
				domain.AttributeSkipTLSVerify: true,
			},
			wantInsecureUseHTTP: true,
			wantInsecureSkipTLS: true,
		},
		{
			name: "bool false values are applied",
			args: map[string]interface{}{
				domain.AttributeUseHTTP:       false,
				domain.AttributeSkipTLSVerify: false,
			},
			wantInsecureUseHTTP: false,
			wantInsecureSkipTLS: false,
		},
		{
			name: "string value is ignored without panic",
			args: map[string]interface{}{
				domain.AttributeUseHTTP:       "true",
				domain.AttributeSkipTLSVerify: "true",
			},
			wantInsecureUseHTTP: false,
			wantInsecureSkipTLS: false,
		},
		{
			name: "numeric value is ignored without panic",
			args: map[string]interface{}{
				domain.AttributeUseHTTP:       float64(1),
				domain.AttributeSkipTLSVerify: float64(1),
			},
			wantInsecureUseHTTP: false,
			wantInsecureSkipTLS: false,
		},
		{
			name: "nil value is ignored without panic",
			args: map[string]interface{}{
				domain.AttributeUseHTTP:       nil,
				domain.AttributeSkipTLSVerify: nil,
			},
			wantInsecureUseHTTP: false,
			wantInsecureSkipTLS: false,
		},
		{
			name:                "missing keys default to false",
			args:                map[string]interface{}{},
			wantInsecureUseHTTP: false,
			wantInsecureSkipTLS: false,
		},
		{
			name: "extra unrelated keys are ignored",
			args: map[string]interface{}{
				domain.AttributeUseHTTP:       true,
				domain.AttributeSkipTLSVerify: false,
				"some.other.attribute":        "noise",
			},
			wantInsecureUseHTTP: true,
			wantInsecureSkipTLS: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			workload := domain.ScanCommand{
				ImageSlug: "test-image-slug",
				Args:      tt.args,
			}
			got := optionsFromWorkload(context.Background(), workload)
			assert.Equal(t, tt.wantInsecureUseHTTP, got.InsecureUseHTTP,
				"InsecureUseHTTP mismatch for args: %v", tt.args)
			assert.Equal(t, tt.wantInsecureSkipTLS, got.InsecureSkipTLSVerify,
				"InsecureSkipTLSVerify mismatch for args: %v", tt.args)
			assert.Equal(t, tt.wantPlatform, got.Platform,
				"Platform mismatch for args: %v", tt.args)
		})
	}
}

type mockSBOMRepository struct {
	ports.SBOMRepository
	getSBOMSBOM  domain.SBOM
	getSBOMErr   error
	deleteErr    error
	deleteCalled bool
}

func (m *mockSBOMRepository) GetSBOM(ctx context.Context, name, SBOMCreatorVersion string) (domain.SBOM, error) {
	return m.getSBOMSBOM, m.getSBOMErr
}

func (m *mockSBOMRepository) DeleteSBOM(ctx context.Context, name string) error {
	m.deleteCalled = true
	return m.deleteErr
}

func TestScanService_getSBOM_Outdated(t *testing.T) {
	tests := []struct {
		name       string
		sbom       domain.SBOM
		getErr     error
		deleteErr  error
		wantDelete bool
		wantSBOM   domain.SBOM
		wantErr    error
	}{
		{
			name: "outdated, too large, delete succeeds",
			sbom: domain.SBOM{
				Status:  helpersv1.TooLarge,
				Content: &v1beta1.SyftDocument{},
			},
			getErr:     domain.ErrOutdatedSBOM,
			deleteErr:  nil,
			wantDelete: true,
			wantSBOM:   domain.SBOM{},
			wantErr:    nil,
		},
		{
			name: "outdated, too large, delete fails",
			sbom: domain.SBOM{
				Status:  helpersv1.TooLarge,
				Content: &v1beta1.SyftDocument{},
			},
			getErr:     domain.ErrOutdatedSBOM,
			deleteErr:  fmt.Errorf("delete error"),
			wantDelete: true,
			wantSBOM:   domain.SBOM{},
			wantErr:    nil,
		},
		{
			name: "outdated, not too large, delete not called",
			sbom: domain.SBOM{
				Status:  "",
				Content: &v1beta1.SyftDocument{},
			},
			getErr:     domain.ErrOutdatedSBOM,
			deleteErr:  nil,
			wantDelete: false,
			wantSBOM:   domain.SBOM{},
			wantErr:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &mockSBOMRepository{
				getSBOMSBOM: tt.sbom,
				getSBOMErr:  tt.getErr,
				deleteErr:   tt.deleteErr,
			}
			s := &ScanService{
				sbomRepository: repo,
				sbomGeneration: true, // kubevuln owns these SBOMs, so stale ones are deleted
			}
			gotSBOM, err := s.getSBOM(context.Background(), "test-sbom", "v1.0.0")
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.wantSBOM, gotSBOM)
			assert.Equal(t, tt.wantDelete, repo.deleteCalled)
		})
	}
}

// recordingPlatform implements ports.Platform for tests: it returns a configurable exception
// set (or error) and captures every manifest passed to SubmitCVE so cache-hit vs cache-miss
// telemetry can be asserted.
type recordingPlatform struct {
	exceptions       domain.CVEExceptions
	getExceptionsErr error
	submitErr        error
	submitted        []domain.CVEManifest
}

var _ ports.Platform = (*recordingPlatform)(nil)

func (p *recordingPlatform) GetCVEExceptions(context.Context) (domain.CVEExceptions, domain.ExceptionStats, error) {
	return p.exceptions, domain.ExceptionStats{}, p.getExceptionsErr
}

func (p *recordingPlatform) SubmitCVE(_ context.Context, cve domain.CVEManifest, _ domain.CVEManifest) error {
	p.submitted = append(p.submitted, cve)
	return p.submitErr
}

func (p *recordingPlatform) ReportError(context.Context, error) error { return nil }
func (p *recordingPlatform) ReportScanFailure(context.Context, scanfailure.ScanFailureCase, string, error) error {
	return nil
}
func (p *recordingPlatform) SendStatus(context.Context, int) error { return nil }

// countingCVERepository wraps a CVERepository and counts StoreCVE calls, so tests can assert a
// cached manifest was (or wasn't) rewritten without depending on the stored content alone.
type countingCVERepository struct {
	ports.CVERepository
	storeCVECalls int
}

func (c *countingCVERepository) StoreCVE(ctx context.Context, cve domain.CVEManifest, withRelevancy bool) error {
	c.storeCVECalls++
	return c.CVERepository.StoreCVE(ctx, cve, withRelevancy)
}

// reportTimeForTest is a fixed evaluation time, deliberately unrelated to scan requests.
func reportTimeForTest() time.Time {
	return time.Date(2026, time.October, 15, 10, 0, 0, 0, time.UTC)
}

// fakeCVEScanner is a CVEScanner whose ScanSBOM output is fully controlled, used to exercise the
// cache-miss path with a real vulnerability ID (the shared MockCVEAdapter emits an empty-ID match
// that no SecurityException can target).
type fakeCVEScanner struct{}

func (fakeCVEScanner) ScanSBOM(_ context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	return domain.CVEManifest{
		Name:               sbom.Name,
		ReportCreatedAt:    reportTimeForTest(),
		SBOMCreatorVersion: sbom.SBOMCreatorVersion,
		CVEScannerVersion:  "fake-cve",
		CVEDBVersion:       "fake-db",
		Content: &v1beta1.GrypeDocument{
			Matches: []v1beta1.Match{matchForTest("CVE-A"), matchForTest("CVE-B")},
		},
	}, nil
}

func (fakeCVEScanner) Version() string                  { return "fake-cve" }
func (fakeCVEScanner) DBVersion(context.Context) string { return "fake-db" }
func (fakeCVEScanner) Ready(context.Context) bool       { return true }

// timestampTestScanner models a new evaluation when the vulnerability DB changes.
type timestampTestScanner struct {
	fakeCVEScanner
	dbVersion  string
	reportTime time.Time
	calls      int
}

func (s *timestampTestScanner) DBVersion(context.Context) string { return s.dbVersion }

func (s *timestampTestScanner) ScanSBOM(ctx context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	s.calls++
	cve, err := s.fakeCVEScanner.ScanSBOM(ctx, sbom)
	cve.ReportCreatedAt = s.reportTime
	cve.CVEDBVersion = s.dbVersion
	cve.Annotations = map[string]string{helpersv1.ToolVersionMetadataKey: sbom.SBOMCreatorVersion}
	for key, value := range sbom.Annotations {
		cve.Annotations[key] = value
	}
	cve.Labels = sbom.Labels
	match := matchForTest("CVE-" + s.dbVersion)
	match.Vulnerability.Severity = domain.HighSeverity
	cve.Content.Matches = []v1beta1.Match{match}
	return cve, err
}

func TestScanService_ScanCVE_ReportTimestampReevaluation(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			repo := repositories.NewFakeAPIServerStorage("storage")
			platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-db-1")}
			scanner := &timestampTestScanner{dbVersion: "db-1", reportTime: reportTimeForTest()}
			s, sbomVer, cveVer, dbVer, ctx := newScanCVETestService(t, platform, repo, scanner)
			wantFirstTime := reportTimeForTest()
			if legacy {
				wantFirstTime = time.Time{}
				require.NoError(t, repo.StoreCVE(ctx, domain.CVEManifest{
					Name: "imageSlug", SBOMCreatorVersion: sbomVer, CVEScannerVersion: cveVer, CVEDBVersion: dbVer,
					Annotations: map[string]string{helpersv1.ToolVersionMetadataKey: sbomVer},
					Content:     &v1beta1.GrypeDocument{Matches: []v1beta1.Match{matchForTest("CVE-db-1")}},
				}, false))
			}
			require.NoError(t, s.ScanCVE(ctx))
			first, err := repo.GetCVE(ctx, "imageSlug", sbomVer, cveVer, dbVer)
			require.NoError(t, err)
			assert.Equal(t, wantFirstTime, first.ReportCreatedAt)
			require.NotNil(t, first.Content)
			require.Len(t, first.Content.IgnoredMatches, 1, "exception-only legacy rewrite must retain an unknown time")
			wantCalls := 1
			if legacy {
				wantCalls = 0
			}
			assert.Equal(t, wantCalls, scanner.calls)
			// The fake API server does not assign identity metadata automatically.
			raw, err := repo.StorageClient.VulnerabilityManifests("storage").Get(ctx, "imageSlug", metav1.GetOptions{})
			require.NoError(t, err)
			raw.UID = "persistent-report"
			raw.CreationTimestamp = metav1.NewTime(reportTimeForTest().Add(-24 * time.Hour))
			_, err = repo.StorageClient.VulnerabilityManifests("storage").Update(ctx, raw, metav1.UpdateOptions{})
			require.NoError(t, err)

			// A DB version miss must evaluate again, rather than retimestamp a cache hit.
			scanner.dbVersion = "db-2"
			scanner.reportTime = reportTimeForTest().Add(24 * time.Hour)
			require.NoError(t, s.ScanCVE(ctx))
			assert.Equal(t, wantCalls+1, scanner.calls)
			after, err := repo.StorageClient.VulnerabilityManifests("storage").Get(ctx, "imageSlug", metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, raw.UID, after.UID)
			assert.Equal(t, raw.CreationTimestamp, after.CreationTimestamp)
			assert.Equal(t, scanner.reportTime, after.Spec.Metadata.Report.CreatedAt.Time)
			assert.Equal(t, "db-2", after.Spec.Metadata.Tool.DatabaseVersion)
			assert.Equal(t, []string{"CVE-db-2"}, matchIDs(after.Spec.Payload.Matches))
			summary, err := repo.GetCVESummary(ctx)
			require.NoError(t, err)
			require.NotNil(t, summary)
			assert.Equal(t, after.Name, summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
			assert.Equal(t, int64(len(after.Spec.Payload.Matches)), summary.Spec.Severities.High.All)
			require.Len(t, platform.submitted, 2)
			assert.Equal(t, wantFirstTime, platform.submitted[0].ReportCreatedAt)
			assert.Equal(t, scanner.reportTime, platform.submitted[1].ReportCreatedAt)
		})
	}
}

func TestScanService_ScanCVE_ReportTimestampSurvivesUploadFailure(t *testing.T) {
	repo := repositories.NewFakeAPIServerStorage("storage")
	platform := &recordingPlatform{submitErr: errors.New("upload unavailable")}
	scanner := &timestampTestScanner{dbVersion: "db-1", reportTime: reportTimeForTest()}
	s, sbomVer, cveVer, dbVer, ctx := newScanCVETestService(t, platform, repo, scanner)
	err := s.ScanCVE(ctx)
	require.ErrorContains(t, err, "upload unavailable")
	var scanErr *domain.ScanError
	require.ErrorAs(t, err, &scanErr)
	assert.Equal(t, scanfailure.ReasonResultUploadFailed, scanErr.Reason)
	stored, err := repo.GetCVE(ctx, "imageSlug", sbomVer, cveVer, dbVer)
	require.NoError(t, err)
	require.NotNil(t, stored.Content)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt)
	assert.Equal(t, []string{"CVE-db-1"}, matchIDs(stored.Content.Matches))
	require.Len(t, platform.submitted, 1)
	assert.Equal(t, stored.ReportCreatedAt, platform.submitted[0].ReportCreatedAt)
	summary, err := repo.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, summary)
	assert.Equal(t, stored.Name, summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
	assert.Equal(t, int64(1), summary.Spec.Severities.High.All)
}

func matchForTest(id string) v1beta1.Match {
	return v1beta1.Match{Vulnerability: v1beta1.Vulnerability{VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: id}}}
}

func ignoredMatchForTest(id string) v1beta1.IgnoredMatch {
	return v1beta1.IgnoredMatch{
		Match:              matchForTest(id),
		AppliedIgnoreRules: []v1beta1.IgnoreRule{{Vulnerability: id, SourceKind: "SecurityException"}},
	}
}

func exceptionPolicyForTest(id string) domain.CVEExceptions {
	return domain.CVEExceptions{{
		PolicyType:            "vulnerabilityExceptionPolicy",
		Actions:               []armotypes.VulnerabilityExceptionPolicyActions{armotypes.Ignore},
		VulnerabilityPolicies: []armotypes.VulnerabilityPolicy{{Name: id}},
	}}
}

// newScanCVETestService builds a ScanService over in-memory storage with a configurable platform
// and CVE repository/scanner, returning the service, the version strings needed to seed/read a
// CVE manifest, and a validated context.
func newScanCVETestService(t *testing.T, platform ports.Platform, cveRepo ports.CVERepository, cveScanner ports.CVEScanner) (*ScanService, string, string, string, context.Context) {
	return newScanCVETestServiceVEX(t, platform, cveRepo, cveScanner, false)
}

func newScanCVETestServiceVEX(t *testing.T, platform ports.Platform, cveRepo ports.CVERepository, cveScanner ports.CVEScanner, vexGeneration bool) (*ScanService, string, string, string, context.Context) {
	sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
	if cveScanner == nil {
		cveScanner = adapters.NewMockCVEAdapter()
	}
	s := NewScanService(sbomAdapter, repositories.NewMemoryStorage(false, false), cveScanner, cveRepo, platform, adapters.NewMockRelevancyAdapter(), true, vexGeneration, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)
	workload := domain.ScanCommand{
		ImageSlug:     "imageSlug",
		ContainerName: "kube-proxy",
		ImageHash:     "k8s.gcr.io/kube-proxy@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137",
		Wlid:          "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy",
	}
	var err error
	ctx, err = s.ValidateScanCVE(ctx, workload)
	require.NoError(t, err)
	return s, sbomAdapter.Version(), cveScanner.Version(), cveScanner.DBVersion(ctx), ctx
}

func seedCachedCVEManifest(t *testing.T, repo ports.CVERepository, name, sbomCreatorVersion, cveScannerVersion, cveDBVersion string, ctx context.Context, content *v1beta1.GrypeDocument) {
	require.NoError(t, repo.StoreCVE(ctx, domain.CVEManifest{
		Name:               name,
		ReportCreatedAt:    reportTimeForTest(),
		SBOMCreatorVersion: sbomCreatorVersion,
		CVEScannerVersion:  cveScannerVersion,
		CVEDBVersion:       cveDBVersion,
		Content:            content,
	}, false))
}

func matchIDs(matches []v1beta1.Match) []string {
	var ids []string
	for _, m := range matches {
		ids = append(ids, m.Vulnerability.ID)
	}
	return ids
}

// TestScanService_ScanCVE_CacheHit_DeletedExceptionRestoresSuppressedMatch is a regression test
// for the cached-manifest poisoning bug: deleting a SecurityException must un-suppress the
// finding on the next cache hit, and the backend must receive the unfiltered manifest.
func TestScanService_ScanCVE_CacheHit_DeletedExceptionRestoresSuppressedMatch(t *testing.T) {
	platform := &recordingPlatform{}
	repo := repositories.NewMemoryStorage(false, false)
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, repo, nil)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches:        []v1beta1.Match{matchForTest("CVE-B")},
		IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	require.NotNil(t, stored.Content)
	assert.Contains(t, matchIDs(stored.Content.Matches), "CVE-A", "deleted exception must restore the suppressed match")
	assert.Len(t, stored.Content.IgnoredMatches, 0)

	require.Len(t, platform.submitted, 1, "cache hit must still submit the manifest to the backend")
	assert.Contains(t, matchIDs(platform.submitted[0].Content.Matches), "CVE-A", "backend must receive the unfiltered manifest on a cache hit")
}

func TestScanService_ScanCVE_CacheHit_AddedExceptionSuppresses(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	repo := repositories.NewMemoryStorage(false, false)
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, repo, nil)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches: []v1beta1.Match{matchForTest("CVE-A"), matchForTest("CVE-B")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	require.Len(t, stored.Content.IgnoredMatches, 1)
	assert.Equal(t, "CVE-A", stored.Content.IgnoredMatches[0].Match.Vulnerability.ID)
}

func TestScanService_ScanCVE_CacheHit_UnchangedExceptionSkipsRewrite(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	inner := repositories.NewMemoryStorage(false, false)
	counting := &countingCVERepository{CVERepository: inner}
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, counting, nil)
	seedCachedCVEManifest(t, inner, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches:        []v1beta1.Match{matchForTest("CVE-B")},
		IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	assert.Zero(t, counting.storeCVECalls, "an unchanged exception set must not rewrite the cached manifest")
	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	require.Len(t, stored.Content.IgnoredMatches, 1)
	assert.Equal(t, "CVE-A", stored.Content.IgnoredMatches[0].Match.Vulnerability.ID)
}

// A cache hit belongs to an image, but the summary belongs to a workload/container.
// Use the API-server repository so replacing that stable summary (including its
// references and counts) is tested, not just a StoreCVESummary invocation.
func TestScanService_CacheHit_RefreshesWorkloadSummary(t *testing.T) {
	for _, flow := range []string{"ScanCVE", "ScanRegistry"} {
		for _, tc := range []struct {
			name              string
			missingSummary    bool
			sameImage         bool
			zeroFindings      bool
			suppressed        bool
			deletedException  bool
			missingRelevancy  bool
			outdatedRelevancy bool
			runtimeSuppressed bool
			runtimeWriteErr   error
			exceptionErr      error
		}{
			{name: "upgraded image"},
			{name: "missing summary", missingSummary: true},
			{name: "zero findings", zeroFindings: true},
			{name: "unchanged exception", suppressed: true},
			{name: "same image preserves relevancy", sameImage: true},
			{name: "runtime exception no longer applies", sameImage: true, runtimeSuppressed: true},
			{name: "runtime write fails", sameImage: true, runtimeSuppressed: true, runtimeWriteErr: errors.New("runtime update rejected")},
			{name: "degraded lookup retains runtime exception", sameImage: true, runtimeSuppressed: true, suppressed: true, exceptionErr: domain.ErrExceptionsDegraded},
			{name: "same image missing relevancy", sameImage: true, missingRelevancy: true},
			{name: "same image outdated relevancy", sameImage: true, outdatedRelevancy: true},
			{name: "changed exceptions invalidate relevancy", sameImage: true, suppressed: true, deletedException: true},
			{name: "failed exceptions preserve stored counts", suppressed: true, exceptionErr: errors.New("exception lookup failed")},
			{name: "degraded exceptions preserve stored counts", suppressed: true, exceptionErr: domain.ErrExceptionsDegraded},
			{name: "degraded exceptions refresh unchanged complete image", exceptionErr: domain.ErrExceptionsDegraded},
			{name: "degraded exceptions preserve same-image relevancy", sameImage: true, suppressed: true, exceptionErr: domain.ErrExceptionsDegraded},
		} {
			t.Run(flow+"/"+tc.name, func(t *testing.T) {
				platform := &recordingPlatform{getExceptionsErr: tc.exceptionErr}
				if tc.suppressed && !tc.deletedException && tc.exceptionErr == nil {
					platform.exceptions = exceptionPolicyForTest("CVE-A")
				}
				repo := repositories.NewFakeAPIServerStorage("custom-storage")
				counting := &countingCVERepository{CVERepository: repo}
				s, sbomVer, cveVer, dbVer, ctx := newScanCVETestService(t, platform, counting, nil)
				ctx = addTimestamp(ctx)
				critical := matchForTest("CVE-A")
				critical.Vulnerability.Severity = domain.CriticalSeverity
				high := matchForTest("CVE-B")
				high.Vulnerability.Severity = domain.HighSeverity
				current := domain.CVEManifest{
					ReportCreatedAt: reportTimeForTest(),
					Name:            "imageSlug", SBOMCreatorVersion: sbomVer, CVEScannerVersion: cveVer, CVEDBVersion: dbVer,
					Annotations: map[string]string{helpersv1.ToolVersionMetadataKey: sbomVer},
					Content:     &v1beta1.GrypeDocument{Matches: []v1beta1.Match{high}},
				}
				if tc.zeroFindings {
					current.Content.Matches = nil
				}
				if tc.suppressed {
					ignored := ignoredMatchForTest("CVE-A")
					ignored.Match = critical
					current.Content.IgnoredMatches = []v1beta1.IgnoredMatch{ignored}
				}
				relevant := current
				relevant.Name = "runtime-findings"
				relevant.Content = &v1beta1.GrypeDocument{Matches: []v1beta1.Match{high}}
				if tc.runtimeSuppressed {
					// Another workload refreshed the image cache. The runtime
					// report still reflects an older exception for CVE-B.
					ignored := ignoredMatchForTest("CVE-B")
					ignored.Match = high
					relevant.Content = &v1beta1.GrypeDocument{IgnoredMatches: []v1beta1.IgnoredMatch{ignored}}
				}
				if tc.outdatedRelevancy {
					relevant.CVEDBVersion = "old-db"
				}
				if !tc.missingRelevancy {
					require.NoError(t, repo.StoreCVE(ctx, relevant, true))
				}
				if !tc.missingSummary {
					previous := current
					if !tc.sameImage {
						previous.Name = "previous-image"
						previous.Content = &v1beta1.GrypeDocument{Matches: []v1beta1.Match{critical}}
					}
					require.NoError(t, repo.StoreCVESummary(ctx, previous, relevant, true))
					// Simulate a summary written before the namespace-reference fix.
					legacy, err := repo.GetCVESummary(ctx)
					require.NoError(t, err)
					legacy.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Namespace = "kube-system"
					legacy.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Namespace = "kube-system"
					_, err = repo.StorageClient.VulnerabilityManifestSummaries("kube-system").Update(ctx, legacy, metav1.UpdateOptions{})
					require.NoError(t, err)
				}
				require.NoError(t, repo.StoreCVE(ctx, current, false))
				// No old image manifest exists. The new image must be a real cache hit.
				cached, err := repo.GetCVE(ctx, current.Name, sbomVer, cveVer, dbVer)
				require.NoError(t, err)
				require.NotNil(t, cached.Content)
				scan := s.ScanCVE
				if flow == "ScanRegistry" {
					scan = s.ScanRegistry
				}
				if tc.runtimeWriteErr != nil {
					failing := &failingResultRepository{CVERepository: counting, manifestErr: tc.runtimeWriteErr, onlyRelevant: true}
					s.cveRepository = failing
					require.ErrorIs(t, scan(ctx), tc.runtimeWriteErr)
					assert.Zero(t, failing.summaryCalls, "must not publish counts for an unsaved runtime report")
					return
				}
				require.NoError(t, scan(ctx))
				summary, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				require.NotNil(t, summary)
				assert.Equal(t, "daemonset.kube-proxy-kube-proxy-f0b05637a2a0d8e4", summary.Name)
				assert.Equal(t, "kube-system", summary.Namespace)
				ref := summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj
				assert.Equal(t, current.Name, ref.Name)
				assert.Equal(t, "custom-storage", ref.Namespace)
				assert.Equal(t, "vulnerabilitymanifests", ref.Kind)
				referenced, err := repo.StorageClient.VulnerabilityManifests(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
				require.NoError(t, err, "the published reference must resolve")
				assert.Equal(t, current.ReportCreatedAt, referenced.Spec.Metadata.Report.CreatedAt.Time)
				wantHigh := int64(1)
				if tc.zeroFindings {
					wantHigh = 0
				}
				wantCritical := int64(0)
				if tc.deletedException {
					wantCritical = 1
				}
				assert.Equal(t, wantHigh, summary.Spec.Severities.High.All)
				assert.Equal(t, wantCritical, summary.Spec.Severities.Critical.All)
				if tc.sameImage && !tc.missingRelevancy && !tc.outdatedRelevancy && !tc.deletedException {
					wantRelevant := int64(1)
					if tc.runtimeSuppressed && tc.exceptionErr != nil {
						wantRelevant = 0
					}
					assert.Equal(t, wantRelevant, summary.Spec.Severities.High.Relevant)
					relevantRef := summary.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj
					assert.Equal(t, relevant.Name, relevantRef.Name)
					assert.Equal(t, "custom-storage", relevantRef.Namespace)
					runtimeReport, err := repo.StorageClient.VulnerabilityManifests(relevantRef.Namespace).Get(ctx, relevantRef.Name, metav1.GetOptions{})
					require.NoError(t, err)
					assert.True(t, runtimeReport.Spec.Metadata.WithRelevancy)
					assert.Equal(t, relevant.ReportCreatedAt, runtimeReport.Spec.Metadata.Report.CreatedAt.Time)
					// This runtime fixture contains only one high finding.
					assert.Equal(t, summary.Spec.Severities.High.Relevant, int64(len(runtimeReport.Spec.Payload.Matches)))
					assert.Len(t, runtimeReport.Spec.Payload.IgnoredMatches, 1-int(wantRelevant))
				} else {
					assert.Empty(t, summary.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name)
					assert.Zero(t, summary.Spec.Severities.High.Relevant)
				}
				if tc.runtimeSuppressed && tc.exceptionErr == nil {
					assert.Equal(t, 1, counting.storeCVECalls, "only the stale runtime report needs updating")
				} else if !tc.deletedException {
					assert.Zero(t, counting.storeCVECalls, "refreshing a summary must not rewrite an unchanged manifest")
				}
				require.Len(t, platform.submitted, 1)
				if tc.suppressed {
					assert.Contains(t, matchIDs(platform.submitted[0].Content.Matches), "CVE-A", "backend still receives unfiltered findings")
				}
				if tc.runtimeSuppressed && tc.exceptionErr == nil {
					// A degraded retry must preserve both the report and its counts.
					platform.getExceptionsErr = domain.ErrExceptionsDegraded
					require.NoError(t, scan(ctx))
					after, err := repo.GetCVESummary(ctx)
					require.NoError(t, err)
					require.NotNil(t, after)
					require.Equal(t, int64(1), after.Spec.Severities.High.Relevant)
					runtimeReport, err := repo.GetCVE(ctx, relevant.Name, sbomVer, cveVer, dbVer)
					require.NoError(t, err)
					require.Empty(t, runtimeReport.Content.IgnoredMatches)
					assert.Equal(t, []string{"CVE-B"}, matchIDs(runtimeReport.Content.Matches))
				}
			})
		}
	}
}

// Workloads can share the name of a summary, and the image too. What was found at runtime for one
// of them says nothing about the other.
func TestScanService_ScanCVE_CacheHit_IgnoresRelevancyOfAnotherWorkload(t *testing.T) {
	x := strings.Repeat("a", 62)
	stored := domain.ScanCommand{ImageSlug: "imageSlug", ContainerName: "a-b", Wlid: "wlid://cluster-minikube/namespace-default/pod-x"}
	for _, tc := range []struct {
		name          string
		stored        domain.ScanCommand
		wlid          string
		container     string
		annotations   bool
		rollbackStub  bool
		rollbackImage string
		staleRuntime  bool
		readFailure   bool
		wantRelevant  int64
	}{
		{name: "same workload", stored: stored, wlid: stored.Wlid, container: "a-b", annotations: true, wantRelevant: 1},
		{name: "rollback stub at legacy key", stored: stored, wlid: stored.Wlid, container: "a-b", annotations: true, rollbackStub: true, wantRelevant: 1},
		{name: "rollback image only", stored: stored, wlid: stored.Wlid, container: "a-b", annotations: true, rollbackImage: "imageSlug", wantRelevant: 1},
		{name: "rollback alternate read failure", stored: stored, wlid: stored.Wlid, container: "a-b", annotations: true, rollbackImage: "imageSlug", readFailure: true},
		{name: "rollback stale runtime", stored: stored, wlid: stored.Wlid, container: "a-b", annotations: true, rollbackImage: "imageSlug", staleRuntime: true},
		{name: "rollback different image", stored: stored, wlid: stored.Wlid, container: "a-b", annotations: true, rollbackImage: "other"},
		{name: "same workload, other spelling", stored: stored, wlid: "wlid://cluster-Minikube-2/namespace-default/Pod-X", container: "A-B", annotations: true, wantRelevant: 1},
		{name: "other workload", stored: stored, wlid: "wlid://cluster-minikube/namespace-default/pod-x-a", container: "b", annotations: true},
		{name: "other workload with a long name", stored: domain.ScanCommand{ImageSlug: "imageSlug", ContainerName: "a-b", Wlid: "wlid://cluster-minikube/namespace-default/pod-" + x},
			wlid: "wlid://cluster-minikube/namespace-default/pod-" + x + "-a", container: "b", annotations: true},
		{name: "unknown workload", stored: stored, wlid: stored.Wlid, container: "a-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := repositories.NewFakeAPIServerStorage("kubescape")
			s, sbomVer, cveVer, dbVer, ctx := newScanCVETestService(t, &recordingPlatform{}, repo, nil)
			high := matchForTest("CVE-A")
			high.Vulnerability.Severity = domain.HighSeverity
			cve := domain.CVEManifest{
				Name: "imageSlug", SBOMCreatorVersion: sbomVer, CVEScannerVersion: cveVer, CVEDBVersion: dbVer,
				Annotations: map[string]string{helpersv1.ToolVersionMetadataKey: sbomVer},
				Content:     &v1beta1.GrypeDocument{Matches: []v1beta1.Match{high}},
			}
			relevant := cve
			relevant.Name = "runtime"
			if tc.staleRuntime {
				relevant.CVEDBVersion = "old-db"
			}
			storedCtx := addTimestamp(enrichContext(ctx, tc.stored, s.Version()))
			require.NoError(t, repo.StoreCVE(storedCtx, cve, false))
			require.NoError(t, repo.StoreCVE(storedCtx, relevant, true))
			require.NoError(t, repo.StoreCVESummary(storedCtx, cve, relevant, true))
			if tc.rollbackStub || tc.rollbackImage != "" {
				// An older writer only knows the legacy name. It can create
				// a status-only stub or an image report without runtime data.
				summaries := repo.StorageClient.VulnerabilityManifestSummaries("default")
				legacy := &v1beta1.VulnerabilityManifestSummary{
					ObjectMeta: metav1.ObjectMeta{Name: "pod-x-a-b", Namespace: "default", Annotations: map[string]string{
						helpersv1.WlidMetadataKey:          tc.stored.Wlid,
						helpersv1.ContainerNameMetadataKey: tc.stored.ContainerName,
					}},
				}
				if tc.rollbackStub {
					legacy.Annotations[helpersv1.StatusMetadataKey] = helpersv1.UnsupportedSchema
				} else {
					legacy.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name = tc.rollbackImage
				}
				_, err := summaries.Create(ctx, legacy, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			if !tc.annotations {
				summary, err := repo.GetCVESummary(storedCtx)
				require.NoError(t, err)
				// An old report at the ambiguous legacy key may lack identity.
				summaries := repo.StorageClient.VulnerabilityManifestSummaries(summary.Namespace)
				require.NoError(t, summaries.Delete(ctx, summary.Name, metav1.DeleteOptions{}))
				summary.Name = "pod-x-a-b"
				summary.ResourceVersion = ""
				summary.Annotations = nil
				_, err = summaries.Create(ctx, summary, metav1.CreateOptions{})
				require.NoError(t, err)
			}

			scanned := domain.ScanCommand{ImageSlug: "imageSlug", ContainerName: tc.container, Wlid: tc.wlid}
			ctx = addTimestamp(enrichContext(ctx, scanned, s.Version()))
			if tc.readFailure {
				alternate, err := repositories.GetCVESummaryK8sResourceName(ctx)
				require.NoError(t, err)
				before, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				require.NotNil(t, before)
				client := repo.StorageClient.(*fakespdxv1beta1.FakeSpdxV1beta1)
				client.PrependReactor("get", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
					if action.(k8stesting.GetAction).GetName() == alternate {
						return true, nil, domain.ErrMockError
					}
					return false, nil, nil
				})
				require.ErrorIs(t, s.ScanCVE(ctx), domain.ErrMockError)
				after, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				require.Equal(t, before, after)
				return
			}
			require.NoError(t, s.ScanCVE(ctx))

			got, err := repo.GetCVESummary(ctx)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, tc.wlid, got.Annotations[helpersv1.WlidMetadataKey])
			assert.Equal(t, int64(1), got.Spec.Severities.High.All)
			assert.Equal(t, tc.wantRelevant, got.Spec.Severities.High.Relevant)
			assert.Equal(t, tc.wantRelevant == 1, got.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name == relevant.Name)
			if tc.rollbackStub {
				assert.NotEqual(t, "pod-x-a-b", got.Name)
			}
			if tc.rollbackImage != "" {
				legacy, err := repo.StorageClient.VulnerabilityManifestSummaries("default").Get(ctx, "pod-x-a-b", metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, tc.wantRelevant, legacy.Spec.Severities.High.Relevant)
			}
			if tc.name == "other workload" {
				first, err := repo.GetCVESummary(storedCtx)
				require.NoError(t, err)
				require.NotNil(t, first)
				require.NotEqual(t, got.Name, first.Name)
				require.Equal(t, relevant.Name, first.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name)
				require.Equal(t, int64(1), first.Spec.Severities.High.Relevant)
			}
		})
	}
}

type summaryTestScanner struct {
	fakeCVEScanner
	names []string
}

func (s *summaryTestScanner) ScanSBOM(ctx context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	s.names = append(s.names, sbom.Name)
	cve, err := s.fakeCVEScanner.ScanSBOM(ctx, sbom)
	cve.Annotations = sbom.Annotations
	cve.Labels = sbom.Labels
	cve.ReportCreatedAt = reportTimeForTest().Add(time.Hour)
	for i := range cve.Content.Matches {
		cve.Content.Matches[i].Vulnerability.Severity = domain.HighSeverity
	}
	return cve, err
}

func TestScanService_ScanCP_CacheHit_RefreshesWorkloadSummary(t *testing.T) {
	repo := repositories.NewFakeAPIServerStorage("custom-storage")
	scanner := &summaryTestScanner{}
	s, sbomVer, cveVer, dbVer, ctx := newScanCVETestService(t, &recordingPlatform{}, repo, scanner)
	workload := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	const imageTag = "k8s.gcr.io/kube-proxy:v1.24.3"
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString("apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
	require.NoError(t, err)
	slug, err := names.ImageInfoToSlug(tools.NormalizeReference(imageTag), workload.ImageHash)
	require.NoError(t, err)
	workload.ImageSlug = slug
	workload.Args = map[string]interface{}{domain.ArgsName: "profile", domain.ArgsNamespace: "kube-system"}
	ctx = addTimestamp(enrichContext(ctx, workload, s.Version()))
	s.relevancyProvider = stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
		Wlid: workload.Wlid, ImageTag: imageTag, ImageID: workload.ImageHash,
		ContainerName: workload.ContainerName, InstanceID: instanceID,
		RelevantFiles: mapset.NewSet[string](), Labels: map[string]string{}, Completion: helpersv1.Full,
	}}}
	high := matchForTest("CVE-B")
	high.Vulnerability.Severity = domain.HighSeverity
	cve := domain.CVEManifest{
		ReportCreatedAt: reportTimeForTest(),
		Name:            slug, SBOMCreatorVersion: sbomVer, CVEScannerVersion: cveVer, CVEDBVersion: dbVer,
		Annotations: map[string]string{helpersv1.ToolVersionMetadataKey: sbomVer},
		Content:     &v1beta1.GrypeDocument{Matches: []v1beta1.Match{high}},
	}
	previous := cve
	previous.Name = "previous-image"
	require.NoError(t, repo.StoreCVESummary(ctx, previous, domain.CVEManifest{}, false))
	require.NoError(t, repo.StoreCVE(ctx, cve, false))
	require.NoError(t, s.ScanCP(ctx))
	summary, err := repo.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, summary)
	runtimeName, err := instanceID.GetSlug(false)
	require.NoError(t, err)
	assert.Equal(t, []string{runtimeName}, scanner.names, "only the relevancy SBOM needs matching on a cache hit")
	assert.Equal(t, slug, summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
	assert.Equal(t, runtimeName, summary.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name)
	assert.Equal(t, "custom-storage", summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Namespace)
	assert.Equal(t, "custom-storage", summary.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Namespace)
	assert.Equal(t, int64(1), summary.Spec.Severities.High.All)
	assert.Equal(t, int64(2), summary.Spec.Severities.High.Relevant)
	runtimeReport, err := repo.StorageClient.VulnerabilityManifests("custom-storage").Get(ctx, runtimeName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest().Add(time.Hour), runtimeReport.Spec.Metadata.Report.CreatedAt.Time)
	imageReport, err := repo.GetCVE(ctx, slug, sbomVer, cveVer, dbVer)
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), imageReport.ReportCreatedAt)
	// A later image-only cache hit must retain the runtime result ScanCP just stored.
	require.NoError(t, s.ScanCVE(ctx))
	after, err := repo.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, after)
	assert.Equal(t, summary.Spec, after.Spec)
}

type cachedSummaryFailureRepository struct {
	ports.CVERepository
	failure string
	writes  int
}

func (r *cachedSummaryFailureRepository) GetCVESummary(ctx context.Context) (*v1beta1.VulnerabilityManifestSummary, error) {
	if r.failure == "summary lookup" {
		return nil, domain.ErrMockError
	}
	return r.CVERepository.GetCVESummary(ctx)
}

func (r *cachedSummaryFailureRepository) GetCVE(ctx context.Context, name, sbomVersion, scannerVersion, dbVersion string) (domain.CVEManifest, error) {
	if r.failure == "relevancy lookup" && name == "runtime" {
		return domain.CVEManifest{}, domain.ErrMockError
	}
	return r.CVERepository.GetCVE(ctx, name, sbomVersion, scannerVersion, dbVersion)
}

func (r *cachedSummaryFailureRepository) StoreCVESummary(ctx context.Context, cve, cvep domain.CVEManifest, withRelevancy bool) error {
	r.writes++
	if r.failure == "summary write" {
		return domain.ErrMockError
	}
	return r.CVERepository.StoreCVESummary(ctx, cve, cvep, withRelevancy)
}

func TestScanService_CacheHit_SummaryRefreshFailureIsReported(t *testing.T) {
	for _, failure := range []string{"summary lookup", "relevancy lookup", "summary write"} {
		t.Run(failure, func(t *testing.T) {
			inner := repositories.NewFakeAPIServerStorage("kubescape")
			repo := &cachedSummaryFailureRepository{CVERepository: inner, failure: failure}
			platform := &recordingPlatform{}
			s, sbomVer, cveVer, dbVer, ctx := newScanCVETestService(t, platform, repo, nil)
			ctx = addTimestamp(ctx)
			cve := domain.CVEManifest{
				Name: "imageSlug", SBOMCreatorVersion: sbomVer, CVEScannerVersion: cveVer, CVEDBVersion: dbVer,
				Annotations: map[string]string{helpersv1.ToolVersionMetadataKey: sbomVer},
				Content:     &v1beta1.GrypeDocument{Matches: []v1beta1.Match{matchForTest("CVE-A")}},
			}
			cvep := cve
			cvep.Name = "runtime"
			require.NoError(t, inner.StoreCVE(ctx, cve, false))
			require.NoError(t, inner.StoreCVE(ctx, cvep, true))
			require.NoError(t, inner.StoreCVESummary(ctx, cve, cvep, true))
			before, err := inner.GetCVESummary(ctx)
			require.NoError(t, err)
			err = s.ScanCVE(ctx)
			require.ErrorIs(t, err, domain.ErrMockError)
			var scanErr *domain.ScanError
			require.ErrorAs(t, err, &scanErr)
			assert.Equal(t, ReasonResultStorageFailed, scanErr.Reason)
			after, err := inner.GetCVESummary(ctx)
			require.NoError(t, err)
			assert.Equal(t, before, after, "a transient failure must not discard existing relevancy")
			if failure == "summary write" {
				assert.Equal(t, 1, repo.writes)
			} else {
				assert.Zero(t, repo.writes)
			}
			assert.Len(t, platform.submitted, 1, "cloud upload remains independent of local storage")
		})
	}
}

func TestScanService_ScanCVE_CacheHit_ExceptionFetchFailureDoesNotWipe(t *testing.T) {
	platform := &recordingPlatform{getExceptionsErr: errors.New("backend unreachable")}
	repo := repositories.NewMemoryStorage(false, false)
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, repo, nil)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches:        []v1beta1.Match{matchForTest("CVE-B")},
		IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	require.Len(t, stored.Content.IgnoredMatches, 1, "a failed exception fetch must not wipe filtering from the stored manifest")
	assert.Equal(t, "CVE-A", stored.Content.IgnoredMatches[0].Match.Vulnerability.ID)
}

// TestScanService_ScanCVE_CacheHit_ExpiredOnFixRestoresFixedMatch is the reproduction matthyx
// provided during review: an ExpiredOnFix policy suppresses only the matches of a CVE whose
// Fix.State != "fixed". When one CVE hits two packages with different fix states, the ignored-ID
// set stays identical while the ignored-match set changes, so change detection must be keyed by
// match identity, not CVE ID.
func TestScanService_ScanCVE_CacheHit_ExpiredOnFixRestoresFixedMatch(t *testing.T) {
	fixedMatch := matchForTest("CVE-X")
	fixedMatch.Artifact = v1beta1.GrypePackage{Name: "pkgA", Version: "1.0.0"}
	fixedMatch.Vulnerability.Fix = v1beta1.Fix{State: "fixed", Versions: []string{"1.0.1"}}

	unfixedMatch := matchForTest("CVE-X")
	unfixedMatch.Artifact = v1beta1.GrypePackage{Name: "pkgB", Version: "2.0.0"}
	unfixedMatch.Vulnerability.Fix = v1beta1.Fix{State: "not-fixed"}

	expiredOnFix := true
	platform := &recordingPlatform{exceptions: domain.CVEExceptions{{
		PolicyType:            "vulnerabilityExceptionPolicy",
		Actions:               []armotypes.VulnerabilityExceptionPolicyActions{armotypes.Ignore},
		VulnerabilityPolicies: []armotypes.VulnerabilityPolicy{{Name: "CVE-X"}},
		ExpiredOnFix:          &expiredOnFix,
	}}}
	repo := repositories.NewMemoryStorage(false, false)
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, repo, nil)

	// cached: both matches suppressed by the earlier, wider policy (no ExpiredOnFix)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		IgnoredMatches: []v1beta1.IgnoredMatch{
			{Match: fixedMatch, AppliedIgnoreRules: []v1beta1.IgnoreRule{{Vulnerability: "CVE-X", SourceKind: "SecurityException"}}},
			{Match: unfixedMatch, AppliedIgnoreRules: []v1beta1.IgnoreRule{{Vulnerability: "CVE-X", SourceKind: "SecurityException"}}},
		},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	require.Len(t, stored.Content.Matches, 1, "pkgA (fixed) must be restored into Matches")
	assert.Equal(t, "pkgA", stored.Content.Matches[0].Artifact.Name)
	require.Len(t, stored.Content.IgnoredMatches, 1)
	assert.Equal(t, "pkgB", stored.Content.IgnoredMatches[0].Match.Artifact.Name)
}

// TestScanService_ScanCVE_CacheHit_ExpiredOnFixWideningPersistsSuppression is the mirror case:
// widening the exception (dropping ExpiredOnFix) must suppress the previously-visible fixed match.
func TestScanService_ScanCVE_CacheHit_ExpiredOnFixWideningPersistsSuppression(t *testing.T) {
	fixedMatch := matchForTest("CVE-X")
	fixedMatch.Artifact = v1beta1.GrypePackage{Name: "pkgA", Version: "1.0.0"}
	fixedMatch.Vulnerability.Fix = v1beta1.Fix{State: "fixed", Versions: []string{"1.0.1"}}

	unfixedMatch := matchForTest("CVE-X")
	unfixedMatch.Artifact = v1beta1.GrypePackage{Name: "pkgB", Version: "2.0.0"}
	unfixedMatch.Vulnerability.Fix = v1beta1.Fix{State: "not-fixed"}

	// new, wider policy: no ExpiredOnFix → both pkgA and pkgB suppressed
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-X")}
	repo := repositories.NewMemoryStorage(false, false)
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, repo, nil)

	// cached: only pkgB was suppressed under the earlier ExpiredOnFix policy
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches: []v1beta1.Match{fixedMatch},
		IgnoredMatches: []v1beta1.IgnoredMatch{
			{Match: unfixedMatch, AppliedIgnoreRules: []v1beta1.IgnoreRule{{Vulnerability: "CVE-X", SourceKind: "SecurityException"}}},
		},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	assert.Empty(t, stored.Content.Matches, "widening the exception must suppress pkgA too")
	require.Len(t, stored.Content.IgnoredMatches, 2)
}

// TestScanService_ScanCVE_CacheHit_DegradedFetchDoesNotPersistRemoval verifies Blocker 1: a
// transient SecurityException CRD list failure (ErrExceptionsDegraded, partial set) must not be
// mistaken for an exception deletion and wipe suppression from the stored manifest.
func TestScanService_ScanCVE_CacheHit_DegradedFetchDoesNotPersistRemoval(t *testing.T) {
	platform := &recordingPlatform{
		exceptions:       domain.CVEExceptions{}, // partial set: CVE-A exception missing (CRD list failed)
		getExceptionsErr: domain.ErrExceptionsDegraded,
	}
	repo := repositories.NewMemoryStorage(false, false)
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, repo, nil)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches:        []v1beta1.Match{matchForTest("CVE-B")},
		IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	require.Len(t, stored.Content.IgnoredMatches, 1, "a degraded fetch must not persist an apparent removal")
	assert.Equal(t, "CVE-A", stored.Content.IgnoredMatches[0].Match.Vulnerability.ID)
}

// TestScanService_ScanCVE_CacheHit_DegradedFetchPersistsAddition verifies that a purely additive
// change is persisted even when the exception set is incomplete.
func TestScanService_ScanCVE_CacheHit_DegradedFetchPersistsAddition(t *testing.T) {
	platform := &recordingPlatform{
		exceptions:       exceptionPolicyForTest("CVE-A"), // partial set still includes CVE-A
		getExceptionsErr: domain.ErrExceptionsDegraded,
	}
	repo := repositories.NewMemoryStorage(false, false)
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestService(t, platform, repo, nil)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches: []v1beta1.Match{matchForTest("CVE-A"), matchForTest("CVE-B")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt, "exception reconciliation must preserve the evaluation time")
	require.Len(t, stored.Content.IgnoredMatches, 1, "a purely additive change must be persisted even when degraded")
	assert.Equal(t, "CVE-A", stored.Content.IgnoredMatches[0].Match.Vulnerability.ID)
}

// TestScanService_ScanCVE_CacheMiss_UnfilteredToBackend guards the primary path: a fresh scan
// stores the exception-filtered manifest but submits the unfiltered original to the backend.
func TestScanService_ScanCVE_CacheMiss_UnfilteredToBackend(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	repo := repositories.NewMemoryStorage(false, false)
	s, _, _, _, ctx := newScanCVETestService(t, platform, repo, fakeCVEScanner{})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	require.Len(t, stored.Content.IgnoredMatches, 1)

	require.Len(t, platform.submitted, 1)
	assert.Contains(t, matchIDs(platform.submitted[0].Content.Matches), "CVE-A", "backend must receive the unfiltered manifest on a cache miss")
}

// TestScanService_ScanCP_CacheHit_DeletedExceptionRestoresSuppressedMatch is the ScanCP mirror of
// the ScanCVE regression test, run with vexGeneration enabled so the StoreVEX path is exercised.
// The manifest handed to StoreVEX is the same object passed to SubmitCVE (scan.go), so the
// unfiltered submission assertion covers the VEX consequence transitively; that VEX statements
// are built from cve.Content.Matches (i.e. the restored manifest) is asserted directly by
// TestAPIServerStore_storeVEX (repositories/apiserver_test.go).
func TestScanService_ScanCP_CacheHit_DeletedExceptionRestoresSuppressedMatch(t *testing.T) {
	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	// the full CVE manifest is keyed by the image slug ScanCP computes itself
	slug, err := names.ImageInfoToSlug(tools.NormalizeReference(imageTag), imageID)
	require.NoError(t, err)

	platform := &recordingPlatform{}
	sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
	cveAdapter := adapters.NewMockCVEAdapter()
	storageCP := repositories.NewMemoryStorage(false, false)
	storageSBOM := repositories.NewMemoryStorage(false, false)
	storageCVE := repositories.NewMemoryStorage(false, false)
	s := NewScanService(sbomAdapter, storageSBOM, cveAdapter, storageCVE, platform, v1.NewContainerProfileAdapter(storageCP), true, true, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	}
	ctx, err = s.ValidateScanCP(ctx, workload)
	require.NoError(t, err)

	ap := v1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "daemonset-kube-proxy",
			Namespace: "kube-system",
			Annotations: map[string]string{
				helpersv1.CompletionMetadataKey: helpersv1.Full,
				helpersv1.InstanceIDMetadataKey: "apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy",
				helpersv1.StatusMetadataKey:     helpersv1.Learning,
				helpersv1.WlidMetadataKey:       wlid,
			},
			Labels: map[string]string{"foo": "bar"},
		},
		Spec: v1beta1.ContainerProfileSpec{
			ImageID:  imageID,
			ImageTag: imageTag,
		},
	}
	require.NoError(t, storageCP.StoreContainerProfile(ctx, ap))

	seedCachedCVEManifest(t, storageCVE, slug, sbomAdapter.Version(), cveAdapter.Version(), cveAdapter.DBVersion(ctx), ctx, &v1beta1.GrypeDocument{
		Matches:        []v1beta1.Match{matchForTest("CVE-B")},
		IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")},
	})

	require.NoError(t, s.ScanCP(ctx))

	stored, err := storageCVE.GetCVE(ctx, slug, sbomAdapter.Version(), cveAdapter.Version(), cveAdapter.DBVersion(ctx))
	require.NoError(t, err)
	require.NotNil(t, stored.Content)
	assert.Contains(t, matchIDs(stored.Content.Matches), "CVE-A", "deleted exception must restore the suppressed match on a ScanCP cache hit")
	assert.Len(t, stored.Content.IgnoredMatches, 0)

	require.Len(t, platform.submitted, 1, "ScanCP cache hit must still submit the manifest to the backend")
	assert.Contains(t, matchIDs(platform.submitted[0].Content.Matches), "CVE-A", "backend must receive the unfiltered manifest on a ScanCP cache hit")
}

// TestFilterSBOM_TransitiveClosure is a regression test for #514: filterSBOM used to walk
// ArtifactRelationships in exactly two fixed passes, which only ever caught relevant artifacts
// up to one hop past the direct file owner, and even that one hop depended on the order
// ArtifactRelationships happened to be in (Syft does not document or guarantee any particular
// order). This constructs a 3-level containment chain - file F is owned by pkg-A, pkg-A is
// contained in pkg-B, pkg-B is contained in pkg-C - with the relationships listed
// outermost-first (C->B, B->A, A->F), the ordering that reproduced the bug.
// RelevantFiles carries two kinds of placeholder. DynamicIdentifier ("⋯") is one segment,
// so those paths keep their segment count and the #448 bucket is right for them.
// WildcardIdentifier ("*") is zero or more segments, and the detector produces it by
// collapsing runs of "⋯", so "/a/⋯/⋯/b" reaches us as "/a/*/b". Those were not
// picked up as dynamic at all, so the file, its package and everything above it were dropped
// and the relevancy scan called a loaded package not relevant.
func TestFilterSBOM_WildcardRelevantPaths(t *testing.T) {
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-default/kind-Deployment/name-probe/containerName-probe",
	)
	require.NoError(t, err)

	d := dynamicpathdetector.DynamicIdentifier
	w := dynamicpathdetector.WildcardIdentifier

	tests := []struct {
		name    string
		pattern string
		path    string
		want    bool
	}{
		{"one segment placeholder", "/usr/lib/" + d + "/mod.so", "/usr/lib/python3/mod.so", true},
		{"one segment placeholder cannot span two", "/usr/lib/" + d + "/mod.so", "/usr/lib/a/b/mod.so", false},
		{"wildcard spanning several segments", "/usr/lib/" + w + "/mod.so", "/usr/lib/a/b/mod.so", true},
		{"wildcard spanning none", "/usr/lib/" + w + "/mod.so", "/usr/lib/mod.so", true},
		{"trailing wildcard", "/usr/lib/" + w, "/usr/lib/a/b/c", true},
		{"both placeholders together", "/usr/lib/" + d + "/" + w + "/mod.so", "/usr/lib/a/b/c/mod.so", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom := domain.SBOM{
				Content: &v1beta1.SyftDocument{
					Files: []v1beta1.SyftFile{
						{ID: "file-F", Location: v1beta1.Coordinates{RealPath: tt.path}},
					},
					Artifacts: []v1beta1.SyftPackage{
						{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-A", Name: "A"}},
					},
					ArtifactRelationships: []v1beta1.SyftRelationship{
						{Parent: "pkg-A", Child: "file-F", Type: "contains"},
					},
				},
			}

			relevantFiles := mapset.NewSet[string]()
			relevantFiles.Add(tt.pattern)

			filtered, err := filterSBOM(sbom, instanceID, "wlid://x", relevantFiles, map[string]string{}, helpersv1.Full)
			require.NoError(t, err)

			if !tt.want {
				assert.Empty(t, filtered.Content.Files, "%q must not match %q", tt.pattern, tt.path)
				assert.Empty(t, filtered.Content.Artifacts)
				return
			}
			require.Len(t, filtered.Content.Files, 1, "the file matched by %q must survive the filter", tt.pattern)
			assert.Equal(t, tt.path, filtered.Content.Files[0].Location.RealPath)
			require.Len(t, filtered.Content.Artifacts, 1, "and so must the package that owns it")
			assert.Equal(t, "pkg-A", filtered.Content.Artifacts[0].ID)
		})
	}
}

func TestFilterSBOM_TransitiveClosure(t *testing.T) {
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-default/kind-Deployment/name-probe/containerName-probe",
	)
	require.NoError(t, err)

	sbom := domain.SBOM{
		Content: &v1beta1.SyftDocument{
			Files: []v1beta1.SyftFile{
				{ID: "file-F", Location: v1beta1.Coordinates{RealPath: "/app/relevant.class"}},
			},
			Artifacts: []v1beta1.SyftPackage{
				{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-A", Name: "A"}},
				{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-B", Name: "B"}},
				{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-C", Name: "C"}},
			},
			ArtifactRelationships: []v1beta1.SyftRelationship{
				{Parent: "pkg-C", Child: "pkg-B", Type: "contains"},
				{Parent: "pkg-B", Child: "pkg-A", Type: "contains"},
				{Parent: "pkg-A", Child: "file-F", Type: "contains"},
			},
		},
	}

	relevantFiles := mapset.NewSet[string]()
	relevantFiles.Add("/app/relevant.class")

	filtered, err := filterSBOM(sbom, instanceID, "wlid://x", relevantFiles, map[string]string{}, helpersv1.Full)
	require.NoError(t, err)

	var gotIDs []string
	for _, a := range filtered.Content.Artifacts {
		gotIDs = append(gotIDs, a.ID)
	}
	assert.ElementsMatch(t, []string{"pkg-A", "pkg-B", "pkg-C"}, gotIDs,
		"every artifact that transitively contains a relevant file must be kept, regardless of relationship order")

	var gotRelationshipPairs []string
	for _, r := range filtered.Content.ArtifactRelationships {
		gotRelationshipPairs = append(gotRelationshipPairs, r.Parent+"->"+r.Child)
	}
	assert.ElementsMatch(t, []string{"pkg-A->file-F", "pkg-B->pkg-A", "pkg-C->pkg-B"}, gotRelationshipPairs)
}

// TestFilterSBOM_PreservesSourceRelationshipOrder is a regression test for CodeRabbit's
// review on #515: the BFS fix for #514 emitted relationships as it discovered them, but
// mapset's ToSlice() has no stable order, so with multiple relevant files the output order
// could vary between calls on the same input. filterSBOM must emit ArtifactRelationships in
// the same order they appear in sbom.Content.ArtifactRelationships, filtered down to the
// relevant ones - not in discovery order.
func TestFilterSBOM_PreservesSourceRelationshipOrder(t *testing.T) {
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-default/kind-Deployment/name-probe/containerName-probe",
	)
	require.NoError(t, err)

	// Two independent relevant files, each with its own 2-level chain, interleaved in the
	// source relationship list rather than grouped by file.
	sourceRelationships := []v1beta1.SyftRelationship{
		{Parent: "pkg-B1", Child: "pkg-A1", Type: "contains"},
		{Parent: "pkg-A2", Child: "file-F2", Type: "contains"},
		{Parent: "pkg-A1", Child: "file-F1", Type: "contains"},
		{Parent: "pkg-B2", Child: "pkg-A2", Type: "contains"},
	}

	sbom := domain.SBOM{
		Content: &v1beta1.SyftDocument{
			Files: []v1beta1.SyftFile{
				{ID: "file-F1", Location: v1beta1.Coordinates{RealPath: "/app/f1.class"}},
				{ID: "file-F2", Location: v1beta1.Coordinates{RealPath: "/app/f2.class"}},
			},
			Artifacts: []v1beta1.SyftPackage{
				{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-A1", Name: "A1"}},
				{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-B1", Name: "B1"}},
				{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-A2", Name: "A2"}},
				{PackageBasicData: v1beta1.PackageBasicData{ID: "pkg-B2", Name: "B2"}},
			},
			ArtifactRelationships: sourceRelationships,
		},
	}

	relevantFiles := mapset.NewSet[string]()
	relevantFiles.Add("/app/f1.class")
	relevantFiles.Add("/app/f2.class")

	filtered, err := filterSBOM(sbom, instanceID, "wlid://x", relevantFiles, map[string]string{}, helpersv1.Full)
	require.NoError(t, err)

	// Every source relationship is relevant here, so the filtered order must equal the
	// source order exactly - not just contain the same elements.
	require.Equal(t, sourceRelationships, filtered.Content.ArtifactRelationships,
		"filterSBOM must emit ArtifactRelationships in source order, not discovery order")
}

func TestScanService_ScanRegistry_RateLimitBackoff(t *testing.T) {
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "docker.io/library/nginx:1.25"
	slug, err := names.ImageInfoToSlug(tools.NormalizeReference(imageTag), imageID)
	require.NoError(t, err)

	platform := &recordingPlatform{}
	countingSBOM := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	cveAdapter := adapters.NewMockCVEAdapter()
	s := NewScanService(countingSBOM, repositories.NewMemoryStorage(false, false), cveAdapter, repositories.NewMemoryStorage(false, false), platform, nil, false, false, true, false, false)

	// registryScanCommandToScanCommand never populates ImageHash, so this reflects what
	// ScanRegistry actually receives - not a workload-scan payload.
	workload := domain.ScanCommand{
		ImageTag:           imageTag,
		ImageTagNormalized: tools.NormalizeReference(imageTag),
		ImageSlug:          slug,
		JobID:              "job-registry",
	}
	ctx := enrichContext(context.TODO(), workload, s.Version())

	// Simulate a prior 429 rate limit recorded for this image
	key := rateLimitCacheKey(workload)
	s.tooManyRequests.Set(key, true, ttl)

	// ValidateScanRegistry must return ErrTooManyRequests
	_, valErr := s.ValidateScanRegistry(ctx, workload)
	assert.ErrorIs(t, valErr, domain.ErrTooManyRequests)

	// ScanRegistry execution path must also abort and return ErrTooManyRequests
	scanErr := s.ScanRegistry(ctx)
	assert.ErrorIs(t, scanErr, domain.ErrTooManyRequests)
	assert.Equal(t, 0, countingSBOM.calls, "ScanRegistry must not attempt CreateSBOM when rate limited")
}

func TestScanService_CrossFlowRateLimitBackoff(t *testing.T) {
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	normalizedTag := tools.NormalizeReference(imageTag)
	normalizedImageID := v1.NormalizeImageID(imageID, imageTag)
	slug, err := names.ImageInfoToSlug(normalizedTag, imageID)
	require.NoError(t, err)

	// Workload scans (ScanCVE/GenerateSBOM/ScanCP) receive a payload with ImageHash populated.
	workload := domain.ScanCommand{
		ImageHash:          normalizedImageID,
		ImageTag:           imageTag,
		ImageTagNormalized: normalizedTag,
		ImageSlug:          slug,
	}

	// Registry scans never populate ImageHash - registryScanCommandToScanCommand doesn't set
	// it, so this is what ScanRegistry actually receives for the same image. Using the same
	// workload struct for every flow (as this test used to) hid the bug: it never exercised
	// the ImageHash=="" case a real registry scan sends.
	registryWorkload := domain.ScanCommand{
		ImageTag:           imageTag,
		ImageTagNormalized: normalizedTag,
		ImageSlug:          slug,
	}

	require.Equal(t, rateLimitCacheKey(workload), rateLimitCacheKey(registryWorkload),
		"a workload scan and a registry scan for the same image must resolve to the same rate-limit cache key")

	key := rateLimitCacheKey(workload)

	platform := &recordingPlatform{}
	countingSBOM := &countingSBOMCreator{SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false)}
	cveAdapter := adapters.NewMockCVEAdapter()
	s := NewScanService(countingSBOM, repositories.NewMemoryStorage(false, false), cveAdapter, repositories.NewMemoryStorage(false, false), platform, nil, false, false, true, false, false)

	// Record rate limit under canonical key
	s.tooManyRequests.Set(key, true, ttl)

	// All validation entry points must recognize the rate limit
	_, errValGen := s.ValidateGenerateSBOM(context.TODO(), workload)
	assert.ErrorIs(t, errValGen, domain.ErrTooManyRequests)

	_, errValCVE := s.ValidateScanCVE(context.TODO(), workload)
	assert.ErrorIs(t, errValCVE, domain.ErrTooManyRequests)

	_, errValReg := s.ValidateScanRegistry(context.TODO(), registryWorkload)
	assert.ErrorIs(t, errValReg, domain.ErrTooManyRequests)

	ctx := enrichContext(context.TODO(), workload, s.Version())
	registryCtx := enrichContext(context.TODO(), registryWorkload, s.Version())

	// Execution paths must also abort and return ErrTooManyRequests without calling CreateSBOM
	assert.ErrorIs(t, s.GenerateSBOM(ctx), domain.ErrTooManyRequests)
	assert.ErrorIs(t, s.ScanCVE(ctx), domain.ErrTooManyRequests)
	assert.ErrorIs(t, s.ScanRegistry(registryCtx), domain.ErrTooManyRequests)
	assert.Equal(t, 0, countingSBOM.calls, "No execution path should attempt CreateSBOM when rate limited")
}

func TestScanCVE_NoSBOMRegeneration_OnCacheHit(t *testing.T) {
	// Setup
	sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
	storageSBOM := repositories.NewMemoryStorage(false, false)
	cveAdapter := adapters.NewMockCVEAdapter()
	storageCVE := repositories.NewMemoryStorage(false, false)
	platform := &recordingPlatform{}
	relevancy := adapters.NewMockRelevancyAdapter()
	service := NewScanService(sbomAdapter, storageSBOM, cveAdapter, storageCVE, platform, relevancy, true, true, true, false, false)

	slug := "wasteful-sbom-test"

	// Create a cached CVE
	cveAdapterDBVersion := cveAdapter.DBVersion(context.TODO())
	cacheCVE := domain.CVEManifest{
		Name:               slug,
		SBOMCreatorVersion: sbomAdapter.Version(),
		CVEScannerVersion:  cveAdapter.Version(),
		CVEDBVersion:       cveAdapterDBVersion,
		Content:            &v1beta1.GrypeDocument{},
		Labels: map[string]string{
			"kubevuln.kubescape.io/image-slug":         slug,
			"kubevuln.kubescape.io/sbom-creator":       sbomAdapter.Version(),
			"kubevuln.kubescape.io/cve-scanner":        cveAdapter.Version(),
			"kubevuln.kubescape.io/cve-scanner-db":     cveAdapterDBVersion,
			"kubevuln.kubescape.io/workload-name":      "my-workload",
			"kubevuln.kubescape.io/workload-namespace": "default",
			"kubevuln.kubescape.io/workload-kind":      "Deployment",
		},
	}
	require.NoError(t, storageCVE.StoreCVE(context.TODO(), cacheCVE, false))

	// No SBOM in storage! (cache miss for SBOM)

	// Context with Workload containing an InstanceID
	workload := domain.ScanCommand{
		ImageSlug:  slug,
		InstanceID: "some-instance-id", // triggers `workload.InstanceID != ""`
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)

	// Run ScanCVE
	err := service.ScanCVE(ctx)
	require.NoError(t, err)

	// Verify that CreateSBOM was NOT called.
	// We check if the storage now has the SBOM (which indicates it was generated).
	generatedSBOM, err := storageSBOM.GetSBOM(context.TODO(), slug, sbomAdapter.Version())

	// Since we no longer generate the SBOM wastefully, the storage should return an empty content
	require.NoError(t, err, "MemoryStorage returns a nil error on a cache miss")
	require.Nil(t, generatedSBOM.Content, "The generated SBOM should be nil since we avoided regenerating it wastefully")

}

// vexRecordingCVERepository records StoreVEX calls so a test can assert whether a VEX
// document was written, which the in-memory repository cannot show on its own: its StoreVEX
// is a no-op that keeps nothing.
type vexRecordingCVERepository struct {
	ports.CVERepository
	vexCalls []domain.CVEManifest
}

func (v *vexRecordingCVERepository) StoreVEX(ctx context.Context, cve domain.CVEManifest, cvep domain.CVEManifest, withRelevancy bool) error {
	v.vexCalls = append(v.vexCalls, cve)
	return v.CVERepository.StoreVEX(ctx, cve, cvep, withRelevancy)
}

// TestScanService_ScanCVE_CacheMiss_GeneratesVEX is the core regression test for #557: ScanCVE
// had no StoreVEX call anywhere in its body, so an operator running with vexGeneration enabled
// got no VEX document from the plain per-container scan route at all.
func TestScanService_ScanCVE_CacheMiss_GeneratesVEX(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	s, _, _, _, ctx := newScanCVETestServiceVEX(t, platform, repo, fakeCVEScanner{}, true)

	require.NoError(t, s.ScanCVE(ctx))

	require.Len(t, repo.vexCalls, 1, "a fresh ScanCVE must generate a VEX document")
	require.NotNil(t, repo.vexCalls[0].Content)
	stored, err := repo.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, stored.Content, repo.vexCalls[0].Content)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt)
	assert.Equal(t, stored.ReportCreatedAt, repo.vexCalls[0].ReportCreatedAt)
	assert.Len(t, repo.vexCalls[0].Content.IgnoredMatches, 1,
		"the VEX document must be built from the exception-filtered manifest")
}

func TestScanService_ScanCVE_CacheMiss_NoVEXWhenDisabled(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	s, _, _, _, ctx := newScanCVETestServiceVEX(t, platform, repo, fakeCVEScanner{}, false)

	require.NoError(t, s.ScanCVE(ctx))

	assert.Empty(t, repo.vexCalls, "vexGeneration is off, so nothing should be written")
}

// A degraded exception fetch means the set is incomplete, so the document would assert fewer
// suppressions than the user configured. ScanCP already declines to publish in that case.
func TestScanService_ScanCVE_CacheMiss_DegradedFetchSkipsVEX(t *testing.T) {
	platform := &recordingPlatform{
		exceptions:       exceptionPolicyForTest("CVE-A"),
		getExceptionsErr: domain.ErrExceptionsDegraded,
	}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	s, _, _, _, ctx := newScanCVETestServiceVEX(t, platform, repo, fakeCVEScanner{}, true)

	require.NoError(t, s.ScanCVE(ctx))

	assert.Empty(t, repo.vexCalls, "an incomplete exception set must not produce a VEX document")
}

// On a cache hit that re-evaluates exceptions, the stored manifest changes, so the VEX document
// describing it has to change with it or the two disagree until the next cache miss.
func TestScanService_ScanCVE_CacheHit_ExceptionChangeUpdatesVEX(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestServiceVEX(t, platform, repo, nil, true)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches: []v1beta1.Match{matchForTest("CVE-A"), matchForTest("CVE-B")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	require.Len(t, repo.vexCalls, 1, "a changed ignored-match set must update the VEX document")
	require.NotNil(t, repo.vexCalls[0].Content)
	stored, err := repo.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	assert.Equal(t, stored.Content, repo.vexCalls[0].Content)
	assert.Equal(t, reportTimeForTest(), stored.ReportCreatedAt)
	assert.Equal(t, stored.ReportCreatedAt, repo.vexCalls[0].ReportCreatedAt)
	assert.Len(t, repo.vexCalls[0].Content.IgnoredMatches, 1)
}

func TestScanService_ScanCVE_CacheHit_UnchangedExceptionSkipsVEX(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestServiceVEX(t, platform, repo, nil, true)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches:        []v1beta1.Match{matchForTest("CVE-B")},
		IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	assert.Empty(t, repo.vexCalls, "nothing changed, so the stored VEX document is still accurate")
}

// TestScanService_ScanRegistry_CacheHit_ExceptionChangeUpdatesVEX covers the second half of
// #557: ScanRegistry's cache-miss branch stored VEX but its cache-hit branch did not, even
// though the comment directly above that branch says StoreVEX runs there.
func TestScanService_ScanRegistry_CacheHit_ExceptionChangeUpdatesVEX(t *testing.T) {
	platform := &recordingPlatform{exceptions: exceptionPolicyForTest("CVE-A")}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
	cveAdapter := adapters.NewMockCVEAdapter()
	s := NewScanService(sbomAdapter, repositories.NewMemoryStorage(false, false), cveAdapter, repo,
		platform, adapters.NewMockRelevancyAdapter(), true, true, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	workload := domain.ScanCommand{
		ImageSlug:          "imageSlug",
		ImageTagNormalized: "docker.io/library/test-registry-image:latest",
		JobID:              "job-123",
	}
	ctx, err := s.ValidateScanRegistry(ctx, workload)
	require.NoError(t, err)

	seedCachedCVEManifest(t, repo, "imageSlug", sbomAdapter.Version(), cveAdapter.Version(), cveAdapter.DBVersion(ctx), ctx, &v1beta1.GrypeDocument{
		Matches: []v1beta1.Match{matchForTest("CVE-A"), matchForTest("CVE-B")},
	})

	require.NoError(t, s.ScanRegistry(ctx))

	require.Len(t, repo.vexCalls, 1, "a ScanRegistry cache hit that changes the ignored set must update the VEX document")
	require.NotNil(t, repo.vexCalls[0].Content)
	assert.Len(t, repo.vexCalls[0].Content.IgnoredMatches, 1)
}

// A degraded exception fetch must not publish a VEX document from a partial set on the
// registry cache-miss path either, matching how ScanCVE and ScanCP gate their own calls.
func TestScanService_ScanRegistry_CacheMiss_DegradedFetchSkipsVEX(t *testing.T) {
	platform := &recordingPlatform{
		exceptions:       exceptionPolicyForTest("CVE-A"),
		getExceptionsErr: domain.ErrExceptionsDegraded,
	}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
	cveAdapter := adapters.NewMockCVEAdapter()
	s := NewScanService(sbomAdapter, repositories.NewMemoryStorage(false, false), cveAdapter, repo,
		platform, adapters.NewMockRelevancyAdapter(), true, true, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	ctx, err := s.ValidateScanRegistry(ctx, domain.ScanCommand{
		ImageSlug:          "imageSlug",
		ImageTagNormalized: "docker.io/library/test-registry-image:latest",
		JobID:              "job-123",
	})
	require.NoError(t, err)

	require.NoError(t, s.ScanRegistry(ctx))

	assert.Empty(t, repo.vexCalls, "an incomplete exception set must not produce a VEX document")
}

// A degraded exception fetch must not republish VEX on a cache hit either, even when the
// change is purely additive and the manifest itself is persisted. The manifest can safely
// take additions from a partial set; a published VEX document built from one understates
// which CVEs are suppressed.
func TestScanService_ScanCVE_CacheHit_DegradedAdditiveSkipsVEX(t *testing.T) {
	platform := &recordingPlatform{
		exceptions:       exceptionPolicyForTest("CVE-A"),
		getExceptionsErr: domain.ErrExceptionsDegraded,
	}
	repo := &vexRecordingCVERepository{CVERepository: repositories.NewMemoryStorage(false, false)}
	s, sbomVer, cveVer, cveDBVer, ctx := newScanCVETestServiceVEX(t, platform, repo, nil, true)
	seedCachedCVEManifest(t, repo, "imageSlug", sbomVer, cveVer, cveDBVer, ctx, &v1beta1.GrypeDocument{
		Matches: []v1beta1.Match{matchForTest("CVE-A"), matchForTest("CVE-B")},
	})

	require.NoError(t, s.ScanCVE(ctx))

	stored, err := s.cveRepository.GetCVE(ctx, "imageSlug", s.sbomCreator.Version(), s.cveScanner.Version(), s.cveScanner.DBVersion(ctx))
	require.NoError(t, err)
	require.Len(t, stored.Content.IgnoredMatches, 1, "the additive change is still persisted to the manifest")

	assert.Empty(t, repo.vexCalls, "but no VEX document is published from a partial exception set")
}

// getSBOM discards an SBOM that was rejected under limits which have since changed, so a
// rescan can admit an image the operator has just made room for. ScanRegistry called the
// repository directly and skipped that, so it kept serving a cached TooLarge verdict forever:
// raising maxImageSize had no effect on the registry path while it worked on every other one.
func TestScanService_ScanRegistry_StaleTooLargeSBOMIsRescanned(t *testing.T) {
	sbomAdapter := adapters.NewMockSBOMAdapter(false, false, false)
	repo := repositories.NewMemoryStorage(false, false)
	s := NewScanService(sbomAdapter, repo, adapters.NewMockCVEAdapter(), repo,
		&recordingPlatform{}, v1.NewContainerProfileAdapter(repositories.NewMemoryStorage(false, false)),
		true, false, true, false, false)
	ctx := context.TODO()
	s.Ready(ctx)

	ctx, err := s.ValidateScanRegistry(ctx, domain.ScanCommand{
		ImageSlug:          "imageSlug",
		ImageTagNormalized: "docker.io/library/nginx:latest",
	})
	require.NoError(t, err)

	// Stored when the image-size limit was 1 byte. The current limit differs, so this
	// verdict no longer reflects the configuration and must not be reused.
	require.NoError(t, repo.StoreSBOM(ctx, domain.SBOM{
		Name:               "imageSlug",
		SBOMCreatorVersion: sbomAdapter.Version(),
		Status:             helpersv1.TooLarge,
		Content:            &v1beta1.SyftDocument{},
		Annotations: map[string]string{
			domain.StatusReasonAnnotationKey: domain.ReasonImageTooLarge,
			domain.MaxImageSizeAnnotationKey: "1",
		},
	}, false))
	require.NotEqual(t, "1", fmt.Sprintf("%d", sbomAdapter.GetMaxImageSize()),
		"the test needs the current limit to differ from the stored one")

	require.NoError(t, s.ScanRegistry(ctx))

	stored, err := repo.GetSBOM(ctx, "imageSlug", sbomAdapter.Version())
	require.NoError(t, err)
	assert.NotEqual(t, helpersv1.TooLarge, stored.Status,
		"the stale TooLarge SBOM must be replaced by a fresh scan, not served again")
}

type blockingSBOMCreator struct {
	ports.SBOMCreator
	calls   int
	onStart func()
	failErr error
	mu      sync.Mutex
}

func (b *blockingSBOMCreator) CreateSBOM(ctx context.Context, name, imageID, imageTag string, options domain.RegistryOptions) (domain.SBOM, error) {
	b.mu.Lock()
	b.calls++
	failErr := b.failErr
	b.mu.Unlock()
	if b.onStart != nil {
		b.onStart()
	}
	if failErr != nil {
		return domain.SBOM{}, failErr
	}
	return b.SBOMCreator.CreateSBOM(ctx, name, imageID, imageTag, options)
}

// kubevuln_singleflight_hits_total is meant to count requests that singleflight spared
// from doing the work. res.Shared does not identify those: it means the result went to more
// than one caller, which is true of the leader as well, so a burst of N collapsing to one
// creation reported N deduplicated requests instead of N-1.
func TestScanService_SingleflightHitsCountOnlyDeduplicatedCallers(t *testing.T) {
	m, err := metrics.New()
	require.NoError(t, err)

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	creator := &blockingSBOMCreator{
		SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false),
		onStart: func() {
			once.Do(func() { close(started) })
			<-release
		},
	}

	// storage off, so a caller that arrives late and starts its own round reaches CreateSBOM
	// rather than being served by the worker's storage re-check. That keeps "callers that
	// ran the work" equal to CreateSBOM calls, which is what the assertion below leans on.
	store := repositories.NewMemoryStorage(false, false)
	s := NewScanService(creator, store, adapters.NewMockCVEAdapter(), store, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)

	workload := domain.ScanCommand{
		ImageSlug:          "library-alpine-latest-1234567890ab",
		ImageTagNormalized: "library/alpine:latest",
		ImageHash:          "sha256:1234567890ab",
	}

	const callers = 5
	var startWg, wg sync.WaitGroup
	startWg.Add(callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			startWg.Done()
			_, _, err := s.getOrCreateSBOM(context.TODO(), workload)
			assert.NoError(t, err)
		}()
	}
	startWg.Wait()
	<-started
	close(release)
	wg.Wait()

	// Every caller either did the work or was spared it, so the two must add up, whether or
	// not one of them was late enough to start a round of its own.
	creator.mu.Lock()
	ranTheWork := creator.calls
	creator.mu.Unlock()
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	assert.Contains(t, w.Body.String(),
		fmt.Sprintf(`kubevuln_singleflight_hits_total{target="sbom_generation"} %d`, callers-ranTheWork),
		"the caller that did the work is not one of the callers it spared")
}

// A caller that waited on a shared SBOM creation was spared the work whether or not that
// creation succeeded, so it is deduplicated either way. The error path returned before the
// hit was recorded, so every waiter on a failing image went uncounted, and a failing image
// is exactly the one a burst of scans keeps retrying.
func TestScanService_SingleflightHitsCountedWhenCreationFails(t *testing.T) {
	m, err := metrics.New()
	require.NoError(t, err)

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	creator := &blockingSBOMCreator{
		SBOMCreator: adapters.NewMockSBOMAdapter(true, false, false), // CreateSBOM fails
		onStart: func() {
			once.Do(func() { close(started) })
			<-release
		},
	}

	store := repositories.NewMemoryStorage(false, false)
	s := NewScanService(creator, store, adapters.NewMockCVEAdapter(), store, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), false, false, true, false, false)

	workload := domain.ScanCommand{
		ImageSlug:          "library-alpine-latest-1234567890ab",
		ImageTagNormalized: "library/alpine:latest",
		ImageHash:          "sha256:1234567890ab",
	}

	const callers = 5
	var startWg, wg sync.WaitGroup
	startWg.Add(callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			startWg.Done()
			_, _, err := s.getOrCreateSBOM(context.TODO(), workload)
			assert.Error(t, err, "every caller must see the shared failure")
		}()
	}
	startWg.Wait()
	<-started
	close(release)
	wg.Wait()

	creator.mu.Lock()
	ranTheWork := creator.calls
	creator.mu.Unlock()

	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	assert.Contains(t, w.Body.String(),
		fmt.Sprintf(`kubevuln_singleflight_hits_total{target="sbom_generation"} %d`, callers-ranTheWork),
		"a waiter is deduplicated whether the shared creation succeeded or failed")
}

func TestScanService_SingleflightSBOMDeduplication(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once

	blockingCreator := &blockingSBOMCreator{
		SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false),
		onStart: func() {
			once.Do(func() {
				close(started)
			})
			<-release
		},
	}

	service := NewScanService(
		blockingCreator,
		repositories.NewMemoryStorage(false, false),
		adapters.NewMockCVEAdapter(),
		repositories.NewMemoryStorage(false, false),
		adapters.NewMockPlatform(false, nil),
		adapters.NewMockRelevancyAdapter(),
		true, false, true, false, false,
	)

	workload := domain.ScanCommand{
		ImageSlug:          "library/alpine:latest",
		ImageTagNormalized: "library/alpine:latest",
		ImageHash:          "sha256:1234567890",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)

	const numGoroutines = 5
	var startWg sync.WaitGroup
	var wg sync.WaitGroup
	startWg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			startWg.Done()
			_ = service.GenerateSBOM(ctx)
		}()
	}

	startWg.Wait() // ensure all 5 goroutines are running before unblocking singleflight worker
	<-started      // wait for singleflight worker to enter CreateSBOM
	close(release) // allow singleflight worker to finish
	wg.Wait()

	assert.Equal(t, 1, blockingCreator.calls, "CreateSBOM should be called exactly once for concurrent identical requests")
}

// failureRecordingPlatform is a minimal, concurrency-safe ports.Platform double that records
// every ReportScanFailure call's JobID (read from the ctx WorkloadKey each caller passes in),
// so a test can assert which distinct callers actually had their failure reported.
type failureRecordingPlatform struct {
	adapters.MockPlatform
	mu      sync.Mutex
	jobIDs  []string
	reasons []string
	reports int
}

func (p *failureRecordingPlatform) ReportScanFailure(ctx context.Context, failureCase scanfailure.ScanFailureCase, reason string, scanErr error) error {
	workload, _ := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	p.mu.Lock()
	p.reports++
	p.jobIDs = append(p.jobIDs, workload.JobID)
	p.reasons = append(p.reasons, reason)
	p.mu.Unlock()
	return p.MockPlatform.ReportScanFailure(ctx, failureCase, reason, scanErr)
}

// TestScanService_SingleflightSBOMFailure_ReportsEveryWaiter is a regression test for #642:
// when N concurrent callers for the same image are deduplicated onto one singleflight
// execution and that execution fails, every one of the N callers -- not just the "leader"
// whose closure singleflight actually ran -- must get its own ReportScanFailure call, since
// each carries a distinct JobID/workload identity the backend/dashboard needs to know that
// specific scan failed.
func TestScanService_SingleflightSBOMFailure_ReportsEveryWaiter(t *testing.T) {
	// Pin the scheduler to one P so the goroutines started below cannot run concurrently with
	// each other or with this goroutine. Under a single P, a goroutine only yields the
	// processor by blocking (or explicitly calling runtime.Gosched); none of the code between a
	// waiter's start and its blocking receive on the singleflight result channel does either, so
	// each waiter runs start-to-block in one uninterrupted turn. That makes startWg.Wait below a
	// hard guarantee that every waiter has already joined the shared singleflight.DoChan call by
	// the time it returns, rather than a timing-based approximation of it.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once

	wantErr := errors.New("registry pull failed")
	blockingCreator := &blockingSBOMCreator{
		SBOMCreator: adapters.NewMockSBOMAdapter(false, false, false),
		failErr:     wantErr,
		onStart: func() {
			once.Do(func() { close(started) })
			<-release
		},
	}

	platform := &failureRecordingPlatform{}
	service := NewScanService(
		blockingCreator,
		repositories.NewMemoryStorage(false, false),
		adapters.NewMockCVEAdapter(),
		repositories.NewMemoryStorage(false, false),
		platform,
		adapters.NewMockRelevancyAdapter(),
		true, false, true, false, false,
	)

	const numGoroutines = 5
	wantJobIDs := make([]string, numGoroutines)
	var startWg, wg sync.WaitGroup
	startWg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		jobID := fmt.Sprintf("job-%d", i)
		wantJobIDs[i] = jobID
		workload := domain.ScanCommand{
			JobID:              jobID,
			ImageSlug:          "library/alpine:latest",
			ImageTagNormalized: "library/alpine:latest",
			ImageHash:          "sha256:1234567890",
		}
		ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)

		wg.Add(1)
		go func() {
			defer wg.Done()
			startWg.Done()
			_, _, err := service.getOrCreateSBOM(ctx, workload)
			assert.ErrorIs(t, err, wantErr)
		}()
	}

	// With GOMAXPROCS(1) above, this Wait returning already proves every waiter has joined the
	// shared singleflight.DoChan call: the last one to call startWg.Done can only yield the
	// processor by blocking on the result channel, so it -- and by the same argument every
	// waiter before it -- is already parked on <-ch by the time this goroutine runs again.
	startWg.Wait()
	<-started // wait for the singleflight worker to enter CreateSBOM

	close(release) // let CreateSBOM return its error
	wg.Wait()

	assert.Equal(t, 1, blockingCreator.calls, "CreateSBOM should still be called exactly once")

	platform.mu.Lock()
	defer platform.mu.Unlock()
	assert.Equal(t, numGoroutines, platform.reports,
		"every caller sharing the failed singleflight result must get its own ReportScanFailure call")
	assert.ElementsMatch(t, wantJobIDs, platform.jobIDs,
		"each ReportScanFailure call must carry the reporting caller's own JobID, not just the leader's")
}

// recordingScanner records every SBOM handed to it, so a test can assert not just what a
// scan flow returned but what it passed downstream on the way there.
type recordingScanner struct {
	ports.CVEScanner
	got []domain.SBOM
}

func (r *recordingScanner) DBVersion(context.Context) string { return "v1.0.0" }
func (r *recordingScanner) Ready(context.Context) bool       { return true }
func (r *recordingScanner) Version() string                  { return "v1.0.0" }

func (r *recordingScanner) ScanSBOM(_ context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	r.got = append(r.got, sbom)
	return domain.CVEManifest{
		Name:              sbom.Name,
		CVEScannerVersion: "v1.0.0",
		CVEDBVersion:      "v1.0.0",
		Content:           &v1beta1.GrypeDocument{},
	}, nil
}

// newScanServiceWithoutSBOMGeneration builds a service configured the way
// nodeSbomGeneration: true configures it, where kubevuln generates no SBOM itself and
// expects to find one already in storage.
func newScanServiceWithoutSBOMGeneration(scanner ports.CVEScanner) (*ScanService, *repositories.MemoryStore) {
	storage := repositories.NewMemoryStorage(false, false)
	return NewScanService(
		adapters.NewMockSBOMAdapter(false, false, false), storage,
		scanner, storage,
		adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(),
		false, // storage
		false, // vexGeneration
		false, // sbomGeneration -- the setting under test
		false, false,
	), storage
}

func registryWorkload() domain.ScanCommand {
	return domain.ScanCommand{
		ImageSlug:          "imageSlug",
		ImageTagNormalized: "k8s.gcr.io/kube-proxy:v1.24.3",
	}
}

// TestScanService_MissingSBOM_NoFlowScansANilSBOM is the property all three CVE flows have
// to agree on.
//
// Without generation or stored inventory, getOrCreateSBOM returns a zero SBOM and nil error, so
// sbom.Content is nil and nothing about the error tells a flow that. ScanCVE and ScanCP
// each check for it and stop with domain.ErrMissingSBOM. ScanRegistry did not, and handed
// the zero SBOM to the CVE scanner, which dereferences Content.
func TestScanService_MissingSBOM_NoFlowScansANilSBOM(t *testing.T) {
	t.Run("ScanRegistry", func(t *testing.T) {
		scanner := &recordingScanner{}
		s, _ := newScanServiceWithoutSBOMGeneration(scanner)

		ctx, err := s.ValidateScanRegistry(context.TODO(), registryWorkload())
		require.NoError(t, err)

		err = s.ScanRegistry(ctx)

		assert.ErrorIs(t, err, domain.ErrMissingSBOM)
		var scanErr *domain.ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, scanfailure.ReasonUnexpected, scanErr.Reason)
		assert.Empty(t, scanner.got, "no SBOM may reach the CVE scanner when none was produced")
	})

	t.Run("ScanCVE", func(t *testing.T) {
		scanner := &recordingScanner{}
		s, _ := newScanServiceWithoutSBOMGeneration(scanner)

		// ScanCVE additionally requires ImageHash; ScanRegistry does not.
		workload := registryWorkload()
		workload.ImageHash = "sha256:aaaa"
		ctx, err := s.ValidateScanCVE(context.TODO(), workload)
		require.NoError(t, err)

		err = s.ScanCVE(ctx)

		assert.ErrorIs(t, err, domain.ErrMissingSBOM)
		var scanErr *domain.ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, scanfailure.ReasonUnexpected, scanErr.Reason)
		assert.Empty(t, scanner.got, "no SBOM may reach the CVE scanner when none was produced")
	})
}

// TestScanService_MissingSBOM_ScannerNeverSeesNilContent states the consequence directly.
// The production scanner, GrypeAdapter.ScanSBOM, does `domainToSyft(*sbom.Content)`, so a
// zero SBOM reaching it is a nil dereference. The scan runs on a worker-pool goroutine
// with no recover, so that panic takes the process down rather than failing one scan.
func TestScanService_MissingSBOM_ScannerNeverSeesNilContent(t *testing.T) {
	scanner := &recordingScanner{}
	s, _ := newScanServiceWithoutSBOMGeneration(scanner)

	ctx, err := s.ValidateScanRegistry(context.TODO(), registryWorkload())
	require.NoError(t, err)
	_ = s.ScanRegistry(ctx)

	for _, sbom := range scanner.got {
		assert.NotNil(t, sbom.Content, "the CVE scanner dereferences Content; it must never be handed a nil one")
	}
}

type mockNilContentSBOMRepository struct {
	ports.SBOMRepository
	stored map[string]domain.SBOM
}

func newMockNilContentSBOMRepository() *mockNilContentSBOMRepository {
	return &mockNilContentSBOMRepository{
		stored: make(map[string]domain.SBOM),
	}
}

func (m *mockNilContentSBOMRepository) GetSBOM(ctx context.Context, name, SBOMCreatorVersion string) (domain.SBOM, error) {
	if sbom, ok := m.stored[name]; ok {
		return sbom, nil
	}
	return domain.SBOM{}, errors.New("not found")
}

func (m *mockNilContentSBOMRepository) StoreSBOM(ctx context.Context, sbom domain.SBOM, isFiltered bool) error {
	m.stored[sbom.Name] = sbom
	return nil
}

func (m *mockNilContentSBOMRepository) DeleteSBOM(ctx context.Context, name string) error {
	delete(m.stored, name)
	return nil
}

type mockCountingSBOMCreator struct {
	creator ports.SBOMCreator
	calls   int
}

func (m *mockCountingSBOMCreator) CreateSBOM(ctx context.Context, name, imageID, imageTag string, opts domain.RegistryOptions) (domain.SBOM, error) {
	m.calls++
	return m.creator.CreateSBOM(ctx, name, imageID, imageTag, opts)
}

func (m *mockCountingSBOMCreator) Version() string {
	return m.creator.Version()
}

func (m *mockCountingSBOMCreator) GetMaxSBOMSize() int {
	return m.creator.GetMaxSBOMSize()
}

func (m *mockCountingSBOMCreator) GetMaxImageSize() int64 {
	return m.creator.GetMaxImageSize()
}

func (m *mockCountingSBOMCreator) GetMemoryLimit() string {
	return m.creator.GetMemoryLimit()
}

func TestScanService_CachedTooLargeSBOM_ReusedWithoutRegeneration(t *testing.T) {
	workload := domain.ScanCommand{
		ImageSlug:          "test-too-large-image",
		ImageHash:          "sha256:1234567890abcdef",
		ImageTagNormalized: "test-too-large-image:latest",
		Wlid:               "wlid://cluster-a/namespace-b/deployment-c",
		ContainerName:      "cont",
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	t.Run("matching limit returns cached TooLarge marker without calling CreateSBOM", func(t *testing.T) {
		baseCreator := adapters.NewMockSBOMAdapter(false, false, false)
		countingCreator := &mockCountingSBOMCreator{creator: baseCreator}
		storage := newMockNilContentSBOMRepository()
		cveStorage := repositories.NewMemoryStorage(false, false)
		s := NewScanService(countingCreator, storage, adapters.NewMockCVEAdapter(), cveStorage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), true, false, true, false, false)

		tooLargeSBOM := domain.SBOM{
			Name:               workload.ImageSlug,
			Status:             helpersv1.TooLarge,
			Content:            nil, // Deliberately nil content
			SBOMCreatorVersion: s.sbomCreator.Version(),
			Annotations: map[string]string{
				domain.StatusReasonAnnotationKey: domain.ReasonSBOMTooLarge,
				domain.MaxSBOMSizeAnnotationKey:  fmt.Sprintf("%d", s.sbomCreator.GetMaxSBOMSize()),
				domain.MaxImageSizeAnnotationKey: fmt.Sprintf("%d", s.sbomCreator.GetMaxImageSize()),
				helpersv1.ImageIDMetadataKey:     workload.ImageSlug,
				helpersv1.ToolVersionMetadataKey: s.sbomCreator.Version(),
			},
		}
		require.NoError(t, storage.StoreSBOM(ctx, tooLargeSBOM, false))

		gotSBOM, storeErr, err := s.getOrCreateSBOM(ctx, workload)
		require.NoError(t, err)
		require.NoError(t, storeErr)
		assert.Equal(t, helpersv1.TooLarge, gotSBOM.Status)
		assert.Equal(t, 0, countingCreator.calls, "CreateSBOM must not be called when a matching-limit TooLarge marker is cached")
	})

	t.Run("changed or missing limit invalidates cached nil-content TooLarge marker and triggers CreateSBOM", func(t *testing.T) {
		baseCreator := adapters.NewMockSBOMAdapter(false, false, false)
		countingCreator := &mockCountingSBOMCreator{creator: baseCreator}
		storage := newMockNilContentSBOMRepository()
		cveStorage := repositories.NewMemoryStorage(false, false)
		s := NewScanService(countingCreator, storage, adapters.NewMockCVEAdapter(), cveStorage, adapters.NewMockPlatform(false, nil), adapters.NewMockRelevancyAdapter(), true, false, true, false, false)

		tooLargeSBOM := domain.SBOM{
			Name:               workload.ImageSlug,
			Status:             helpersv1.TooLarge,
			Content:            nil,
			SBOMCreatorVersion: s.sbomCreator.Version(),
			Annotations: map[string]string{
				domain.StatusReasonAnnotationKey: domain.ReasonSBOMTooLarge,
				domain.MaxSBOMSizeAnnotationKey:  "99999999", // Different max size
				domain.MaxImageSizeAnnotationKey: fmt.Sprintf("%d", s.sbomCreator.GetMaxImageSize()),
				helpersv1.ImageIDMetadataKey:     workload.ImageSlug,
				helpersv1.ToolVersionMetadataKey: s.sbomCreator.Version(),
			},
		}
		require.NoError(t, storage.StoreSBOM(ctx, tooLargeSBOM, false))

		gotSBOM, storeErr, err := s.getOrCreateSBOM(ctx, workload)
		require.NoError(t, err)
		require.NoError(t, storeErr)
		assert.NotEqual(t, helpersv1.TooLarge, gotSBOM.Status, "cached marker with changed limit must be invalidated")
		assert.Equal(t, 1, countingCreator.calls, "CreateSBOM must be called when cached marker limit does not match")
	})
}

func TestCredentialsFromAuth_WhitespaceAndNewlines(t *testing.T) {
	tests := []struct {
		name         string
		auth         string
		wantUsername string
		wantPassword string
	}{
		{
			name:         "clean base64",
			auth:         base64.StdEncoding.EncodeToString([]byte("user:pass")),
			wantUsername: "user",
			wantPassword: "pass",
		},
		{
			name:         "trailing newline",
			auth:         base64.StdEncoding.EncodeToString([]byte("user:pass")) + "\n",
			wantUsername: "user",
			wantPassword: "pass",
		},
		{
			name:         "trailing CRLF",
			auth:         base64.StdEncoding.EncodeToString([]byte("user:pass")) + "\r\n",
			wantUsername: "user",
			wantPassword: "pass",
		},
		{
			name:         "leading and trailing spaces and tabs",
			auth:         "  \t" + base64.StdEncoding.EncodeToString([]byte("user:pass")) + "  \n",
			wantUsername: "user",
			wantPassword: "pass",
		},
		{
			name:         "invalid base64 returns empty",
			auth:         "not-base64",
			wantUsername: "",
			wantPassword: "",
		},
		{
			name:         "missing colon returns empty",
			auth:         base64.StdEncoding.EncodeToString([]byte("userpass")),
			wantUsername: "",
			wantPassword: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, p := credentialsFromAuth(tt.auth)
			assert.Equal(t, tt.wantUsername, u)
			assert.Equal(t, tt.wantPassword, p)
		})
	}
}

func TestScanService_getOrCreateSBOM_GenerationDisabled(t *testing.T) {
	stored := domain.SBOM{Name: "existing", Status: "ready", Content: &v1beta1.SyftDocument{}}
	readErr := errors.New("storage unavailable")
	for _, tt := range []struct {
		name    string
		storage bool
		sbom    domain.SBOM
		err     error
		want    domain.SBOM
		wantErr error
	}{
		{name: "reads existing inventory", storage: true, sbom: stored, want: stored},
		{name: "missing inventory", storage: true},
		{name: "outdated inventory", storage: true, sbom: stored, err: domain.ErrOutdatedSBOM},
		{name: "storage failure", storage: true, err: readErr, wantErr: readErr},
		{name: "storage disabled", sbom: stored},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &ScanService{
				storage:        tt.storage,
				sbomRepository: &mockSBOMRepository{getSBOMSBOM: tt.sbom, getSBOMErr: tt.err},
				// If creation is accidentally attempted, this adapter fails the test expectations.
				sbomCreator: adapters.NewMockSBOMAdapter(true, false, false),
			}
			got, storeErr, err := s.getOrCreateSBOM(context.Background(), domain.ScanCommand{ImageSlug: "existing"})
			assert.Equal(t, tt.want, got)
			assert.NoError(t, storeErr)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestScanService_ScanCVE_StoredSBOMWithoutGeneration(t *testing.T) {
	scanner := &recordingScanner{}
	s, storage := newScanServiceWithoutSBOMGeneration(scanner)
	s.storage = true
	sbom := domain.SBOM{Name: "imageSlug", Status: "ready", SBOMCreatorVersion: s.sbomCreator.Version(), Content: &v1beta1.SyftDocument{}}
	require.NoError(t, storage.StoreSBOM(context.Background(), sbom, false))
	workload := registryWorkload()
	workload.ImageHash = "sha256:test"
	ctx, err := s.ValidateScanCVE(context.Background(), workload)
	require.NoError(t, err)
	require.NoError(t, s.ScanCVE(ctx))
	assert.Equal(t, []domain.SBOM{sbom}, scanner.got)
}

type vexCPRecordingScanner struct {
	ports.CVEScanner
	vexCalls int
	paths    []string
}

func (s *vexCPRecordingScanner) ScanSBOMWithVEX(ctx context.Context, sbom domain.SBOM, documents []vexbatch.Document) (domain.CVEManifest, error) {
	s.vexCalls++
	for _, document := range documents {
		s.paths = append(s.paths, document.Path)
		if _, err := os.Stat(document.Path); err != nil {
			return domain.CVEManifest{}, err
		}
	}
	return s.CVEScanner.ScanSBOM(ctx, sbom)
}

// TestScanService_ScanCPReusesExternalVEXSnapshot verifies full and relevant manifests
// are evaluated against the same staged VEX document and the batch is cleaned afterward.
func TestScanService_ScanCPReusesExternalVEXSnapshot(t *testing.T) {
	var fetches int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&fetches, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validExternalOpenVEX))
	}))
	defer server.Close()

	wlid := "wlid://cluster-minikube/namespace-kube-system/daemonset-kube-proxy"
	instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
	require.NoError(t, err)
	imageID := "sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	imageTag := "k8s.gcr.io/kube-proxy:v1.24.3"
	relevancy := stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
		ContainerName: "kube-proxy",
		ImageID:       imageID,
		ImageTag:      imageTag,
		InstanceID:    instanceID,
		Labels:        map[string]string{},
		RelevantFiles: mapset.NewSet[string]("/usr/local/bin/kube-proxy"),
		Wlid:          wlid,
	}}}

	scanner := &vexCPRecordingScanner{CVEScanner: adapters.NewMockCVEAdapter()}
	service := NewScanService(
		adapters.NewMockSBOMAdapter(false, false, false),
		repositories.NewMemoryStorage(false, false),
		scanner,
		repositories.NewMemoryStorage(false, false),
		adapters.NewMockPlatform(false, nil),
		relevancy,
		true, false, true, false, false,
	)
	service.SetVEXSources([]vexsource.Source{{URL: server.URL}})
	service.vexIngestor = vexsource.Ingestor{
		Fetcher: &safefetch.Fetcher{Client: server.Client(), MaxBytes: 1 << 20},
	}

	ctx, err := service.ValidateScanCP(context.Background(), domain.ScanCommand{
		Args: map[string]interface{}{
			domain.ArgsName:      "daemonset-kube-proxy",
			domain.ArgsNamespace: "kube-system",
		},
		Wlid: wlid,
	})
	require.NoError(t, err)
	require.NoError(t, service.ScanCP(ctx))

	require.EqualValues(t, 1, atomic.LoadInt32(&fetches), "one fetch per container evaluation")
	require.Equal(t, 2, scanner.vexCalls, "full and relevant SBOM scans must both use VEX")
	require.Len(t, scanner.paths, 2)
	require.Equal(t, scanner.paths[0], scanner.paths[1], "both scans must receive the same staged file")
	_, err = os.Stat(scanner.paths[0])
	require.ErrorIs(t, err, os.ErrNotExist, "staged VEX files are cleaned after both scans")
}

type adaptiveTestScanner struct {
	summaryTestScanner
	failRelevant bool
}

func (s *adaptiveTestScanner) ScanSBOM(ctx context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	if s.failRelevant && len(s.names) > 0 {
		return domain.CVEManifest{}, domain.ErrMockError
	}
	cve, err := s.summaryTestScanner.ScanSBOM(ctx, sbom)
	// The API server checks this annotation when reading a cached manifest.
	cve.Annotations[helpersv1.ToolVersionMetadataKey] = sbom.SBOMCreatorVersion
	return cve, err
}

func (*adaptiveTestScanner) Version() string { return "grype-vendors-new-matching-adaptive" }

// Simulate a concurrent scan applying the exception between the first
// cache read and the update. Only the initial read sees a stale version.
type staleImageRead struct {
	ports.CVERepository
	staleRead bool
}

func (r *staleImageRead) GetCVE(ctx context.Context, name, sbom, scanner, db string) (domain.CVEManifest, error) {
	cve, err := r.CVERepository.GetCVE(ctx, name, sbom, scanner, db)
	if !r.staleRead && err == nil && cve.Content != nil {
		r.staleRead = true
		cve.CachedResourceVersion = "superseded"
		cve.Content = v1.RestoreSuppressedMatches(cve.Content)
	}
	return cve, err
}

func TestAdaptiveVersionMissPreservesSuppressedReport(t *testing.T) {
	for _, scenario := range []string{
		"image", "workload", "first workload scan", "cached image only", "status stub", "relevancy failure", "relevancy failure after conflict",
		"existing summary only", "image retry", "registry retry", "partial suppression retry", "complete cache retry", "complete rescan", "changing exceptions",
	} {
		t.Run(scenario, func(t *testing.T) {
			platform := &recordingPlatform{getExceptionsErr: domain.ErrExceptionsDegraded}
			repo := repositories.NewFakeAPIServerStorage("custom-storage")
			scanner := &adaptiveTestScanner{}
			s, sbomVer, _, dbVer, ctx := newScanCVETestService(t, platform, repo, scanner)
			workload := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
			scan := s.ScanCVE
			switch scenario {
			case "registry retry":
				scan = s.ScanRegistry
			case "partial suppression retry", "complete cache retry", "complete rescan":
				platform.exceptions = exceptionPolicyForTest("CVE-B")
				platform.exceptions[0].Attributes = map[string]interface{}{"sourceKind": "SecurityException"}
			case "image", "image retry":
			default:
				const imageTag = "k8s.gcr.io/kube-proxy:v1.24.3"
				instanceID, err := instanceidhandlerv1.GenerateInstanceIDFromString("apiVersion-apps/v1/namespace-kube-system/kind-DaemonSet/name-kube-proxy/containerName-kube-proxy")
				require.NoError(t, err)
				workload.ImageSlug, err = names.ImageInfoToSlug(tools.NormalizeReference(imageTag), workload.ImageHash)
				require.NoError(t, err)
				workload.Args = map[string]interface{}{domain.ArgsName: "profile", domain.ArgsNamespace: "kube-system"}
				s.relevancyProvider = stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
					Wlid: workload.Wlid, ImageTag: imageTag, ImageID: workload.ImageHash,
					ContainerName: workload.ContainerName, InstanceID: instanceID,
					RelevantFiles: mapset.NewSet[string](), Labels: map[string]string{}, Completion: helpersv1.Full,
				}}}
				scan = s.ScanCP
			}
			ctx = addTimestamp(enrichContext(ctx, workload, s.Version()))
			switch scenario {
			case "relevancy failure after conflict":
				platform.getExceptionsErr = nil
				platform.exceptions = exceptionPolicyForTest("CVE-A")
				platform.exceptions[0].Attributes = map[string]interface{}{"sourceKind": "SecurityException"}
				require.NoError(t, scan(ctx))
				before, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				require.NotNil(t, before)
				require.NotEmpty(t, before.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name)
				require.Equal(t, int64(1), before.Spec.Severities.High.Relevant)
				stale := &staleImageRead{CVERepository: repo}
				s.cveRepository = stale
				scanner.failRelevant = true
				require.ErrorIs(t, scan(ctx), domain.ErrMockError)
				require.True(t, stale.staleRead)
				after, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				require.NotNil(t, after)
				require.Equal(t, before.Spec, after.Spec)
				return
			case "relevancy failure":
				scanner.failRelevant = true
				platform.getExceptionsErr = nil
				require.ErrorIs(t, scan(ctx), domain.ErrMockError)
				summary, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				require.NotNil(t, summary)
				require.Equal(t, workload.ImageSlug, summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
				require.Empty(t, summary.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name)
				return
			case "first workload scan", "cached image only", "status stub", "changing exceptions":
				if scenario == "changing exceptions" {
					// A second lookup in the same scan would drop the suppression from the runtime result.
					s.platform = &sequentialExceptionsPlatform{exceptions: []domain.CVEExceptions{exceptionPolicyForTest("CVE-A"), {}}}
				}
				expectedScans := 2
				if scenario == "cached image only" {
					require.NoError(t, repo.StoreCVE(ctx, domain.CVEManifest{
						Name: workload.ImageSlug, ReportCreatedAt: reportTimeForTest(),
						SBOMCreatorVersion: sbomVer, CVEScannerVersion: s.cveCacheVersion(), CVEDBVersion: dbVer,
						Annotations: map[string]string{helpersv1.ToolVersionMetadataKey: sbomVer},
						Content:     &v1beta1.GrypeDocument{},
					}, false))
					expectedScans = 1
				}
				if scenario == "status stub" {
					require.NoError(t, repo.StoreCVESummaryStub(ctx, helpersv1.UnsupportedSchema))
				}
				require.NoError(t, scan(ctx))
				require.Len(t, scanner.names, expectedScans)
				summary, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				require.NotNil(t, summary)
				require.NotEqual(t, helpersv1.UnsupportedSchema, summary.Annotations[helpersv1.StatusMetadataKey])
				refs := summary.Spec.Vulnerabilities
				require.Equal(t, workload.ImageSlug, refs.ImageVulnerabilitiesObj.Name)
				require.NotEmpty(t, refs.WorkloadVulnerabilitiesObj.Name)
				for _, name := range []string{refs.ImageVulnerabilitiesObj.Name, refs.WorkloadVulnerabilitiesObj.Name} {
					manifest, err := repo.StorageClient.VulnerabilityManifests("custom-storage").Get(ctx, name, metav1.GetOptions{})
					require.NoError(t, err)
					if scenario == "changing exceptions" {
						ignored := manifest.Spec.Payload.IgnoredMatches
						require.Len(t, ignored, 1, "both manifests must use the same exceptions")
						require.Equal(t, "CVE-A", ignored[0].Vulnerability.ID)
					}
				}
				return
			}
			const oldVersion = "grype-vendors-old-matching-adaptive"
			old := domain.CVEManifest{
				Name: workload.ImageSlug, ReportCreatedAt: reportTimeForTest(),
				SBOMCreatorVersion: sbomVer, CVEScannerVersion: oldVersion, CVEDBVersion: dbVer,
				Annotations: map[string]string{helpersv1.ToolVersionMetadataKey: sbomVer},
				Content:     &v1beta1.GrypeDocument{IgnoredMatches: []v1beta1.IgnoredMatch{ignoredMatchForTest("CVE-A")}},
			}
			if scenario == "image" || scenario == "workload" {
				require.NoError(t, repo.StoreCVE(ctx, old, false))
			}
			require.NoError(t, repo.StoreCVESummary(ctx, old, domain.CVEManifest{}, false))
			before, err := repo.GetCVESummary(ctx)
			require.NoError(t, err)
			require.NotNil(t, before)

			err = scan(ctx)
			assert.Error(t, err)
			require.Contains(t, scanner.names, old.Name, "version miss must rescan")
			after, err := repo.GetCVESummary(ctx)
			require.NoError(t, err)
			assert.Equal(t, before, after)
			if scenario != "image" && scenario != "workload" {
				if scenario == "complete cache retry" || scenario == "complete rescan" {
					platform.getExceptionsErr = nil
					if scenario == "complete rescan" {
						// A new scan does not inherit the previous manifest's annotations.
						fresh, err := scanner.ScanSBOM(ctx, domain.SBOM{Name: old.Name, SBOMCreatorVersion: sbomVer, Annotations: map[string]string{}})
						require.NoError(t, err)
						require.NoError(t, s.storeFilteredCVE(ctx, fresh, old.Name))
					} else {
						require.NoError(t, scan(ctx))
						require.Len(t, scanner.names, 1)
					}
					stored, err := repo.StorageClient.VulnerabilityManifests("custom-storage").Get(ctx, old.Name, metav1.GetOptions{})
					require.NoError(t, err)
					require.NotEqual(t, "true", stored.Annotations[incompleteExceptions])
					require.Len(t, stored.Spec.Payload.IgnoredMatches, 1)
					require.Equal(t, "CVE-B", stored.Spec.Payload.IgnoredMatches[0].Vulnerability.ID)
					return
				}
				if scenario == "partial suppression retry" {
					cached, err := repo.GetCVE(ctx, old.Name, sbomVer, s.cveCacheVersion(), dbVer)
					require.NoError(t, err)
					require.NotNil(t, cached.Content)
					require.Len(t, cached.Content.IgnoredMatches, 1)
					require.Equal(t, "CVE-B", cached.Content.IgnoredMatches[0].Vulnerability.ID)
				}
				platform.exceptions = nil
				require.ErrorIs(t, scan(ctx), domain.ErrExceptionsDegraded)
				assert.NotContains(t, scanner.names[1:], old.Name, "retry should use the cached image")
				retried, err := repo.GetCVESummary(ctx)
				require.NoError(t, err)
				assert.Equal(t, before, retried)
				return
			}
			stored, err := repo.GetCVE(ctx, old.Name, sbomVer, oldVersion, dbVer)
			require.NoError(t, err)
			require.NotNil(t, stored.Content)
			assert.Equal(t, old.Content.IgnoredMatches, stored.Content.IgnoredMatches)
		})
	}
}
