package v1

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/kubevuln/core/domain"
	sbomscanner "github.com/kubescape/kubevuln/pkg/sbomscanner/v1"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
)

// mockScannerClient implements sbomscanner.SBOMScannerClient for testing
type mockScannerClient struct {
	createSBOMFunc func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error)
	healthFunc     func(ctx context.Context) (string, bool, error)
	healthVersion  string
	healthReady    bool
	healthErr      error
}

func (m *mockScannerClient) CreateSBOM(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
	if m.createSBOMFunc != nil {
		return m.createSBOMFunc(ctx, req)
	}
	return nil, errors.New("not implemented")
}

func (m *mockScannerClient) Health(ctx context.Context) (string, bool, error) {
	if m.healthFunc != nil {
		return m.healthFunc(ctx)
	}
	return m.healthVersion, m.healthReady, m.healthErr
}

func (m *mockScannerClient) Ready() bool {
	return m.healthReady
}

func (m *mockScannerClient) Close() error {
	return nil
}

func TestSidecarSBOMAdapter_CreateSBOM_Success(t *testing.T) {
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			return &sbomscanner.ScanResult{
				SyftDocument: &v1beta1.SyftDocument{
					Artifacts: []v1beta1.SyftPackage{
						{PackageBasicData: v1beta1.PackageBasicData{Name: "test-pkg", Version: "1.0.0"}},
					},
				},
				SBOMSize:       1024,
				APKSizeChecked: true,
				Status:         helpersv1.Learning,
			}, nil
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	sbom, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "nginx:latest", domain.RegistryOptions{})
	require.NoError(t, err)
	assert.Equal(t, helpersv1.Learning, sbom.Status)
	assert.NotNil(t, sbom.Content)
	assert.Equal(t, domain.APKOwnershipSizeChecked, sbom.Annotations[domain.APKOwnershipAnnotation])
	assert.Len(t, sbom.Content.Artifacts, 1)
	assert.Equal(t, "test-pkg", sbom.Content.Artifacts[0].Name)
}

// TestSidecarSBOMAdapter_CreateSBOM_UsesOneVersionForBothFields is a CodeRabbit regression
// test: CreateSBOM used to call s.Version() twice — once for SBOMCreatorVersion, once for the
// ToolVersionMetadataKey annotation — so two independently-resolved calls could disagree
// (e.g. the first hits a transient Health() failure and returns "unknown" while a second,
// concurrent call already knows the real version). CreateSBOM must resolve the version once
// and use that single value for both fields, so a stored SBOM never carries two different
// creator versions.
func TestSidecarSBOMAdapter_CreateSBOM_UsesOneVersionForBothFields(t *testing.T) {
	var callCount int32
	mock := &mockScannerClient{
		healthFunc: func(ctx context.Context) (string, bool, error) {
			atomic.AddInt32(&callCount, 1)
			return "", false, errors.New("transient health check failure")
		},
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			return &sbomscanner.ScanResult{Status: helpersv1.Learning}, nil
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	sbom, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "nginx:latest", domain.RegistryOptions{})
	require.NoError(t, err)
	assert.Equal(t, int32(1), callCount, "CreateSBOM must resolve the version once, not once per field")
	assert.Equal(t, "unknown", sbom.SBOMCreatorVersion)
	assert.Equal(t, sbom.SBOMCreatorVersion, sbom.Annotations[helpersv1.ToolVersionMetadataKey],
		"SBOMCreatorVersion and the ToolVersionMetadataKey annotation must always agree")
}

func TestSidecarSBOMAdapter_CreateSBOM_TooLarge(t *testing.T) {
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			return &sbomscanner.ScanResult{
				SBOMSize: 999999999,
				Status:   helpersv1.TooLarge,
			}, nil
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	sbom, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "large-image:latest", domain.RegistryOptions{})
	require.NoError(t, err)
	assert.Equal(t, helpersv1.TooLarge, sbom.Status)
	assert.Nil(t, sbom.Content)
}

// TestSidecarSBOMAdapter_CreateSBOM_TooManyRequests is a regression test: the sidecar
// scanner reports a registry 429 as a plain StatusReason string over gRPC (see
// pkg/sbomscanner/v1/server.go). The adapter must wrap the domain.ErrTooManyRequests
// sentinel around that so ScanService.checkCreateSBOM's errors.Is(...) check recognizes it
// and records the image as rate limited, exactly as it already does for the in-process
// syft adapter's pull errors.
func TestSidecarSBOMAdapter_CreateSBOM_TooManyRequests(t *testing.T) {
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			return &sbomscanner.ScanResult{
				ErrorMessage: "received status code: 429",
				StatusReason: domain.ReasonTooManyRequests,
			}, nil
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	_, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "rate-limited-image:latest", domain.RegistryOptions{})
	require.Error(t, err)
	assert.True(t, errors.Is(err, domain.ErrTooManyRequests), "expected domain.ErrTooManyRequests to be recoverable via errors.Is, got: %v", err)
}

func TestSidecarSBOMAdapter_CreateSBOM_CrashRetry(t *testing.T) {
	callCount := 0
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			callCount++
			return nil, sbomscanner.ErrScannerCrashed
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	// First two attempts should return crash error (for retry)
	for i := 0; i < 2; i++ {
		_, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "crash-image:latest", domain.RegistryOptions{})
		require.Error(t, err)
		assert.ErrorIs(t, err, sbomscanner.ErrScannerCrashed)
	}

	// Third attempt should mark as TooLarge (exhausted retries)
	sbom, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "crash-image:latest", domain.RegistryOptions{})
	require.NoError(t, err)
	assert.Equal(t, helpersv1.TooLarge, sbom.Status)
	assert.Equal(t, 3, callCount)
	assert.Equal(t, domain.ReasonScannerOOM, sbom.Annotations[domain.StatusReasonAnnotationKey])
}

func TestSidecarSBOMAdapter_CreateSBOM_TransportUnavailableDoesNotBecomeTooLarge(t *testing.T) {
	callCount := 0
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			callCount++
			return nil, sbomscanner.ErrScannerUnavailable
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	for i := 0; i < maxCrashRetries+1; i++ {
		sbom, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "unavailable-image:latest", domain.RegistryOptions{})
		require.Error(t, err)
		assert.ErrorIs(t, err, sbomscanner.ErrScannerUnavailable)
		assert.Empty(t, sbom.Status)
		assert.NotContains(t, sbom.Annotations, domain.StatusReasonAnnotationKey)
	}

	assert.Equal(t, maxCrashRetries+1, callCount)
	assert.Empty(t, adapter.retryCount, "transport errors must not be tracked as crash retries")
}

// TestSidecarSBOMAdapter_CreateSBOM_EmptyDigestSendsTag is the regression guard for
// the double-normalization bug. A registry scan arrives with an empty image digest
// (imageID == "") and only a tag. The adapter is the single normalization point, so
// it must send the tag as-is to the scanner — ImageID == ImageTag == the tag — and
// must NOT graft the tag into a fake digest like repo@sha256:<tag>.
func TestSidecarSBOMAdapter_CreateSBOM_EmptyDigestSendsTag(t *testing.T) {
	const imageTag = "quay.io/systemtests/webgoat:latest"

	var got sbomscanner.ScanRequest
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(_ context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			got = req
			return &sbomscanner.ScanResult{Status: helpersv1.Learning}, nil
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	_, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", imageTag, domain.RegistryOptions{})
	require.NoError(t, err)

	assert.Equal(t, imageTag, got.ImageID, "empty digest must scan by tag, not be grafted into a digest")
	assert.Equal(t, imageTag, got.ImageTag)
	assert.Equal(t, got.ImageTag, got.ImageID, "ImageID and ImageTag must match for an empty-digest registry scan")
}

func TestSidecarSBOMAdapter_Version(t *testing.T) {
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)
	assert.Equal(t, "v0.100.0", adapter.Version())
}

// TestSidecarSBOMAdapter_Version_RecoversAfterTransientFailure is a regression test for
// #473: Version() used to cache its result behind a sync.Once, so a single failed/timed-out
// Health() call (e.g. a cold-start blip) permanently pinned every later call to "unknown" for
// the adapter's lifetime — corrupting the SBOM/CVE storage cache key. Version() must retry on
// the next call after a failure and only cache once Health() actually succeeds.
func TestSidecarSBOMAdapter_Version_RecoversAfterTransientFailure(t *testing.T) {
	callCount := 0
	mock := &mockScannerClient{
		healthFunc: func(ctx context.Context) (string, bool, error) {
			callCount++
			if callCount == 1 {
				return "", false, errors.New("transient health check failure")
			}
			return "v0.100.0", true, nil
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	assert.Equal(t, "unknown", adapter.Version(), "first call hits the transient failure")
	assert.Equal(t, "v0.100.0", adapter.Version(), "second call must retry, not replay the cached failure")
	assert.Equal(t, "v0.100.0", adapter.Version(), "once resolved, the real version stays cached")
	assert.Equal(t, 2, callCount, "a resolved version must not trigger further Health() calls")
}

// TestSidecarSBOMAdapter_Version_CoalescesConcurrentCalls is a regression test for a
// CodeRabbit follow-up on #473: Version() released versionMu before calling Health(), so two
// overlapping callers that both raced past the "not yet cached" check would each run their
// own independent Health() call. If one of those independent calls happened to fail while the
// other succeeded, the failing caller returned "unknown" even though the version was, at that
// same moment, already known via its sibling call. Overlapping callers must instead be
// coalesced into a single in-flight Health() call (via singleflight), so every caller in the
// race observes the same, single outcome.
//
// The two calls are deliberately ordered rather than merely fired concurrently: the second
// call is only started once the first is provably already inside Health() (via the started
// channel), which guarantees — by singleflight's own locking, not by timing luck — that the
// second call's Do() finds the first call already registered and joins it instead of racing
// to register its own. A bare "launch N goroutines and hope they overlap" design would be
// flaky, since a goroutine that arrives after the in-flight call has already completed
// legitimately starts a fresh call rather than a bug.
func TestSidecarSBOMAdapter_Version_CoalescesConcurrentCalls(t *testing.T) {
	var callCount int32
	started := make(chan struct{})
	release := make(chan struct{})
	mock := &mockScannerClient{
		healthFunc: func(ctx context.Context) (string, bool, error) {
			atomic.AddInt32(&callCount, 1)
			close(started)
			<-release
			return "v0.100.0", true, nil
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	var wg sync.WaitGroup
	results := make([]string, 2)

	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0] = adapter.Version()
	}()

	<-started // the first call is now registered in singleflight and blocked inside Health()

	wg.Add(1)
	go func() {
		defer wg.Done()
		results[1] = adapter.Version()
	}()

	// Give the second call a moment to reach Do() and join the in-flight call before it's
	// allowed to complete. The first call is held open the whole time, so there is no window
	// in which the second call could observe it as already finished.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	assert.Equal(t, int32(1), callCount, "the second, overlapping call must join the first instead of running its own Health()")
	assert.Equal(t, "v0.100.0", results[0])
	assert.Equal(t, "v0.100.0", results[1])
}

// TestSidecarSBOMAdapter_CreateSBOM_CrashRetry_EvictsStaleEntries is a regression test for
// #473: retryCount entries were only ever cleared on success or once maxCrashRetries was hit,
// so an image that crashed once and was never retried left a permanent entry, growing the map
// unboundedly over the adapter's lifetime (common with CI-generated unique tags/digests).
func TestSidecarSBOMAdapter_CreateSBOM_CrashRetry_EvictsStaleEntries(t *testing.T) {
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			return nil, sbomscanner.ErrScannerCrashed
		},
	}

	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)

	// A one-off crash for an image that is never retried.
	_, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "one-shot-image:latest", domain.RegistryOptions{})
	require.Error(t, err)
	require.Len(t, adapter.retryCount, 1)

	// Simulate that entry going stale.
	adapter.mu.Lock()
	adapter.retryCount["one-shot-image:latest"].lastSeen = time.Now().Add(-retryCountTTL - time.Minute)
	adapter.mu.Unlock()

	// A crash for a different image should sweep the stale entry out while recording its own.
	_, err = adapter.CreateSBOM(context.Background(), "test-sbom", "", "another-image:latest", domain.RegistryOptions{})
	require.Error(t, err)

	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	assert.NotContains(t, adapter.retryCount, "one-shot-image:latest", "stale entry must be evicted")
	assert.Contains(t, adapter.retryCount, "another-image:latest")
}

// The scanner protocol carries the SBOM size limit as an int32, so a configured maxSBOMSize
// above math.MaxInt32 wraps on a plain conversion. 2 GiB and 6 GiB become negative and 4 GiB
// becomes zero, each of which makes the scanner classify every SBOM as TooLarge and stop
// scanning entirely, while 5 GiB silently becomes a 1 GiB limit. Clamping keeps the limit at
// the largest value the protocol can express instead.
func TestSBOMSizeLimitForWire(t *testing.T) {
	const giB = 1024 * 1024 * 1024

	tests := []struct {
		name        string
		maxSBOMSize int
		want        int32
	}{
		{name: "default 20MiB is unchanged", maxSBOMSize: 20 * 1024 * 1024, want: 20 * 1024 * 1024},
		{name: "zero is unchanged", maxSBOMSize: 0, want: 0},
		{name: "exactly MaxInt32 is unchanged", maxSBOMSize: math.MaxInt32, want: math.MaxInt32},
		{name: "one over MaxInt32 clamps", maxSBOMSize: math.MaxInt32 + 1, want: math.MaxInt32},
		{name: "2 GiB clamps instead of going negative", maxSBOMSize: 2 * giB, want: math.MaxInt32},
		{name: "4 GiB clamps instead of becoming zero", maxSBOMSize: 4 * giB, want: math.MaxInt32},
		{name: "5 GiB clamps instead of silently becoming 1 GiB", maxSBOMSize: 5 * giB, want: math.MaxInt32},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sbomSizeLimitForWire(tt.maxSBOMSize)
			assert.Equal(t, tt.want, got)
			if tt.maxSBOMSize > 0 {
				assert.Positive(t, got, "a positive configured limit must stay positive on the wire")
			}
		})
	}
}

type fakeScannerStatus struct {
	killed     bool
	err        error
	calls      int
	start, end time.Time
}

func (f *fakeScannerStatus) OOMKilledBetween(_ context.Context, start, end time.Time) (bool, error) {
	f.calls++
	f.start, f.end = start, end
	return f.killed, f.err
}

func lostScannerAdapter(t *testing.T, status ScannerStatus) (*SidecarSBOMAdapter, *int) {
	t.Helper()
	callCount := 0
	mock := &mockScannerClient{
		healthVersion: "v0.100.0",
		healthReady:   true,
		createSBOMFunc: func(ctx context.Context, req sbomscanner.ScanRequest) (*sbomscanner.ScanResult, error) {
			callCount++
			return nil, sbomscanner.ErrScannerLost
		},
	}
	adapter := NewSidecarSBOMAdapter(mock, 5*time.Minute, 512*1024*1024, 20*1024*1024, false, "5Gi", nil)
	if status != nil {
		adapter.SetScannerStatus(status)
	}
	return adapter, &callCount
}

func TestSidecarSBOMAdapter_CreateSBOM_LostScanWithOOMEvidenceIsACrash(t *testing.T) {
	status := &fakeScannerStatus{killed: true}
	adapter, callCount := lostScannerAdapter(t, status)

	for i := 0; i < maxCrashRetries-1; i++ {
		_, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "oom-image:latest", domain.RegistryOptions{})
		require.Error(t, err)
		assert.ErrorIs(t, err, sbomscanner.ErrScannerCrashed)
		assert.NotErrorIs(t, err, sbomscanner.ErrScannerUnavailable)
	}

	sbom, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "oom-image:latest", domain.RegistryOptions{})
	require.NoError(t, err)
	assert.Equal(t, helpersv1.TooLarge, sbom.Status)
	assert.Equal(t, domain.ReasonScannerOOM, sbom.Annotations[domain.StatusReasonAnnotationKey])
	assert.Equal(t, maxCrashRetries, *callCount)
	assert.Equal(t, maxCrashRetries, status.calls, "the kubelet is asked once per lost scan")
	assert.False(t, status.end.Before(status.start), "the interval the kubelet is asked about is the call's own")
	assert.WithinDuration(t, time.Now(), status.end, time.Minute)
}

func TestSidecarSBOMAdapter_CreateSBOM_LostScanWithoutOOMEvidenceStaysUnavailable(t *testing.T) {
	// A sidecar restart or graceful stop drops the transport exactly like an OOM kill; without
	// the kubelet saying OOMKilled, repeated losses must never turn into a cached TooLarge.
	status := &fakeScannerStatus{killed: false}
	adapter, callCount := lostScannerAdapter(t, status)

	for i := 0; i < maxCrashRetries+1; i++ {
		sbom, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "restarted-image:latest", domain.RegistryOptions{})
		require.Error(t, err)
		assert.ErrorIs(t, err, sbomscanner.ErrScannerUnavailable)
		assert.NotErrorIs(t, err, sbomscanner.ErrScannerCrashed)
		assert.Empty(t, sbom.Status)
		assert.NotContains(t, sbom.Annotations, domain.StatusReasonAnnotationKey)
	}
	assert.Equal(t, maxCrashRetries+1, *callCount)
	assert.Empty(t, adapter.retryCount, "lost scans without OOM evidence are not crash retries")
}

func TestSidecarSBOMAdapter_CreateSBOM_LostScanWithoutStatusStaysUnavailable(t *testing.T) {
	adapter, _ := lostScannerAdapter(t, nil)
	_, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "lost-image:latest", domain.RegistryOptions{})
	require.Error(t, err)
	assert.ErrorIs(t, err, sbomscanner.ErrScannerUnavailable)
	assert.Empty(t, adapter.retryCount)
}

func TestSidecarSBOMAdapter_CreateSBOM_LostScanWhenStatusFailsStaysUnavailable(t *testing.T) {
	adapter, _ := lostScannerAdapter(t, &fakeScannerStatus{err: assert.AnError})
	_, err := adapter.CreateSBOM(context.Background(), "test-sbom", "", "lost-image:latest", domain.RegistryOptions{})
	require.Error(t, err)
	assert.ErrorIs(t, err, sbomscanner.ErrScannerUnavailable)
	assert.Empty(t, adapter.retryCount)
}
