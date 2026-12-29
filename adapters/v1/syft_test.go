package v1

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DmitriyVTitov/size"
	"github.com/anchore/syft/syft/format/syftjson/model"
	"github.com/gofrs/flock"
	"github.com/kinbiko/jsonassert"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/internal/metrics"
	"github.com/kubescape/kubevuln/internal/syftmeta"
	"github.com/kubescape/kubevuln/internal/syftsource"
	"github.com/kubescape/kubevuln/internal/testfixture"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_syftAdapter_Version(t *testing.T) {
	s := NewSyftAdapter(5*time.Minute, 512*1024*1024, 20*1024*1024, false, nil)
	version := s.Version()
	assert.NotEqual(t, version, "")
}

func Test_syftAdapter_transformations(t *testing.T) {
	// Load from file
	b := testfixture.Bytes("testdata/alpine-sbom.json")

	// Convert to model.Document
	var d model.Document
	err := json.Unmarshal(b, &d)
	require.NoError(t, err)

	// Convert to syft.sbom
	sbom := toSyftModel(d)

	// Convert to domain.sbom
	domainSBOM, err := syftmeta.ToDomain(*sbom)
	require.NoError(t, err)

	// compare file with domain.sbom
	ja := jsonassert.New(t)
	b2, err := json.Marshal(domainSBOM)
	require.NoError(t, err)
	ja.Assert(string(b2), string(b))
}

func TestNormalizeImageID(t *testing.T) {
	tests := []struct {
		name     string
		imageID  string
		imageTag string
		want     string
	}{
		{
			name:     "replicaset-kubevuln-666dbffc4f-kubevuln-ca1b-6f47",
			imageID:  "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
			imageTag: "quay.io/kubescape/kubevuln:v0.3.2",
			want:     "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
		},
		{
			name:     "trap",
			imageID:  "sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
			imageTag: "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
			want:     "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
		},
		{
			name:     "trap 2",
			imageID:  "@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
			imageTag: "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
			want:     "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
		},
		{
			name:     "trap 3",
			imageID:  "titi@toto@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
			imageTag: "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
			want:     "quay.io/kubescape/kubevuln@sha256:94cbbb94f8d6bdf2529d5f9c5279ac4c7411182f4e8e5a3d0b5e8f10a465f73a",
		},
		{
			name:     "quay.io-kubescape-kubescape-v3.0.3-88a469",
			imageID:  "86413975e2d0330176894e4f3f5987505ed27b1191f2537797fbbf345b88a469",
			imageTag: "quay.io/kubescape/kubescape:v3.0.3",
			want:     "quay.io/kubescape/kubescape@sha256:86413975e2d0330176894e4f3f5987505ed27b1191f2537797fbbf345b88a469",
		},
		{
			name:     "registry.k8s.io-kube-scheduler-v1.28.4-3d2c54",
			imageID:  "sha256:05c284c929889d88306fdb3dd14ee2d0132543740f9e247685243214fc3d2c54",
			imageTag: "registry.k8s.io/kube-scheduler:v1.28.4",
			want:     "registry.k8s.io/kube-scheduler@sha256:05c284c929889d88306fdb3dd14ee2d0132543740f9e247685243214fc3d2c54",
		},
		{
			// registry scans normalize twice: once when building the command, once in CreateSBOM
			name:     "already normalized registry tag",
			imageID:  "registry.example.com/team/app:PR-1-abc",
			imageTag: "registry.example.com/team/app:PR-1-abc",
			want:     "registry.example.com/team/app:PR-1-abc",
		},
		{
			name:     "already normalized registry tag with digest",
			imageID:  "docker.io/library/nginx:latest@sha256:73e957703f1266530db0aeac1fd6a3f87c1e59943f4c13eb340bb8521c6041d7",
			imageTag: "docker.io/library/nginx:latest@sha256:73e957703f1266530db0aeac1fd6a3f87c1e59943f4c13eb340bb8521c6041d7",
			want:     "docker.io/library/nginx:latest@sha256:73e957703f1266530db0aeac1fd6a3f87c1e59943f4c13eb340bb8521c6041d7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equalf(t, tt.want, NormalizeImageID(tt.imageID, tt.imageTag), "normalizeImageID(%v, %v)", tt.imageID, tt.imageTag)
		})
	}
}

func TestRewriteImageRef(t *testing.T) {
	tests := []struct {
		name     string
		imageRef string
		proxyMap map[string]string
		want     string
	}{
		{
			name:     "nil map returns original",
			imageRef: "docker.io/library/nginx:latest",
			proxyMap: nil,
			want:     "docker.io/library/nginx:latest",
		},
		{
			name:     "empty map returns original",
			imageRef: "docker.io/library/nginx:latest",
			proxyMap: map[string]string{},
			want:     "docker.io/library/nginx:latest",
		},
		{
			name:     "empty proxy value is skipped, returns original",
			imageRef: "docker.io/library/nginx:latest",
			proxyMap: map[string]string{"docker.io": ""},
			want:     "docker.io/library/nginx:latest",
		},
		{
			name:     "trailing slash in proxy value is stripped",
			imageRef: "docker.io/library/nginx:latest",
			proxyMap: map[string]string{"docker.io": "mirror.io/"},
			want:     "mirror.io/library/nginx:latest",
		},
		{
			name:     "basic rewrite",
			imageRef: "docker.io/library/alpine:3.18",
			proxyMap: map[string]string{"docker.io": "mirror.example.com"},
			want:     "mirror.example.com/library/alpine:3.18",
		},
		{
			name:     "index.docker.io in ref matched by docker.io key",
			imageRef: "index.docker.io/library/alpine:latest",
			proxyMap: map[string]string{"docker.io": "mirror.example.com"},
			want:     "mirror.example.com/library/alpine:latest",
		},
		{
			name:     "docker.io in ref matched by index.docker.io key",
			imageRef: "docker.io/library/alpine:latest",
			proxyMap: map[string]string{"index.docker.io": "mirror.example.com"},
			want:     "mirror.example.com/library/alpine:latest",
		},
		{
			name:     "digest ref is rewritten",
			imageRef: "docker.io/library/alpine@sha256:e2e16842c9b54d985bf1ef9242a313f36b856181f188de21313820e177002501",
			proxyMap: map[string]string{"docker.io": "mirror.example.com"},
			want:     "mirror.example.com/library/alpine@sha256:e2e16842c9b54d985bf1ef9242a313f36b856181f188de21313820e177002501",
		},
		{
			name:     "non-matching prefix returns original",
			imageRef: "quay.io/kubescape/kubevuln:latest",
			proxyMap: map[string]string{"docker.io": "mirror.example.com"},
			want:     "quay.io/kubescape/kubevuln:latest",
		},
		{
			name:     "longest prefix wins over shorter prefix",
			imageRef: "docker.io/library/nginx:latest",
			proxyMap: map[string]string{
				"docker.io":         "generic-mirror.example.com",
				"docker.io/library": "library-mirror.example.com",
			},
			want: "library-mirror.example.com/nginx:latest",
		},
		{
			name:     "multiple entries, correct one matches",
			imageRef: "quay.io/kubescape/kubevuln:latest",
			proxyMap: map[string]string{
				"docker.io": "mirror.example.com",
				"quay.io":   "quay-mirror.example.com",
			},
			want: "quay-mirror.example.com/kubescape/kubevuln:latest",
		},
		{
			// #883: index.docker.io sorts before docker.io by length, so the alias
			// fallback used to win even though docker.io/... is docker.io's own,
			// more specific, direct match.
			name:     "both docker.io and index.docker.io configured: docker.io ref uses its own entry",
			imageRef: "docker.io/library/nginx:latest",
			proxyMap: map[string]string{
				"docker.io":       "mirror-a.example.com",
				"index.docker.io": "mirror-b.example.com",
			},
			want: "mirror-a.example.com/library/nginx:latest",
		},
		{
			name:     "both docker.io and index.docker.io configured: index.docker.io ref uses its own entry",
			imageRef: "index.docker.io/library/nginx:latest",
			proxyMap: map[string]string{
				"docker.io":       "mirror-a.example.com",
				"index.docker.io": "mirror-b.example.com",
			},
			want: "mirror-b.example.com/library/nginx:latest",
		},
		{
			// The alias must still apply when only one of the pair has a usable value:
			// an empty index.docker.io entry does not block docker.io's alias fallback.
			name:     "index.docker.io entry present but empty does not block the docker.io alias fallback",
			imageRef: "index.docker.io/library/alpine:latest",
			proxyMap: map[string]string{
				"docker.io":       "mirror.example.com",
				"index.docker.io": "",
			},
			want: "mirror.example.com/library/alpine:latest",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, rewriteImageRef(tt.imageRef, tt.proxyMap))
		})
	}
}

func Test_syftAdapter_CreateSBOM_CanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)
	_, err := adapter.CreateSBOM(ctx, "test", "library/alpine@sha256:e2e16842c9b54d985bf1ef9242a313f36b856181f188de21313820e177002501", "library/alpine:latest", domain.RegistryOptions{})

	require.True(t, errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "context canceled"))
}

func Test_syftAdapter_CreateSBOM_TimeoutContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()
	<-ctx.Done() // wait for context deadline

	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)
	sbom, err := adapter.CreateSBOM(ctx, "test", "library/alpine@sha256:e2e16842c9b54d985bf1ef9242a313f36b856181f188de21313820e177002501", "library/alpine:latest", domain.RegistryOptions{})

	assert.NoError(t, err)
	assert.Equal(t, helpersv1.Incomplete, sbom.Status)
}

// Test_syftAdapter_CreateSBOM_AlreadyCanceledContextNeverReachesRegistry guards the
// pullSem-acquisition race a plain "select on the semaphore vs. ctxWithTimeout.Done()" leaves
// open: when the semaphore is uncontended, an already-canceled (or already-expired) context can
// still win the acquire case, since select does not prefer one ready case over another. Without
// re-checking ctxWithTimeout right after acquiring, CreateSBOM would then proceed into a real
// registry pull with a context already known to be dead, only to fail once
// registryauth.ResolveSource itself notices - wasted work Test_syftAdapter_CreateSBOM_
// CanceledContext/TimeoutContext above cannot detect, since they assert only the returned
// error/status, not whether the registry was ever actually contacted.
func Test_syftAdapter_CreateSBOM_AlreadyCanceledContextNeverReachesRegistry(t *testing.T) {
	var requestReceived atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestReceived.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	// scanTimeout is intentionally generous: pullSem is uncontended here, so any observed
	// cancellation comes from the caller's own already-canceled ctx, not from scanTimeout.
	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled before CreateSBOM is even called

	_, err = adapter.CreateSBOM(ctx, "test", "", u.Host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})

	require.Error(t, err)
	assert.True(t, errors.Is(err, context.Canceled))
	assert.False(t, requestReceived.Load(),
		"an already-canceled context must never reach the registry, even when pullSem is uncontended")
}

// Test_syftAdapter_CreateSBOM_AlreadyExpiredContextDoesNotRecordPullSemaphoreMetric is a
// regression test for a follow-up on #941/#942: contextAlreadyDeadResult (the pre-acquire check,
// and the post-acquire race check against an uncontended pullSem) must not be misclassified as
// pull-semaphore contention. An already-expired context racing a free pullSem never actually
// waits for it - the acquire either never happens or succeeds immediately - so it must degrade
// the same ordinary way every other resolution-phase timeout in CreateSBOM already does
// (FallbackCategorySizeClassification), and must never increment FallbackCategoryPullSemaphore,
// which is reserved for pullSemStuckResult - a call that genuinely blocked because another scan
// was holding the semaphore.
func Test_syftAdapter_CreateSBOM_AlreadyExpiredContextDoesNotRecordPullSemaphoreMetric(t *testing.T) {
	m, err := metrics.New()
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()
	<-ctx.Done() // wait for the deadline to actually pass before calling CreateSBOM

	// scanTimeout is intentionally generous and pullSem is uncontended (no other call is in
	// flight): any Incomplete result here comes from the caller's own already-expired ctx, not
	// from scanTimeout elapsing or from real semaphore contention.
	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)

	domainSBOM, err := adapter.CreateSBOM(ctx, "test", "library/alpine@sha256:e2e16842c9b54d985bf1ef9242a313f36b856181f188de21313820e177002501", "library/alpine:latest", domain.RegistryOptions{})

	require.NoError(t, err)
	assert.Equal(t, helpersv1.Incomplete, domainSBOM.Status)

	req := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)
	body := w.Body.String()
	assert.NotContains(t, body, `category="pull_semaphore"`,
		"an already-expired context racing a free pullSem is not semaphore contention and must not be recorded as such")
	assert.Contains(t, body,
		`kubevuln_scan_fallbacks_total{category="size_classification",component="in_process",outcome="classified",strategy="incomplete"} 1`,
		"it must instead be classified the same ordinary way every resolution-phase timeout already is")
}

// activeScanLockPathForTest must match internal/tools' own unexported activeScanLockPath(os.TempDir()):
// same directory (os.TempDir(), which BeginActiveTempDirUse is always called with here and in
// pkg/sbomscanner/v1), same filename. There is no exported way to ask tools for this path, so it
// is duplicated here deliberately, the same way #796's own evidence had to cite it as a literal
// to describe the mechanism from outside internal/tools.
func activeScanLockPathForTest() string {
	return filepath.Join(os.TempDir(), ".kubevuln-active-scan.lock")
}

// Test_syftAdapter_CreateSBOM_PullHoldsTempDirGuard is the regression test for #796:
// BeginActiveTempDirUse used to be registered only once the pull had already finished (right
// before cataloguing started), leaving the pull itself - which is what actually creates the
// stereoscope temp dir and downloads layers into it - completely unprotected against a
// concurrent StartPeriodicTempDirSweep pass in this process or the sidecar's, sharing the same
// os.TempDir(). This stalls a real pull mid-flight (the manifest request never completes until
// released) and, while it's stalled, asserts that a fresh, independent handle on the same
// cross-process lease file cannot take the exclusive lock StartPeriodicTempDirSweep's own
// acquireSweepLease needs before it will remove anything - proving the guard is held for the
// pull, not just for cataloguing afterward.
func Test_syftAdapter_CreateSBOM_PullHoldsTempDirGuard(t *testing.T) {
	// Both this test and its sidecar counterpart (pkg/sbomscanner/v1) contend for the same
	// process-global lease file under os.TempDir(), and go test runs packages as concurrent
	// processes. Redirect os.TempDir() to a directory private to this test - it reads TMPDIR
	// at call time - so the two can never observe each other's lease.
	t.Setenv("TMPDIR", t.TempDir())

	release := make(chan struct{})
	pullStarted := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			w.WriteHeader(http.StatusOK)
			return
		}
		// Never respond to the manifest request until the test releases it - a connection
		// that accepts the request but stalls, not one that errors or refuses outright, so
		// the pull is genuinely still in flight while this test inspects the lease.
		once.Do(func() { close(pullStarted) })
		<-release
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	adapter := NewSyftAdapter(30*time.Second, 100*1024*1024, 10*1024*1024, false, nil)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = adapter.CreateSBOM(context.Background(), "test", "", u.Host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
	}()

	select {
	case <-pullStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("pull never reached the manifest request")
	}

	independentLease := flock.New(activeScanLockPathForTest())
	locked, lockErr := independentLease.TryLock()
	require.NoError(t, lockErr, "probing the sweep's exclusive lease must not itself fail")
	if locked {
		_ = independentLease.Unlock()
	}
	assert.False(t, locked, "a sweep's exclusive lease must not be acquirable while a pull is still in flight, before cataloguing has even started")

	close(release)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("CreateSBOM never returned after the pull was released")
	}

	// The lease must be fully released once CreateSBOM has returned, so a genuinely stale
	// directory left by some other, truly abandoned run can still be swept afterward.
	require.Eventually(t, func() bool {
		l := flock.New(activeScanLockPathForTest())
		ok, lockErr := l.TryLock()
		if lockErr != nil {
			return false
		}
		if ok {
			_ = l.Unlock()
		}
		return ok
	}, 5*time.Second, 50*time.Millisecond, "the temp-dir guard must be released once CreateSBOM returns")
}

// mockRegistryImage serves a minimal single-layer image so syft.GetSource resolves without a
// network, letting a test reach CreateSBOM's deadline handling. Returns the registry host.
func mockRegistryImage(t *testing.T) string {
	t.Helper()

	layer := &bytes.Buffer{}
	gz := gzip.NewWriter(layer)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "etc/hostname", Mode: 0o644, Size: 4}))
	_, err := tw.Write([]byte("test"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	layerBytes := layer.Bytes()
	layerHash := fmt.Sprintf("%x", sha256.Sum256(layerBytes))

	uncompressed := &bytes.Buffer{}
	zr, err := gzip.NewReader(bytes.NewReader(layerBytes))
	require.NoError(t, err)
	_, err = io.Copy(uncompressed, zr)
	require.NoError(t, err)
	diffID := fmt.Sprintf("%x", sha256.Sum256(uncompressed.Bytes()))

	configBytes := []byte(fmt.Sprintf(
		`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}`, diffID))
	configHash := fmt.Sprintf("%x", sha256.Sum256(configBytes))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/test-image/manifests/latest":
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
			_, _ = w.Write([]byte(fmt.Sprintf(`{
				"schemaVersion": 2,
				"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
				"config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": %d, "digest": "sha256:%s"},
				"layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": %d, "digest": "sha256:%s"}]
			}`, len(configBytes), configHash, len(layerBytes), layerHash)))
		case "/v2/test-image/blobs/sha256:" + configHash:
			_, _ = w.Write(configBytes)
		case "/v2/test-image/blobs/sha256:" + layerHash:
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	u, err := url.Parse(server.URL)
	require.NoError(t, err)
	return u.Host
}

// deadline.Run cannot stop its work function, and Syft's cataloguers do not observe
// cancellation, so on timeout the Syft goroutine keeps running and finishes after CreateSBOM
// has already returned Incomplete. The work function must therefore share nothing with the
// caller. Run under -race, this fails if it writes a variable the caller reads.
func Test_syftAdapter_CreateSBOM_TimeoutDoesNotRaceWithAbandonedSyft(t *testing.T) {
	host := mockRegistryImage(t)

	finished := make(chan struct{})
	cataloger := syftsource.SBOMCatalogerFunc(func(_ context.Context, _ source.Source, _ *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
		time.Sleep(1500 * time.Millisecond)
		defer close(finished)
		return &sbom.SBOM{}, nil
	})

	adapter := NewSyftAdapter(1*time.Second, 1<<30, 1<<30, false, nil).WithCataloger(cataloger)
	domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})

	require.NoError(t, err)
	assert.Equal(t, helpersv1.Incomplete, domainSBOM.Status, "the deadline must surface as Incomplete")

	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("stand-in Syft never finished")
	}
	assert.Equal(t, helpersv1.Incomplete, domainSBOM.Status, "the late write must not affect the result")
}

// Test_syftAdapter_CreateSBOM_SerializesWithAbandonedGoroutineAfterTimeout is a regression test
// for #687: pullMutex exists to prevent concurrent pulls/cataloging from exhausting disk, but
// was released via a defer in CreateSBOM's own return path. Since deadline.Run cannot stop the
// goroutine it spawns, a timed-out call's abandoned goroutine keeps running after CreateSBOM
// returns Incomplete - so releasing the mutex at that point let a second CreateSBOM call start
// pulling/cataloging fully concurrently with the still-running first one. This asserts the
// second call cannot reach its own cataloging step until the first call's abandoned goroutine
// has actually finished.
func Test_syftAdapter_CreateSBOM_SerializesWithAbandonedGoroutineAfterTimeout(t *testing.T) {
	host := mockRegistryImage(t)

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstAbandonedGoroutineFinished := make(chan struct{})
	secondStarted := make(chan struct{})

	var calls atomic.Int32
	cataloger := syftsource.SBOMCatalogerFunc(func(_ context.Context, _ source.Source, _ *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
		if calls.Add(1) == 1 {
			close(firstStarted)
			<-releaseFirst
			close(firstAbandonedGoroutineFinished)
			return &sbom.SBOM{}, nil
		}
		close(secondStarted)
		return &sbom.SBOM{}, nil
	})

	adapter := NewSyftAdapter(1*time.Second, 1<<30, 1<<30, false, nil).WithCataloger(cataloger)

	type createSBOMResult struct {
		domainSBOM domain.SBOM
		err        error
	}

	firstReturned := make(chan struct{})
	firstResult := make(chan createSBOMResult, 1)
	go func() {
		defer close(firstReturned)
		domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
		firstResult <- createSBOMResult{domainSBOM, err}
	}()

	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("first call's stand-in Syft never started")
	}
	select {
	case <-firstReturned:
	case <-time.After(5 * time.Second):
		t.Fatal("first CreateSBOM call never returned once its deadline elapsed")
	}
	firstRes := <-firstResult
	require.NoError(t, firstRes.err)
	assert.Equal(t, helpersv1.Incomplete, firstRes.domainSBOM.Status)
	// CreateSBOM has returned Incomplete, but its abandoned goroutine is still blocked in
	// the cataloger, holding pullMutex.

	secondReturned := make(chan struct{})
	secondResult := make(chan createSBOMResult, 1)
	go func() {
		defer close(secondReturned)
		domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
		secondResult <- createSBOMResult{domainSBOM, err}
	}()

	select {
	case <-secondStarted:
		t.Fatal("second CreateSBOM call reached cataloging while the first call's abandoned goroutine was still running")
	case <-time.After(300 * time.Millisecond):
		// expected: the second call is blocked waiting for pullMutex
	}

	close(releaseFirst)

	select {
	case <-firstAbandonedGoroutineFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("first call's abandoned goroutine never finished")
	}
	select {
	case <-secondStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("second call never proceeded once the first call's abandoned goroutine released pullMutex")
	}
	select {
	case <-secondReturned:
	case <-time.After(5 * time.Second):
		t.Fatal("second CreateSBOM call never returned")
	}
	secondRes := <-secondResult
	require.NoError(t, secondRes.err)
}

// Test_syftAdapter_CreateSBOM_GivesUpWaitingForPermanentlyStuckPullSem is a regression test for
// #941: acquiring pullSem used to be a bare, unbounded sync.Mutex.Lock() with no timeout or
// context check. Once one call's abandoned goroutine holds it forever - a corrupt archive, a
// cataloguer bug, or a stalled local filesystem, none of which Syft's cataloguers can be
// cancelled out of - every future CreateSBOM call in the process blocked on that Lock()
// indefinitely, with no liveness/readiness signal to ever recover the pod.
//
// Unlike Test_syftAdapter_CreateSBOM_SerializesWithAbandonedGoroutineAfterTimeout, whose first
// call's abandoned goroutine eventually releases pullSem, this test's first call never releases
// it at all, modeling the permanently-stuck case #941 describes. The second call must still
// return (Incomplete, nil error) within its own scanTimeout budget instead of hanging forever.
//
// It also covers #941's acceptance criterion 4: the second call's give-up must be observable
// as its own metrics.FallbackCategoryPullSemaphore series, distinct from the generic
// FallbackCategorySizeClassification/FallbackStrategyIncomplete series every other timeout path
// in CreateSBOM already emits - see internal/metrics.TestRecordScanFallback_
// PullSemaphoreCategoryIsDistinctFromSizeClassification for the metrics-package-level half of
// that guarantee.
func Test_syftAdapter_CreateSBOM_GivesUpWaitingForPermanentlyStuckPullSem(t *testing.T) {
	m, err := metrics.New()
	require.NoError(t, err)

	host := mockRegistryImage(t)

	firstStarted := make(chan struct{})
	blockForever := make(chan struct{}) // deliberately never closed
	secondStarted := make(chan struct{})

	var calls atomic.Int32
	cataloger := syftsource.SBOMCatalogerFunc(func(_ context.Context, _ source.Source, _ *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
		if calls.Add(1) == 1 {
			close(firstStarted)
			<-blockForever
			return &sbom.SBOM{}, nil // unreachable: this goroutine never returns
		}
		close(secondStarted)
		return &sbom.SBOM{}, nil
	})

	// scanTimeout is deliberately a few seconds, not sub-second: it must comfortably cover the
	// first call's real (if local) HTTP source resolution against mockRegistryImage, so that
	// call reaches the cataloger - and therefore firstStarted - instead of timing out during
	// resolution itself on a loaded machine, before ever holding pullSem.
	adapter := NewSyftAdapter(2*time.Second, 1<<30, 1<<30, false, nil).WithCataloger(cataloger)

	type createSBOMResult struct {
		domainSBOM domain.SBOM
		err        error
	}

	firstResult := make(chan createSBOMResult, 1)
	go func() {
		domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
		firstResult <- createSBOMResult{domainSBOM, err}
	}()

	select {
	case <-firstStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("first call's stand-in Syft never started")
	}

	var firstRes createSBOMResult
	select {
	case firstRes = <-firstResult:
	case <-time.After(10 * time.Second):
		t.Fatal("first CreateSBOM call never returned once its deadline elapsed")
	}
	require.NoError(t, firstRes.err)
	assert.Equal(t, helpersv1.Incomplete, firstRes.domainSBOM.Status)
	// The first call's abandoned goroutine is now permanently blocked in the cataloger - it will
	// never close blockForever - so it holds pullSem forever.

	start := time.Now()
	secondDomainSBOM, secondErr := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
	elapsed := time.Since(start)

	require.NoError(t, secondErr)
	assert.Equal(t, helpersv1.Incomplete, secondDomainSBOM.Status,
		"a second call must degrade to Incomplete instead of hanging forever when pullSem is held by a permanently stuck previous scan")
	// A generous multiple of scanTimeout (2s), not a tight bound: the point is proving this
	// call gives up at all instead of hanging forever (which would instead hit go test's own
	// -timeout), not pinning the exact wait down to the second on a possibly loaded machine.
	assert.Less(t, elapsed, 10*time.Second,
		"the second call must give up waiting for pullSem within its own scanTimeout budget instead of blocking indefinitely")

	select {
	case <-secondStarted:
		t.Fatal("second call must never reach cataloging while pullSem is permanently held")
	default:
	}

	req := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)
	body := w.Body.String()
	assert.Contains(t, body,
		`kubevuln_scan_fallbacks_total{category="pull_semaphore",component="in_process",outcome="classified",strategy="incomplete"} 1`,
		"a stuck-pullSem give-up must be recorded under its own pull_semaphore category, not folded into size_classification")
}

// Test_syftAdapter_CreateSBOM_CanceledWhileWaitingForStuckPullSem covers the other half of
// #941's fix: a caller that cancels its own context while waiting for a permanently-stuck
// pullSem must see that cancellation immediately, as context.Canceled, rather than only being
// released once the adapter's own (much longer) scanTimeout elapses.
func Test_syftAdapter_CreateSBOM_CanceledWhileWaitingForStuckPullSem(t *testing.T) {
	host := mockRegistryImage(t)

	firstStarted := make(chan struct{})
	blockForever := make(chan struct{}) // deliberately never closed

	var calls atomic.Int32
	cataloger := syftsource.SBOMCatalogerFunc(func(_ context.Context, _ source.Source, _ *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
		if calls.Add(1) == 1 {
			close(firstStarted)
			<-blockForever
			return &sbom.SBOM{}, nil // unreachable
		}
		return &sbom.SBOM{}, nil
	})

	// A scanTimeout much longer than the cancellation below proves cancellation is honored on
	// its own, not merely because scanTimeout happened to also elapse.
	adapter := NewSyftAdapter(10*time.Second, 1<<30, 1<<30, false, nil).WithCataloger(cataloger)

	go func() {
		_, _ = adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
	}()
	select {
	case <-firstStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("first call's stand-in Syft never started")
	}
	// pullSem is now held by the first call's still-running goroutine; the second call below
	// contends on acquiring it.

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)

	start := time.Now()
	_, err := adapter.CreateSBOM(ctx, "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.True(t, errors.Is(err, context.Canceled), "a caller-cancelled wait for pullSem must surface as context.Canceled")
	assert.Less(t, elapsed, 2*time.Second, "cancellation must be honored immediately, not only once scanTimeout (10s) elapses")
}

// Test_pullSemWasContended covers the other side of the nondeterministic-select race
// documented at the call sites in CreateSBOM: ctxWithTimeout.Done() firing does not by itself
// mean pullSem was actually held by another scan, since select does not prefer either ready
// case deterministically when both are ready at once. pullSemWasContended's non-blocking
// acquire attempt must tell a genuinely held pullSem apart from one that just happened to be
// free at that same instant, and must leave a free pullSem free again afterward.
func Test_pullSemWasContended(t *testing.T) {
	t.Run("free pullSem is not contended, and is left free", func(t *testing.T) {
		pullSem := make(chan struct{}, 1)

		assert.False(t, pullSemWasContended(pullSem))

		select {
		case pullSem <- struct{}{}:
			<-pullSem
		default:
			t.Fatal("pullSemWasContended must release the semaphore it non-blockingly acquired, leaving it free")
		}
	})

	t.Run("held pullSem is contended", func(t *testing.T) {
		pullSem := make(chan struct{}, 1)
		pullSem <- struct{}{} // held by a stand-in "other scan"

		assert.True(t, pullSemWasContended(pullSem))

		// still held afterward: pullSemWasContended must not have touched it.
		select {
		case pullSem <- struct{}{}:
			t.Fatal("pullSemWasContended must not release a pullSem it did not itself acquire")
		default:
		}
	})
}

// archRegistryVariant is one platform-specific manifest+config+layer served by
// mockMultiArchRegistry below.
type archRegistryVariant struct {
	arch          string
	layerBytes    []byte
	layerHash     string
	configBytes   []byte
	configHash    string
	manifestBytes []byte
	manifestHash  string
}

func buildArchRegistryVariant(t *testing.T, arch, marker string) archRegistryVariant {
	t.Helper()

	layer := &bytes.Buffer{}
	gz := gzip.NewWriter(layer)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "etc/hostname", Mode: 0o644, Size: int64(len(marker))}))
	_, err := tw.Write([]byte(marker))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	layerBytes := layer.Bytes()
	layerHash := fmt.Sprintf("%x", sha256.Sum256(layerBytes))

	uncompressed := &bytes.Buffer{}
	zr, err := gzip.NewReader(bytes.NewReader(layerBytes))
	require.NoError(t, err)
	_, err = io.Copy(uncompressed, zr)
	require.NoError(t, err)
	diffID := fmt.Sprintf("%x", sha256.Sum256(uncompressed.Bytes()))

	configBytes := []byte(fmt.Sprintf(
		`{"architecture":%q,"os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}`, arch, diffID))
	configHash := fmt.Sprintf("%x", sha256.Sum256(configBytes))

	manifestBytes := []byte(fmt.Sprintf(`{
		"schemaVersion": 2,
		"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
		"config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": %d, "digest": "sha256:%s"},
		"layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": %d, "digest": "sha256:%s"}]
	}`, len(configBytes), configHash, len(layerBytes), layerHash))
	manifestHash := fmt.Sprintf("%x", sha256.Sum256(manifestBytes))

	return archRegistryVariant{
		arch:          arch,
		layerBytes:    layerBytes,
		layerHash:     layerHash,
		configBytes:   configBytes,
		configHash:    configHash,
		manifestBytes: manifestBytes,
		manifestHash:  manifestHash,
	}
}

// mockMultiArchRegistry serves a Docker manifest list (fat manifest) with distinct amd64 and
// arm64 entries under the same tag, purely from local fixtures. It lets platform-resolution
// tests assert deterministic behavior on both architectures without depending on the host's
// runtime.GOARCH or reaching a real registry. Returns the registry host.
func mockMultiArchRegistry(t *testing.T) string {
	t.Helper()

	amd64 := buildArchRegistryVariant(t, "amd64", "amd64-marker")
	arm64 := buildArchRegistryVariant(t, "arm64", "arm64-marker")
	variantsByManifestHash := map[string]archRegistryVariant{
		amd64.manifestHash: amd64,
		arm64.manifestHash: arm64,
	}
	blobsByHash := map[string][]byte{
		amd64.configHash: amd64.configBytes,
		amd64.layerHash:  amd64.layerBytes,
		arm64.configHash: arm64.configBytes,
		arm64.layerHash:  arm64.layerBytes,
	}

	// Ordered with the host's own arch listed second, not first: a resolver that (incorrectly)
	// just picked the first manifest-list entry, instead of genuinely matching the host's
	// runtime.GOARCH, would otherwise pass host-architecture-fallback assertions by accident
	// whenever the suite happens to run on amd64.
	first, second := arm64, amd64
	if runtime.GOARCH == "arm64" {
		first, second = amd64, arm64
	}
	indexBytes := []byte(fmt.Sprintf(`{
		"schemaVersion": 2,
		"mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
		"manifests": [
			{"mediaType": "application/vnd.docker.distribution.manifest.v2+json", "size": %d, "digest": "sha256:%s", "platform": {"architecture": %q, "os": "linux"}},
			{"mediaType": "application/vnd.docker.distribution.manifest.v2+json", "size": %d, "digest": "sha256:%s", "platform": {"architecture": %q, "os": "linux"}}
		]
	}`, len(first.manifestBytes), first.manifestHash, first.arch, len(second.manifestBytes), second.manifestHash, second.arch))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		switch {
		case r.URL.Path == "/v2/":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/v2/test-image/manifests/latest":
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.list.v2+json")
			_, _ = w.Write(indexBytes)
		case strings.HasPrefix(r.URL.Path, "/v2/test-image/manifests/sha256:"):
			digest := strings.TrimPrefix(r.URL.Path, "/v2/test-image/manifests/sha256:")
			if v, ok := variantsByManifestHash[digest]; ok {
				w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
				_, _ = w.Write(v.manifestBytes)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case strings.HasPrefix(r.URL.Path, "/v2/test-image/blobs/sha256:"):
			digest := strings.TrimPrefix(r.URL.Path, "/v2/test-image/blobs/sha256:")
			if b, ok := blobsByHash[digest]; ok {
				_, _ = w.Write(b)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	u, err := url.Parse(server.URL)
	require.NoError(t, err)
	return u.Host
}

// Test_syftAdapter_CreateSBOM_MultiArchLocalRegistry is a regression test for architecture-
// dependent test behavior: with no platform requested, stereoscope's registry provider
// defaults to runtime.GOARCH (see defaultPlatformIfNil in
// github.com/anchore/stereoscope/pkg/image/oci), so a manifest-list image resolves
// differently depending on which architecture the test happens to run on. Requesting the
// platform explicitly, against a local manifest list serving both amd64 and arm64, must
// resolve the matching entry regardless of the host's own architecture.
func Test_syftAdapter_CreateSBOM_MultiArchLocalRegistry(t *testing.T) {
	host := mockMultiArchRegistry(t)

	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		t.Run(platform, func(t *testing.T) {
			adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)
			domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest",
				domain.RegistryOptions{Platform: platform, InsecureUseHTTP: true})

			require.NoError(t, err)
			assert.Equal(t, platform, domainSBOM.Annotations[domain.ResolvedPlatformAnnotationKey],
				"resolved platform must match what was requested, independent of the host's runtime.GOARCH=%s", runtime.GOARCH)
		})
	}
}

// Test_syftAdapter_CreateSBOM_MultiArchNoPlatformResolvesHostArch pins #966: with no platform
// requested against a genuine multi-arch manifest list, stereoscope's registry provider
// (defaultPlatformIfNil/finalizePlatform in github.com/anchore/stereoscope/pkg/image/oci)
// silently resolves the variant matching the scanning process's own architecture - here,
// whichever of amd64/arm64 the test happens to run on - not "whatever the manifest provides"
// as docs/API.md incorrectly claimed before #966. This is the opposite of what an operator
// relying on the previous documentation would expect for a pod-less scan (registry rescan,
// periodic CRD-based rescan) that has no node context and so always leaves platform unset.
func Test_syftAdapter_CreateSBOM_MultiArchNoPlatformResolvesHostArch(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("mockMultiArchRegistry only serves amd64/arm64 variants, host is %s", runtime.GOARCH)
	}
	host := mockMultiArchRegistry(t)

	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)
	domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest",
		domain.RegistryOptions{InsecureUseHTTP: true})

	require.NoError(t, err)
	assert.Equal(t, "linux/"+runtime.GOARCH, domainSBOM.Annotations[domain.ResolvedPlatformAnnotationKey],
		"with no platform requested, a multi-arch manifest list resolves to the scanning host's own arch, not the manifest's default")
}

func Test_syftAdapter_CreateSBOM_Retry429RateLimit(t *testing.T) {
	var attempts int
	var mu sync.Mutex

	layer := &bytes.Buffer{}
	gz := gzip.NewWriter(layer)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "etc/hostname", Mode: 0o644, Size: 4}))
	_, err := tw.Write([]byte("test"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	layerBytes := layer.Bytes()
	layerHash := fmt.Sprintf("%x", sha256.Sum256(layerBytes))

	uncompressed := &bytes.Buffer{}
	zr, err := gzip.NewReader(bytes.NewReader(layerBytes))
	require.NoError(t, err)
	_, err = io.Copy(uncompressed, zr)
	require.NoError(t, err)
	diffID := fmt.Sprintf("%x", sha256.Sum256(uncompressed.Bytes()))

	configBytes := []byte(fmt.Sprintf(
		`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}`, diffID))
	configHash := fmt.Sprintf("%x", sha256.Sum256(configBytes))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		if r.URL.Path == "/v2/test-image-retry/manifests/latest" {
			mu.Lock()
			attempts++
			curr := attempts
			mu.Unlock()
			if curr == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"errors":[{"code":"TOOMANYREQUESTS","message":"rate limited"}]}`))
				return
			}
		}

		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/test-image-retry/manifests/latest":
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
			_, _ = w.Write([]byte(fmt.Sprintf(`{
				"schemaVersion": 2,
				"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
				"config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": %d, "digest": "sha256:%s"},
				"layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": %d, "digest": "sha256:%s"}]
			}`, len(configBytes), configHash, len(layerBytes), layerHash)))
		case "/v2/test-image-retry/blobs/sha256:" + configHash:
			_, _ = w.Write(configBytes)
		case "/v2/test-image-retry/blobs/sha256:" + layerHash:
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)
	domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", u.Host+"/test-image-retry:latest", domain.RegistryOptions{InsecureUseHTTP: true})

	require.NoError(t, err)
	assert.Equal(t, helpersv1.Learning, domainSBOM.Status)
	mu.Lock()
	assert.GreaterOrEqual(t, attempts, 2, "expected at least 2 manifest request attempts due to 429 retry")
	mu.Unlock()
}

// Test_syftAdapter_CreateSBOM_UsesSharedCatalogerSelection pins #962: the in-process adapter
// must build its Syft config through syftsource.NewCreateSBOMConfig(), the same constructor
// the sidecar's scannerServer uses, so the three file-walking catalogers #355 removed for
// their peak-RSS cost stay removed on both SBOM paths.
func Test_syftAdapter_CreateSBOM_UsesSharedCatalogerSelection(t *testing.T) {
	layer := &bytes.Buffer{}
	gz := gzip.NewWriter(layer)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "etc/hostname", Mode: 0o644, Size: 4}))
	_, err := tw.Write([]byte("test"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	layerBytes := layer.Bytes()
	layerHash := fmt.Sprintf("%x", sha256.Sum256(layerBytes))

	uncompressed := &bytes.Buffer{}
	zr, err := gzip.NewReader(bytes.NewReader(layerBytes))
	require.NoError(t, err)
	_, err = io.Copy(uncompressed, zr)
	require.NoError(t, err)
	diffID := fmt.Sprintf("%x", sha256.Sum256(uncompressed.Bytes()))

	configBytes := []byte(fmt.Sprintf(
		`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}`, diffID))
	configHash := fmt.Sprintf("%x", sha256.Sum256(configBytes))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/test-image-catalogers/manifests/latest":
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
			_, _ = w.Write([]byte(fmt.Sprintf(`{
				"schemaVersion": 2,
				"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
				"config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": %d, "digest": "sha256:%s"},
				"layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": %d, "digest": "sha256:%s"}]
			}`, len(configBytes), configHash, len(layerBytes), layerHash)))
		case "/v2/test-image-catalogers/blobs/sha256:" + configHash:
			_, _ = w.Write(configBytes)
		case "/v2/test-image-catalogers/blobs/sha256:" + layerHash:
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	var gotCfg *syft.CreateSBOMConfig
	cataloger := syftsource.SBOMCatalogerFunc(func(_ context.Context, _ source.Source, cfg *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
		gotCfg = cfg
		return &sbom.SBOM{}, nil
	})

	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil).WithCataloger(cataloger)
	_, err = adapter.CreateSBOM(context.Background(), "test", "", u.Host+"/test-image-catalogers:latest", domain.RegistryOptions{InsecureUseHTTP: true})
	require.NoError(t, err)

	require.NotNil(t, gotCfg)
	assert.ElementsMatch(t, []string{
		"file-digest-cataloger",
		"file-metadata-cataloger",
		"file-executable-cataloger",
	}, gotCfg.CatalogerSelection.RemoveNamesOrTags)
}

func Test_SyftAdapter_WithCataloger(t *testing.T) {
	adapter := NewSyftAdapter(10*time.Second, 100*1024*1024, 10*1024*1024, false, nil)
	assert.IsType(t, syftsource.DefaultSBOMCataloger{}, adapter.cataloger)

	// Passing nil does not overwrite existing cataloger
	adapter = adapter.WithCataloger(nil)
	assert.IsType(t, syftsource.DefaultSBOMCataloger{}, adapter.cataloger)

	called := false
	custom := syftsource.SBOMCatalogerFunc(func(ctx context.Context, src source.Source, cfg *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
		called = true
		return &sbom.SBOM{}, nil
	})

	adapter = adapter.WithCataloger(custom)
	assert.NotNil(t, adapter.cataloger)

	_, _ = adapter.cataloger.CreateSBOM(context.Background(), nil, nil)
	assert.True(t, called)
}

// Test_syftAdapter_CreateSBOM_MeasuresConvertedDocumentSize is a regression test for #1360:
// SyftAdapter used to compare maxSBOMSize against size.Of(syftSBOM) (Syft's internal model),
// while node-agent measures the converted stored document. Because Syft's model is several
// times larger, an SBOM whose converted document fits within maxSBOMSize was rejected as
// TooLarge by kubevuln.
func Test_syftAdapter_CreateSBOM_MeasuresConvertedDocumentSize(t *testing.T) {
	host := mockRegistryImage(t)

	raw := testfixture.Bytes("testdata/alpine-sbom.json")
	newSyftSBOM := func() *sbom.SBOM {
		var d model.Document
		require.NoError(t, json.Unmarshal(raw, &d))
		return toSyftModel(d)
	}

	probe := newSyftSBOM()
	v1beta1.StripSBOM(probe)
	syftSize := size.Of(probe)
	doc, err := syftmeta.ToDomain(*probe)
	require.NoError(t, err)
	docSize := size.Of(doc)
	require.Greater(t, syftSize, docSize,
		"fixture must exercise the gap where Syft's model is larger than the converted document")

	cataloger := syftsource.SBOMCatalogerFunc(func(_ context.Context, _ source.Source, _ *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
		return newSyftSBOM(), nil
	})

	t.Run("accepts SBOM when converted document fits within maxSBOMSize", func(t *testing.T) {
		// Limit between docSize and syftSize: passes when measuring the converted document,
		// fails as TooLarge if Syft's internal model is measured instead.
		limit := docSize
		adapter := NewSyftAdapter(10*time.Second, 1<<30, limit, false, nil).WithCataloger(cataloger)

		domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
		require.NoError(t, err)
		assert.Equal(t, helpersv1.Learning, domainSBOM.Status)
		assert.Equal(t, fmt.Sprintf("%d", docSize), domainSBOM.Annotations[helpersv1.ResourceSizeMetadataKey])
		assert.NotNil(t, domainSBOM.Content)
		assert.NotContains(t, domainSBOM.Annotations, domain.StatusReasonAnnotationKey)
	})

	t.Run("marks SBOM TooLarge with nil Content when converted document exceeds maxSBOMSize", func(t *testing.T) {
		limit := docSize - 1
		adapter := NewSyftAdapter(10*time.Second, 1<<30, limit, false, nil).WithCataloger(cataloger)

		domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
		require.NoError(t, err)
		assert.Equal(t, helpersv1.TooLarge, domainSBOM.Status)
		assert.Nil(t, domainSBOM.Content, "TooLarge verdict must not carry the oversized SBOM document")
		assert.Equal(t, fmt.Sprintf("%d", docSize), domainSBOM.Annotations[helpersv1.ResourceSizeMetadataKey])
		assert.Equal(t, domain.ReasonSBOMTooLarge, domainSBOM.Annotations[domain.StatusReasonAnnotationKey])
		assert.Equal(t, fmt.Sprintf("%d", limit), domainSBOM.Annotations[domain.MaxSBOMSizeAnnotationKey])
	})

	t.Run("returns Incomplete and error when conversion fails", func(t *testing.T) {
		badCataloger := syftsource.SBOMCatalogerFunc(func(_ context.Context, _ source.Source, _ *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
			return &sbom.SBOM{Source: source.Description{Metadata: math.NaN()}}, nil
		})
		adapter := NewSyftAdapter(10*time.Second, 1<<30, 1<<30, false, nil).WithCataloger(badCataloger)

		domainSBOM, err := adapter.CreateSBOM(context.Background(), "test", "", host+"/test-image:latest", domain.RegistryOptions{InsecureUseHTTP: true})
		require.Error(t, err)
		assert.Equal(t, helpersv1.Incomplete, domainSBOM.Status)
		assert.Nil(t, domainSBOM.Content)
	})
}
