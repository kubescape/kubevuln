package v1

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/containerscan"
	v1 "github.com/armosec/armoapi-go/containerscan/v1"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/armosec/armoapi-go/scanfailure"
	"github.com/armosec/utils-go/httputils"
	"github.com/armosec/utils-k8s-go/armometadata"
	"github.com/google/uuid"
	"github.com/kinbiko/jsonassert"
	beClientV1 "github.com/kubescape/backend/pkg/client/v1"
	sysreport "github.com/kubescape/backend/pkg/server/v1/systemreports"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/internal/testfixture"
	sev1beta1 "github.com/kubescape/kubevuln/pkg/securityexception/v1beta1"
	"github.com/kubescape/kubevuln/repositories"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakedynamic "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

type testSecurityExceptionRepo struct {
	getSecurityExceptions func(context.Context, string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error)
	getWorkloadLabels     func(context.Context, string, string, string) (map[string]string, error)
	getNamespaceLabels    func(context.Context, string) (map[string]string, error)
}

func (r *testSecurityExceptionRepo) GetSecurityExceptions(ctx context.Context, namespace string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
	if r != nil && r.getSecurityExceptions != nil {
		return r.getSecurityExceptions(ctx, namespace)
	}
	return nil, nil, nil
}

func (r *testSecurityExceptionRepo) GetWorkloadLabels(ctx context.Context, namespace, kind, name string) (map[string]string, error) {
	if r != nil && r.getWorkloadLabels != nil {
		return r.getWorkloadLabels(ctx, namespace, kind, name)
	}
	return nil, nil
}

func (r *testSecurityExceptionRepo) GetNamespaceLabels(ctx context.Context, name string) (map[string]string, error) {
	if r != nil && r.getNamespaceLabels != nil {
		return r.getNamespaceLabels(ctx, name)
	}
	return nil, nil
}

func scanContext(wlid, containerName, image string) context.Context {
	return context.WithValue(context.TODO(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               wlid,
		ContainerName:      containerName,
		ImageTagNormalized: image,
	})
}

func TestBackendAdapter_GetCVEExceptions(t *testing.T) {
	type fields struct {
		backendClient BackendClient
		clusterConfig armometadata.ClusterConfig
	}
	tests := []struct {
		fields   fields
		name     string
		want     domain.CVEExceptions
		workload bool
		wantErr  bool
	}{
		{
			name:     "no workload",
			workload: false,
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &BackendAdapter{
				clusterConfig:         tt.fields.clusterConfig,
				backendClient:         tt.fields.backendClient,
				securityExceptionRepo: &repositories.NoOpSecurityExceptionRepository{},
			}
			ctx := context.TODO()
			if tt.workload {
				ctx = context.WithValue(ctx, domain.WorkloadKey{}, domain.ScanCommand{})
			}
			got, _, err := a.GetCVEExceptions(ctx)
			if (err != nil) != tt.wantErr {
				t.Errorf("GetCVEExceptions() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBackendAdapter_GetCVEExceptions_Caches(t *testing.T) {
	calls := 0
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &repositories.NoOpSecurityExceptionRepository{}).
		WithBackendClient(&MockBackendClient{
			GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				calls++
				return []armotypes.VulnerabilityExceptionPolicy{{}}, nil
			},
		})
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:          "wlid://cluster-c/namespace-ns/deployment-d",
		ContainerName: "container",
	})

	got1, _, err := a.GetCVEExceptions(ctx)
	assert.NoError(t, err)
	assert.Len(t, got1, 1)
	assert.Equal(t, 1, calls, "first call should hit the backend")

	got2, _, err := a.GetCVEExceptions(ctx)
	assert.NoError(t, err)
	assert.Equal(t, got1, got2)
	assert.Equal(t, 1, calls, "second call for the same workload should be served from cache")

	// a different workload must not be served from the other workload's cache entry
	otherCtx := context.WithValue(context.TODO(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:          "wlid://cluster-c/namespace-ns2/deployment-d2",
		ContainerName: "container2",
	})
	_, _, err = a.GetCVEExceptions(otherCtx)
	assert.NoError(t, err)
	assert.Equal(t, 2, calls, "a different workload should not hit the cache")
}

// TestBackendAdapter_GetCVEExceptions_CoalescesConcurrentMisses is the regression test for
// #916: concurrent callers sharing a cache key (the same workload/container/image reached
// through more than one scan path close together, e.g. ScanCP and ScanCVE) must collapse into
// a single backend fetch and CRD lookup instead of each independently repeating both.
//
// Only the caller whose own closure actually ran the fetch reports the real ExceptionStats;
// every other caller sharing the coalesced result reports the zero value, the same convention
// a cache hit already uses ("there is nothing new to report this call") -- this asserts exactly
// one of the n callers sees the real (non-nil ExpiredBySource) stats.
//
// BackendClient.GetCVEExceptions only ever runs inside the one goroutine singleflight picks as leader
// for the cache key, so blocking it -- until every one of the n callers has passed the
// (non-blocking) exceptionsCacheMissHook below -- is what actually forces genuine contention:
// the leader cannot finish and release the singleflight call until every other caller has had
// the chance to reach DoChan and join it. A hook that blocked callers itself, before any of
// them could reach DoChan, would only prove they all *arrived*, not that they *overlapped* --
// the scheduler is free to run each one to completion before waking the next, especially on a
// CPU-constrained CI runner. Mirrors registryauth's credentialCache.onMiss + fetch split, used
// the same way in #569's own test.
func TestBackendAdapter_GetCVEExceptions_CoalescesConcurrentMisses(t *testing.T) {
	expired := metav1.NewTime(time.Now().Add(-time.Hour))
	const n = 20

	var joined int32
	allJoined := make(chan struct{})
	var crdCalls, backendCalls int32
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &testSecurityExceptionRepo{
		getSecurityExceptions: func(context.Context, string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
			atomic.AddInt32(&crdCalls, 1)
			return []sev1beta1.SecurityException{{
				ObjectMeta: metav1.ObjectMeta{Namespace: "namespace-ns"},
				Spec: sev1beta1.SecurityExceptionSpec{
					ExpiresAt: &expired,
					Vulnerabilities: []sev1beta1.VulnerabilityException{
						{Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-EXPIRED"}, Status: sev1beta1.VulnerabilityStatusNotAffected},
					},
				},
			}}, nil, nil
		},
	}).WithBackendClient(&MockBackendClient{
		GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
			atomic.AddInt32(&backendCalls, 1)
			<-allJoined
			return nil, nil
		},
	})
	a.exceptionsCacheMissHook = func() {
		if atomic.AddInt32(&joined, 1) == n {
			close(allJoined)
		}
	}

	ctx := scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/nginx:1.25")

	var wg sync.WaitGroup
	stats := make([]domain.ExceptionStats, n)
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			_, stats[i], errs[i] = a.GetCVEExceptions(ctx)
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		require.NoError(t, err, "call %d", i)
	}
	assert.Equal(t, int32(1), atomic.LoadInt32(&backendCalls),
		"N concurrent misses for the same cache key must share a single backend fetch")
	assert.Equal(t, int32(1), atomic.LoadInt32(&crdCalls),
		"N concurrent misses for the same cache key must share a single CRD lookup")

	realStats := 0
	for i, s := range stats {
		if s.ExpiredBySource != nil {
			realStats++
			assert.Equal(t, 1, s.ExpiredBySource["SecurityException"], "call %d", i)
		}
	}
	assert.Equal(t, 1, realStats,
		"only the caller whose own closure ran the fetch should report non-zero stats; every other caller shares the zero value, like a cache hit")
}

// TestBackendAdapter_GetCVEExceptions_CallerCancellationDoesNotAbortSharedFetch is a
// regression test for #916: GetCVEExceptions' fetch is now shared across every concurrent
// caller racing the same cache-miss key (see exceptionsGroup), so one caller's ctx canceling
// while waiting on someone else's in-flight fetch must not abort that fetch or affect any other
// waiter -- only that one caller's own wait ends early, with its own ctx error.
func TestBackendAdapter_GetCVEExceptions_CallerCancellationDoesNotAbortSharedFetch(t *testing.T) {
	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &repositories.NoOpSecurityExceptionRepository{}).
		WithBackendClient(&MockBackendClient{
			GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				close(fetchStarted)
				<-releaseFetch
				return []armotypes.VulnerabilityExceptionPolicy{{}}, nil
			},
		})
	baseCtx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:          "wlid://cluster-c/namespace-ns/deployment-d",
		ContainerName: "container",
	})

	// leader: starts the fetch and blocks in it until releaseFetch closes.
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		_, _, err := a.GetCVEExceptions(baseCtx)
		assert.NoError(t, err)
	}()

	select {
	case <-fetchStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("fetch never reached the point where it should be in flight")
	}

	// follower: joins the same in-flight fetch, then has its own ctx canceled.
	followerCtx, cancel := context.WithCancel(baseCtx)
	followerDone := make(chan error, 1)
	go func() {
		_, _, err := a.GetCVEExceptions(followerCtx)
		followerDone <- err
	}()

	cancel()

	select {
	case err := <-followerDone:
		require.ErrorIs(t, err, context.Canceled, "a canceled follower must return promptly with its own ctx error")
	case <-time.After(5 * time.Second):
		t.Fatal("the canceled follower never returned")
	}

	select {
	case <-leaderDone:
		t.Fatal("the leader must not have completed yet -- it is still blocked in the fetch")
	default:
	}

	close(releaseFetch)
	select {
	case <-leaderDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the leader never returned after the fetch was released")
	}
}

// TestBackendAdapter_GetCVEExceptions_BoundsBackendCall covers a backend that accepts the
// request and never answers: neither the scan context nor the HTTP client kubescape/backend uses
// for this call has a deadline, so without one here the scan worker is held forever.
func TestBackendAdapter_GetCVEExceptions_BoundsBackendCall(t *testing.T) {
	for name, wlid := range map[string]string{
		"workload scan": "wlid://cluster-c/namespace-ns/deployment-d",
		"registry scan": "",
	} {
		t.Run(name, func(t *testing.T) {
			var hasDeadline bool
			a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &repositories.NoOpSecurityExceptionRepository{}).
				WithBackendClient(&MockBackendClient{
					GetCVEExceptionsFunc: func(ctx context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
						_, hasDeadline = ctx.Deadline()
						return nil, nil
					},
				})
			_, _, err := a.GetCVEExceptions(scanContext(wlid, "container", "docker.io/library/nginx:1.25"))
			require.NoError(t, err)
			assert.True(t, hasDeadline)
		})
	}
}

// TestBackendAdapter_GetCVEExceptions_CacheDoesNotOutliveCRDExpiry is a regression test:
// ConvertToVulnerabilityExceptionPolicies only checks an exception's expiresAt on a cache
// miss, so a cache entry that outlives the CRD exception it was built from would keep
// suppressing CVEs past that exception's own expiry until the fixed exceptionsCacheTTL
// elapsed. The cache entry's TTL must instead be bounded to the earliest expiresAt among
// its policies (see cacheTTLFor), so expiry forces a re-evaluation instead of a stale hit.
func TestBackendAdapter_GetCVEExceptions_CacheDoesNotOutliveCRDExpiry(t *testing.T) {
	expiresAt := metav1.NewTime(time.Now().Add(50 * time.Millisecond))
	crdCalls := 0
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &testSecurityExceptionRepo{
		getSecurityExceptions: func(context.Context, string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
			crdCalls++
			return []sev1beta1.SecurityException{{
				ObjectMeta: metav1.ObjectMeta{Namespace: "ns"},
				Spec: sev1beta1.SecurityExceptionSpec{
					ExpiresAt: &expiresAt,
					Vulnerabilities: []sev1beta1.VulnerabilityException{
						{Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-SOON-EXPIRED"}, Status: sev1beta1.VulnerabilityStatusNotAffected},
					},
				},
			}}, nil, nil
		},
	}).WithBackendClient(&MockBackendClient{
		GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
			return nil, nil
		},
	})
	ctx := scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/nginx:1.25")

	exceptions, _, err := a.GetCVEExceptions(ctx)
	assert.NoError(t, err)
	assert.Len(t, exceptions, 1, "the not-yet-expired exception should suppress on the first call")
	assert.Equal(t, 1, crdCalls)

	time.Sleep(75 * time.Millisecond) // past expiresAt, well within exceptionsCacheTTL

	exceptions, _, err = a.GetCVEExceptions(ctx)
	assert.NoError(t, err)
	assert.Empty(t, exceptions, "an exception that expired mid-TTL must not keep being served from a stale cache entry")
	assert.Equal(t, 2, crdCalls, "expiry must force re-evaluation instead of a cache hit")
}

// TestBackendAdapter_GetCVEExceptions_DoesNotCacheAlreadyExpiredPolicy is a regression test:
// cacheTTLFor returns 0 (not negative) for a policy whose ExpirationDate has already passed
// by the time it's about to be cached (e.g. a cloud-sourced policy the backend API returned
// with a past expirationDate). akyoto/cache only reaps entries on its cleaning-interval
// sweep, not the instant a 0-second TTL elapses, so writing it at all would let it keep
// being served as a cache hit until that sweep ran. The write must be skipped outright.
func TestBackendAdapter_GetCVEExceptions_DoesNotCacheAlreadyExpiredPolicy(t *testing.T) {
	calls := 0
	past := time.Now().Add(-1 * time.Hour)
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &repositories.NoOpSecurityExceptionRepository{}).
		WithBackendClient(&MockBackendClient{
			GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				calls++
				return []armotypes.VulnerabilityExceptionPolicy{{ExpirationDate: &past}}, nil
			},
		})
	ctx := scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/nginx:1.25")

	_, _, err := a.GetCVEExceptions(ctx)
	assert.NoError(t, err)
	assert.Equal(t, 1, calls)

	_, _, err = a.GetCVEExceptions(ctx)
	assert.NoError(t, err)
	assert.Equal(t, 2, calls, "an already-expired policy must not be cached, forcing a re-fetch on the next call")
}

func TestBackendAdapter_GetCVEExceptions_ImageScopedCRDPoliciesUseDistinctCacheEntries(t *testing.T) {
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &testSecurityExceptionRepo{
		getSecurityExceptions: func(context.Context, string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
			return nil, []sev1beta1.ClusterSecurityException{{
				Spec: sev1beta1.SecurityExceptionSpec{
					Match: sev1beta1.ExceptionMatch{
						Images: []string{"docker.io/library/nginx:*"},
					},
					Vulnerabilities: []sev1beta1.VulnerabilityException{{
						Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-2023-1"},
						Status:        sev1beta1.VulnerabilityStatusNotAffected,
					}},
				},
			}}, nil
		},
	}).WithBackendClient(&MockBackendClient{
		GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
			return nil, nil
		},
	})

	nginx, _, err := a.GetCVEExceptions(scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/nginx:1.25"))
	assert.NoError(t, err)
	assert.Len(t, nginx, 1)

	redis, _, err := a.GetCVEExceptions(scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/redis:7"))
	assert.NoError(t, err)
	assert.Empty(t, redis, "different images for the same workload must not share cached exception results")
}

func TestBackendAdapter_GetCVEExceptions_RegistryScansDoNotShareExceptionResults(t *testing.T) {
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &testSecurityExceptionRepo{
		getSecurityExceptions: func(context.Context, string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
			return nil, []sev1beta1.ClusterSecurityException{{
				Spec: sev1beta1.SecurityExceptionSpec{
					Match: sev1beta1.ExceptionMatch{
						Images: []string{"docker.io/library/nginx:*"},
					},
					Vulnerabilities: []sev1beta1.VulnerabilityException{{
						Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-2023-1"},
						Status:        sev1beta1.VulnerabilityStatusNotAffected,
					}},
				},
			}}, nil
		},
	}).WithBackendClient(&MockBackendClient{
		GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
			return nil, nil
		},
	})

	nginx, _, err := a.GetCVEExceptions(scanContext("", "", "docker.io/library/nginx:1.25"))
	assert.NoError(t, err)
	assert.Len(t, nginx, 1)

	redis, _, err := a.GetCVEExceptions(scanContext("", "", "docker.io/library/redis:7"))
	assert.NoError(t, err)
	assert.Empty(t, redis, "registry scans for different images must not share cached exception results")
}

func TestBackendAdapter_GetCVEExceptions_DoesNotCacheWhenCRDLookupFails(t *testing.T) {
	calls := 0
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &testSecurityExceptionRepo{
		getSecurityExceptions: func(context.Context, string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
			return nil, nil, errors.New("boom")
		},
	}).WithBackendClient(&MockBackendClient{
		GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
			calls++
			return []armotypes.VulnerabilityExceptionPolicy{{}}, nil
		},
	})
	ctx := scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/nginx:1.25")

	_, _, err := a.GetCVEExceptions(ctx)
	assert.ErrorIs(t, err, domain.ErrExceptionsDegraded, "degraded CRD merges must be reported as incomplete")
	_, _, err = a.GetCVEExceptions(ctx)
	assert.ErrorIs(t, err, domain.ErrExceptionsDegraded, "degraded CRD merges must be reported as incomplete")
	assert.Equal(t, 2, calls, "degraded CRD merges should not be cached")
}

// TestBackendAdapter_GetCVEExceptions_DoesNotCacheWhenRealCRDListFails is an end-to-end
// regression test for #477. TestBackendAdapter_GetCVEExceptions_DoesNotCacheWhenCRDLookupFails
// above only proves GetCVEExceptions handles a non-nil error correctly — it injects that
// error directly via a fake securityExceptionRepo, so it never exercises the real
// repositories.APIServerStore.GetSecurityExceptions, which is the concrete implementation
// that actually talks to the Kubernetes API and is where the bug lived: it used to swallow
// List() failures and always return a nil error, so this exact "don't cache" guard could
// never fire against the real implementation despite passing against the fake. This test
// wires a real APIServerStore backed by a dynamic client that fails the CRD list, closing
// that gap.
func TestBackendAdapter_GetCVEExceptions_DoesNotCacheWhenRealCRDListFails(t *testing.T) {
	store := repositories.NewFakeAPIServerStorage("kubescape")
	store.DynamicClient.(*fakedynamic.FakeDynamicClient).PrependReactor("list", "securityexceptions", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("etcd timeout")
	})

	calls := 0
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", store).
		WithBackendClient(&MockBackendClient{
			GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				calls++
				return []armotypes.VulnerabilityExceptionPolicy{{}}, nil
			},
		})
	ctx := scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/nginx:1.25")

	_, _, err := a.GetCVEExceptions(ctx)
	require.ErrorIs(t, err, domain.ErrExceptionsDegraded)
	_, _, err = a.GetCVEExceptions(ctx)
	require.ErrorIs(t, err, domain.ErrExceptionsDegraded)
	assert.Equal(t, 2, calls, "a real CRD list failure must disable caching, not just a faked one")
}

func TestBackendAdapter_GetCVEExceptions_DoesNotCacheUnresolvedSelectorLabels(t *testing.T) {
	calls := 0
	a := NewBackendAdapter("account", "apiServer", "eventReceiver", "", &testSecurityExceptionRepo{
		getSecurityExceptions: func(context.Context, string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
			return []sev1beta1.SecurityException{{
				Spec: sev1beta1.SecurityExceptionSpec{
					Match: sev1beta1.ExceptionMatch{
						ObjectSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "nginx"},
						},
					},
					Vulnerabilities: []sev1beta1.VulnerabilityException{{
						Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-2026-1"},
					}},
				},
			}}, nil, nil
		},
		getWorkloadLabels: func(context.Context, string, string, string) (map[string]string, error) {
			return nil, errors.New("lookup failed")
		},
	}).WithBackendClient(&MockBackendClient{
		GetCVEExceptionsFunc: func(_ context.Context, _ string, _ string, _ *identifiers.PortalDesignator, _ map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
			calls++
			return []armotypes.VulnerabilityExceptionPolicy{{}}, nil
		},
	})
	ctx := scanContext("wlid://cluster-c/namespace-ns/deployment-d", "container", "docker.io/library/nginx:1.25")

	_, _, err := a.GetCVEExceptions(ctx)
	assert.ErrorIs(t, err, domain.ErrExceptionsDegraded, "selector-based degradation must be reported as incomplete")
	_, _, err = a.GetCVEExceptions(ctx)
	assert.ErrorIs(t, err, domain.ErrExceptionsDegraded, "selector-based degradation must be reported as incomplete")
	assert.Equal(t, 2, calls, "selector-based degradations should not be cached")
}

func TestBackendAdapter_SubmitCVE(t *testing.T) {
	ja := jsonassert.New(t)
	tests := []struct {
		cve                        domain.CVEManifest
		cvep                       domain.CVEManifest
		name                       string
		exceptions                 []armotypes.VulnerabilityExceptionPolicy
		checkFullBody              bool
		checkFullBodyWithException bool
		wantErr                    bool
	}{
		{
			name:          "submit small cve",
			cve:           *testfixture.Load[domain.CVEManifest]("testdata/nginx-cve-small.json"),
			checkFullBody: true,
		},
		{
			name: "submit big cve",
			cve:  *testfixture.Load[domain.CVEManifest]("testdata/nginx-cve.json"),
		},
		{
			name: "submit big cve with relevancy",
			cve:  *testfixture.Load[domain.CVEManifest]("testdata/nginx-cve.json"),
			cvep: *testfixture.Load[domain.CVEManifest]("testdata/nginx-filtered-cve.json"),
		},
		{
			name:                       "submit small cve with exceptions",
			cve:                        *testfixture.Load[domain.CVEManifest]("testdata/nginx-cve-small.json"),
			checkFullBodyWithException: true,
			exceptions: []armotypes.VulnerabilityExceptionPolicy{{
				PolicyType:            "vulnerabilityExceptionPolicy",
				Actions:               []armotypes.VulnerabilityExceptionPolicyActions{"ignore"},
				VulnerabilityPolicies: []armotypes.VulnerabilityPolicy{{Name: "CVE-2007-5686"}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu := &sync.Mutex{}
			seenCVE := map[string]struct{}{}
			httpPostFunc := func(ctx context.Context, httpClient httputils.IHttpClient, fullURL string, headers map[string]string, body []byte, timeOut time.Duration) (*http.Response, error) {
				var report v1.ScanResultReport
				err := json.Unmarshal(body, &report)
				if err != nil {
					t.Errorf("failed to unmarshal report: %v", err)
				}
				var expectedBody []byte
				vulns := "null"
				if report.Vulnerabilities != nil {
					vulns = "\"<<PRESENCE>>\""
				}
				var args []interface{}
				switch {
				case tt.checkFullBody:
					expectedBody, err = os.ReadFile("testdata/cve-body.json")
				case tt.checkFullBodyWithException:
					expectedBody, err = os.ReadFile("testdata/cve-body-with-exception.json")
				case report.Summary == nil:
					expectedBody, err = os.ReadFile("testdata/cve-chunk.json")
				case tt.cvep.Content != nil:
					args = append(args, vulns)
					expectedBody, err = os.ReadFile("testdata/cve-chunk-with-relevant-summary.json")
				default:
					args = append(args, vulns)
					expectedBody, err = os.ReadFile("testdata/cve-chunk-with-summary.json")
				}
				if err != nil {
					t.Errorf("failed to read expected body: %v", err)
				}
				ja.Assertf(string(body), string(expectedBody), args...)
				mu.Lock()
				for _, v := range report.Vulnerabilities {
					id := v.Name + "+" + v.RelatedPackageName
					if _, ok := seenCVE[id]; ok {
						t.Errorf("duplicate cve %s", id)
					}
					seenCVE[id] = struct{}{}
				}
				mu.Unlock()
				return &http.Response{
					StatusCode: 200,
					Body:       io.NopCloser(bytes.NewBuffer([]byte{})),
				}, nil
			}
			a := &BackendAdapter{
				clusterConfig: armometadata.ClusterConfig{},
				backendClient: &MockBackendClient{
					GetCVEExceptionsFunc: func(_ context.Context, s, a string, designator *identifiers.PortalDesignator, headers map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
						return tt.exceptions, nil
					},
					HttpPostFunc: httpPostFunc,
				},
				securityExceptionRepo: &repositories.NoOpSecurityExceptionRepository{},
			}
			ctx := context.TODO()
			ctx = context.WithValue(ctx, domain.TimestampKey{}, time.Now().Unix())
			ctx = context.WithValue(ctx, domain.ScanIDKey{}, uuid.New().String())
			ctx = context.WithValue(ctx, domain.WorkloadKey{}, domain.ScanCommand{})
			if err := a.SubmitCVE(ctx, tt.cve, tt.cvep); (err != nil) != tt.wantErr {
				t.Errorf("SubmitCVE() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestBackendAdapter_SubmitCVE_RelevancySubset(t *testing.T) {
	// minimal valid image source so ParseImageManifest succeeds; the config is stored
	// base64-encoded (the []byte JSON field forces base64), matching real syft output
	config := base64.StdEncoding.EncodeToString([]byte(`{"architecture":"amd64","os":"linux","history":[],"rootfs":{"type":"layers","diff_ids":[]}}`))
	imageTarget := fmt.Sprintf(`{"userInput":"","imageID":"","manifestDigest":"","mediaType":"","tags":null,"imageSize":0,"layers":[{"mediaType":"","digest":"dummyLayer","size":0}],"manifest":null,"config":%q,"repoDigests":null,"architecture":"","os":""}`, config)

	match := func(id, pkg string) v1beta1.Match {
		return v1beta1.Match{
			Vulnerability: v1beta1.Vulnerability{
				VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: id},
			},
			Artifact: v1beta1.GrypePackage{Name: pkg},
		}
	}
	full := domain.CVEManifest{
		Content: &v1beta1.GrypeDocument{
			Source: &v1beta1.Source{Target: json.RawMessage(imageTarget)},
			Matches: []v1beta1.Match{
				match("CVE-2024-0001", "libssl1.1"),
				match("CVE-2024-0001", "openssl"),
				match("CVE-2024-0002", "zlib1g"),
			},
		},
	}
	cvep := domain.CVEManifest{
		Content: &v1beta1.GrypeDocument{
			Source: &v1beta1.Source{Target: json.RawMessage(imageTarget)},
			Matches: []v1beta1.Match{
				match("CVE-2024-0001", "libssl1.1"),
			},
		},
	}

	var gotReport v1.ScanResultReport
	httpPostFunc := func(ctx context.Context, httpClient httputils.IHttpClient, fullURL string, headers map[string]string, body []byte, timeOut time.Duration) (*http.Response, error) {
		var report v1.ScanResultReport
		if err := json.Unmarshal(body, &report); err != nil {
			t.Errorf("failed to unmarshal report: %v", err)
		}
		gotReport = report
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewBuffer([]byte{})),
		}, nil
	}

	a := &BackendAdapter{
		backendClient: &MockBackendClient{
			GetCVEExceptionsFunc: func(_ context.Context, s, a string, designator *identifiers.PortalDesignator, headers map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				return nil, nil
			},
			HttpPostFunc: httpPostFunc,
		},
		securityExceptionRepo: &repositories.NoOpSecurityExceptionRepository{},
	}
	ctx := context.TODO()
	ctx = context.WithValue(ctx, domain.TimestampKey{}, time.Now().Unix())
	ctx = context.WithValue(ctx, domain.ScanIDKey{}, uuid.New().String())
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, domain.ScanCommand{})

	require.NoError(t, a.SubmitCVE(ctx, full, cvep))

	require.Len(t, gotReport.Vulnerabilities, 3)
	wantRelevant := map[string]bool{
		"CVE-2024-0001+libssl1.1": true,
		"CVE-2024-0001+openssl":   false,
		"CVE-2024-0002+zlib1g":    false,
	}
	for _, v := range gotReport.Vulnerabilities {
		id := v.Name + "+" + v.RelatedPackageName
		want, ok := wantRelevant[id]
		require.True(t, ok, "unexpected vulnerability %s", id)
		require.NotNil(t, v.IsRelevant, "IsRelevant should be set for %s", id)
		assert.Equal(t, want, *v.IsRelevant, "IsRelevant mismatch for %s", id)
	}
	require.NotNil(t, gotReport.Summary)
	assert.Equal(t, int64(1), gotReport.Summary.RelevantCount)
}

func TestMarkRelevantVulnerabilities(t *testing.T) {
	vuln := func(name, pkg string) containerscan.CommonContainerVulnerabilityResult {
		return containerscan.CommonContainerVulnerabilityResult{
			Vulnerability: containerscan.Vulnerability{Name: name, RelatedPackageName: pkg},
		}
	}
	tests := []struct {
		name                string
		vulnerabilities     []containerscan.CommonContainerVulnerabilityResult
		relevantVulns       []containerscan.CommonContainerVulnerabilityResult
		wantRelevantVulnIDs map[string]bool // key: name+"+"+relatedPackageName
	}{
		{
			name: "same cve on multiple packages, only one executed",
			vulnerabilities: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "libssl1.1"),
				vuln("CVE-2024-0001", "openssl"),
			},
			relevantVulns: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "libssl1.1"),
			},
			wantRelevantVulnIDs: map[string]bool{
				"CVE-2024-0001+libssl1.1": true,
				"CVE-2024-0001+openssl":   false,
			},
		},
		{
			name: "single cve single package present in both scans",
			vulnerabilities: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "libssl1.1"),
			},
			relevantVulns: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "libssl1.1"),
			},
			wantRelevantVulnIDs: map[string]bool{
				"CVE-2024-0001+libssl1.1": true,
			},
		},
		{
			name: "disjoint cves",
			vulnerabilities: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "libssl1.1"),
			},
			relevantVulns: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0002", "openssl"),
			},
			wantRelevantVulnIDs: map[string]bool{
				"CVE-2024-0001+libssl1.1": false,
			},
		},
		{
			name: "empty relevancy scan marks nothing relevant",
			vulnerabilities: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "libssl1.1"),
			},
			wantRelevantVulnIDs: map[string]bool{
				"CVE-2024-0001+libssl1.1": false,
			},
		},
		{
			name: "mixed cves on multiple packages",
			vulnerabilities: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "p1"),
				vuln("CVE-2024-0001", "p2"),
				vuln("CVE-2024-0002", "p3"),
			},
			relevantVulns: []containerscan.CommonContainerVulnerabilityResult{
				vuln("CVE-2024-0001", "p1"),
			},
			wantRelevantVulnIDs: map[string]bool{
				"CVE-2024-0001+p1": true,
				"CVE-2024-0001+p2": false,
				"CVE-2024-0002+p3": false,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			markRelevantVulnerabilities(tt.vulnerabilities, tt.relevantVulns)
			for _, v := range tt.vulnerabilities {
				id := v.Name + "+" + v.RelatedPackageName
				want, ok := tt.wantRelevantVulnIDs[id]
				require.True(t, ok, "unexpected vulnerability %s", id)
				require.NotNil(t, v.IsRelevant, "IsRelevant should be set for %s", id)
				assert.Equal(t, want, *v.IsRelevant, "IsRelevant mismatch for %s", id)
			}
		})
	}
}

// A package name is not unique within an image: two versions of one library sitting side by
// side is ordinary in Java and Node images, and each produces its own vulnerability record
// under the same name. Keying relevancy on the CVE and the name alone marked the version that
// was never loaded relevant because the other one was, which is the opposite of what the
// relevancy scan is for.
func TestMarkRelevantVulnerabilities_DistinguishesPackageVersions(t *testing.T) {
	vuln := func(cve, pkg, version string) containerscan.CommonContainerVulnerabilityResult {
		return containerscan.CommonContainerVulnerabilityResult{
			Vulnerability: containerscan.Vulnerability{
				Name:               cve,
				RelatedPackageName: pkg,
				PackageVersion:     version,
			},
		}
	}

	vulnerabilities := []containerscan.CommonContainerVulnerabilityResult{
		vuln("CVE-2024-0001", "commons-collections", "3.2.1"),
		vuln("CVE-2024-0001", "commons-collections", "4.4"),
		vuln("CVE-2024-0002", "log4j-core", "2.14.1"),
	}
	// only the 4.4 copy is actually loaded
	relevant := []containerscan.CommonContainerVulnerabilityResult{
		vuln("CVE-2024-0001", "commons-collections", "4.4"),
	}

	markRelevantVulnerabilities(vulnerabilities, relevant)

	want := map[string]bool{
		"CVE-2024-0001+commons-collections@3.2.1": false,
		"CVE-2024-0001+commons-collections@4.4":   true,
		"CVE-2024-0002+log4j-core@2.14.1":         false,
	}
	for _, v := range vulnerabilities {
		id := v.Name + "+" + v.RelatedPackageName + "@" + v.PackageVersion
		expected, ok := want[id]
		require.True(t, ok, "unexpected vulnerability %s", id)
		require.NotNil(t, v.IsRelevant, "IsRelevant should be set for %s", id)
		assert.Equal(t, expected, *v.IsRelevant, "IsRelevant mismatch for %s", id)
	}
}

//go:embed testdata/nginx-document-source.json
var nginxSBOMMetadata []byte

func TestParseImageManifest(t *testing.T) {
	tests := []struct {
		name     string
		document *v1beta1.GrypeDocument
		expected *containerscan.ImageManifest
		wantErr  bool
	}{
		{
			name:     "empty document",
			document: nil,
			wantErr:  true,
		},
		{
			name: "malformed metadata base64 config",
			document: &v1beta1.GrypeDocument{
				Source: &v1beta1.Source{
					Target: []byte(`{
									"config": "eyJhcmNoaXRlY3R1cmUiOiJhcm02NCIs"
									}`),
				},
			},
			wantErr: true,
		},
		{
			name: "valid document",
			document: &v1beta1.GrypeDocument{
				Source: &v1beta1.Source{
					Target: nginxSBOMMetadata,
				},
			},
			expected: testfixture.Load[containerscan.ImageManifest]("testdata/nginx-image-manifest.json"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imageManifest, err := ParseImageManifest(tt.document)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.expected, imageManifest)
				require.Len(t, imageManifest.Layers, 17)
				for order, layer := range imageManifest.Layers {
					assert.Equal(t, order, layer.LayerOrder)
				}
			}
		})
	}
}

func TestNewBackendAdapter(t *testing.T) {
	type args struct {
		accountID            string
		apiServerRestURL     string
		eventReceiverRestURL string
	}
	tests := []struct {
		name string
		args args
		want *BackendAdapter
	}{
		{
			name: "new backend adapter",
			want: &BackendAdapter{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewBackendAdapter(tt.args.accountID, tt.args.apiServerRestURL, tt.args.eventReceiverRestURL, "", &repositories.NoOpSecurityExceptionRepository{})
			got.backendClient = nil
			got.securityExceptionRepo = nil
			assert.NotEqual(t, got, tt.want)
		})
	}
}

func TestBackendAdapter_SendStatus(t *testing.T) {
	tests := []struct {
		name       string
		step       int
		wantStatus string
		wantErr    bool
	}{
		{
			name:       "send status",
			step:       1,
			wantStatus: sysreport.JobStarted,
		},
		{
			name:       "inqueueing step reports started",
			step:       0,
			wantStatus: sysreport.JobStarted,
		},
		{
			name:       "second dequeueing step reports success",
			step:       2,
			wantStatus: sysreport.JobSuccess,
		},
		{
			name:       "final dequeueing step reports done",
			step:       3,
			wantStatus: sysreport.JobDone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var called bool
			a := &BackendAdapter{
				backendClient: &MockBackendClient{
					SendStatusFunc: func(sender *beClientV1.BaseReportSender, s string, b bool) {
						called = true
						assert.Equal(t, tt.wantStatus, s)
					},
				},
			}
			ctx := context.TODO()
			ctx = context.WithValue(ctx, domain.TimestampKey{}, time.Now().Unix())
			ctx = context.WithValue(ctx, domain.ScanIDKey{}, uuid.New().String())
			ctx = context.WithValue(ctx, domain.WorkloadKey{}, domain.ScanCommand{
				Wlid:          "wlid",
				ContainerName: "container",
				ImageTag:      "imageTag",
				ImageHash:     "imageHash",
			})
			if err := a.SendStatus(ctx, tt.step); (err != nil) != tt.wantErr {
				t.Errorf("SendStatus() error = %v, wantErr %v", err, tt.wantErr)
			}
			assert.True(t, called, "SendStatus was never invoked")
		})
	}
}

func TestBackendAdapter_ReportScanFailure_WorkloadScan(t *testing.T) {
	var capturedURL string
	var capturedReport scanfailure.ScanFailureReport

	mockHTTP := func(_ context.Context, _ httputils.IHttpClient, fullURL string, _ map[string]string, body []byte, _ time.Duration) (*http.Response, error) {
		capturedURL = fullURL
		require.NoError(t, json.Unmarshal(body, &capturedReport))
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewBuffer(nil)),
		}, nil
	}

	a := &BackendAdapter{
		eventReceiverRestURL: "http://localhost:8080",
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient:        &MockBackendClient{HttpPostFunc: mockHTTP},
		accessKey:            "test-key",
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               "wlid://cluster-prod/namespace-default/deployment-nginx",
		ImageTagNormalized: "nginx:1.25.0",
		ImageHash:          "sha256:abc123",
		JobID:              "job-42",
		ContainerName:      "web",
	})

	scanErr := fmt.Errorf("syft: timeout after 300s")
	err := a.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, scanfailure.ReasonSBOMGenerationFailed, scanErr)

	require.NoError(t, err)
	assert.Equal(t, "http://localhost:8080/k8s/v2/scanFailure", capturedURL)
	assert.Equal(t, "test-account", capturedReport.CustomerGUID)
	assert.Equal(t, "nginx:1.25.0", capturedReport.ImageTag)
	assert.Equal(t, "sha256:abc123", capturedReport.ImageHash)
	assert.Equal(t, "job-42", capturedReport.JobID)
	assert.Equal(t, scanfailure.ScanFailureSBOMGeneration, capturedReport.FailureCase)
	assert.Equal(t, scanfailure.ReasonSBOMGenerationFailed, capturedReport.FailureReason)
	assert.Equal(t, "syft: timeout after 300s", capturedReport.Error)
	assert.False(t, capturedReport.IsRegistryScan)
	require.Len(t, capturedReport.Workloads, 1)
	assert.Equal(t, "prod", capturedReport.Workloads[0].ClusterName)
	assert.Equal(t, "default", capturedReport.Workloads[0].Namespace)
	assert.Equal(t, "Deployment", capturedReport.Workloads[0].WorkloadKind)
	assert.Equal(t, "nginx", capturedReport.Workloads[0].WorkloadName)
	assert.Equal(t, "web", capturedReport.Workloads[0].ContainerName)
}

func TestBackendAdapter_ReportScanFailure_RegistryScan(t *testing.T) {
	var capturedReport scanfailure.ScanFailureReport

	mockHTTP := func(_ context.Context, _ httputils.IHttpClient, _ string, _ map[string]string, body []byte, _ time.Duration) (*http.Response, error) {
		require.NoError(t, json.Unmarshal(body, &capturedReport))
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewBuffer(nil)),
		}, nil
	}

	a := &BackendAdapter{
		eventReceiverRestURL: "http://localhost:8080",
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient:        &MockBackendClient{HttpPostFunc: mockHTTP},
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               "wlid://cluster-prod/namespace-default/deployment-scanner",
		ImageTagNormalized: "registry.io/app:v1",
		ImageHash:          "sha256:def456",
		Args:               map[string]interface{}{identifiers.AttributeRegistryName: "my-registry"},
	})

	scanErr := fmt.Errorf("grype: CVE DB unavailable")
	err := a.ReportScanFailure(ctx, scanfailure.ScanFailureCVE, scanfailure.ReasonCVEMatchingFailed, scanErr)

	require.NoError(t, err)
	assert.True(t, capturedReport.IsRegistryScan)
	assert.Equal(t, "my-registry", capturedReport.RegistryName)
	assert.Nil(t, capturedReport.Workloads)
	assert.Equal(t, "registry.io/app:v1", capturedReport.ImageTag)
	assert.Equal(t, scanfailure.ReasonCVEMatchingFailed, capturedReport.FailureReason)
	assert.Equal(t, "grype: CVE DB unavailable", capturedReport.Error)
}

func TestBackendAdapter_ReportScanFailure_NoWorkloadInContext(t *testing.T) {
	a := &BackendAdapter{
		eventReceiverRestURL: "http://localhost:8080",
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
	}

	err := a.ReportScanFailure(context.Background(), scanfailure.ScanFailureCVE, "should fail", nil)

	assert.ErrorIs(t, err, domain.ErrCastingWorkload)
}

func TestBackendAdapter_ReportScanFailure_HTTPError(t *testing.T) {
	mockHTTP := func(_ context.Context, _ httputils.IHttpClient, _ string, _ map[string]string, _ []byte, _ time.Duration) (*http.Response, error) {
		return nil, assert.AnError
	}

	a := &BackendAdapter{
		eventReceiverRestURL: "http://localhost:8080",
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient:        &MockBackendClient{HttpPostFunc: mockHTTP},
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               "wlid://cluster-prod/namespace-default/deployment-nginx",
		ImageTagNormalized: "nginx:latest",
	})

	err := a.ReportScanFailure(ctx, scanfailure.ScanFailureBackendPost, scanfailure.ReasonResultUploadFailed, fmt.Errorf("connection refused"))

	assert.Error(t, err)
}

func TestBackendAdapter_ReportScanFailure_HTTPNon2xx(t *testing.T) {
	mockHTTP := func(_ context.Context, _ httputils.IHttpClient, _ string, _ map[string]string, _ []byte, _ time.Duration) (*http.Response, error) {
		return &http.Response{
			StatusCode: 500,
			Body:       io.NopCloser(bytes.NewBufferString("internal server error")),
		}, nil
	}

	a := &BackendAdapter{
		eventReceiverRestURL: "http://localhost:8080",
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient:        &MockBackendClient{HttpPostFunc: mockHTTP},
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               "wlid://cluster-prod/namespace-default/deployment-nginx",
		ImageTagNormalized: "nginx:latest",
	})

	err := a.ReportScanFailure(ctx, scanfailure.ScanFailureBackendPost, scanfailure.ReasonResultUploadFailed, fmt.Errorf("backend error"))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 500")
}

func TestBackendAdapter_ReportScanFailure_NilError(t *testing.T) {
	var capturedReport scanfailure.ScanFailureReport

	mockHTTP := func(_ context.Context, _ httputils.IHttpClient, _ string, _ map[string]string, body []byte, _ time.Duration) (*http.Response, error) {
		require.NoError(t, json.Unmarshal(body, &capturedReport))
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewBuffer(nil)),
		}, nil
	}

	a := &BackendAdapter{
		eventReceiverRestURL: "http://localhost:8080",
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient:        &MockBackendClient{HttpPostFunc: mockHTTP},
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               "wlid://cluster-prod/namespace-default/deployment-nginx",
		ImageTagNormalized: "nginx:1.25.0",
	})

	err := a.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, scanfailure.ReasonSBOMIncomplete, nil)

	require.NoError(t, err)
	assert.Equal(t, scanfailure.ReasonSBOMIncomplete, capturedReport.FailureReason)
	assert.Empty(t, capturedReport.Error, "Error field should be empty when scanErr is nil")
}

type mockSecurityExceptionRepo struct {
	exceptions         []sev1beta1.SecurityException
	clusterExceptions  []sev1beta1.ClusterSecurityException
	err                error
	workloadLabels     map[string]string
	namespaceLabels    map[string]string
	workloadLabelsErr  error
	namespaceLabelsErr error
	// gotWorkloadName records the name argument the last GetWorkloadLabels call was made
	// with, so tests can assert BuildExceptionTarget feeds the label lookup the exact
	// Kubernetes resource name, not a transformed one.
	gotWorkloadName string
}

func (m *mockSecurityExceptionRepo) GetSecurityExceptions(_ context.Context, _ string) ([]sev1beta1.SecurityException, []sev1beta1.ClusterSecurityException, error) {
	return m.exceptions, m.clusterExceptions, m.err
}

func (m *mockSecurityExceptionRepo) GetWorkloadLabels(_ context.Context, _, _, name string) (map[string]string, error) {
	m.gotWorkloadName = name
	return m.workloadLabels, m.workloadLabelsErr
}

func (m *mockSecurityExceptionRepo) GetNamespaceLabels(_ context.Context, _ string) (map[string]string, error) {
	return m.namespaceLabels, m.namespaceLabelsErr
}

func TestGetCVEExceptions_MergesCRDExceptions(t *testing.T) {
	cloudPolicies := []armotypes.VulnerabilityExceptionPolicy{
		{
			PolicyType:            "vulnerabilityExceptionPolicy",
			VulnerabilityPolicies: []armotypes.VulnerabilityPolicy{{Name: "CVE-CLOUD-1"}},
		},
	}

	mockRepo := &mockSecurityExceptionRepo{
		exceptions: []sev1beta1.SecurityException{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
				Spec: sev1beta1.SecurityExceptionSpec{
					Vulnerabilities: []sev1beta1.VulnerabilityException{
						{Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-CRD-1"}, Status: sev1beta1.VulnerabilityStatusNotAffected},
					},
				},
			},
		},
	}

	a := &BackendAdapter{
		clusterConfig: armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient: &MockBackendClient{
			GetCVEExceptionsFunc: func(context.Context, string, string, *identifiers.PortalDesignator, map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				return cloudPolicies, nil
			},
		},
		securityExceptionRepo: mockRepo,
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid: "wlid://cluster-test/namespace-default/deployment-myapp",
	})

	exceptions, stats, err := a.GetCVEExceptions(ctx)
	require.NoError(t, err)
	assert.Len(t, exceptions, 2, "should merge cloud + CRD exceptions")
	assert.Equal(t, "CVE-CLOUD-1", exceptions[0].VulnerabilityPolicies[0].Name)
	assert.Equal(t, "CVE-CRD-1", exceptions[1].VulnerabilityPolicies[0].Name)
	assert.Empty(t, stats.ExpiredBySource, "nothing expired in this scenario")
}

func TestGetCVEExceptions_CloudExceptionTakesPrecedenceOverCRD(t *testing.T) {
	cloudPolicies := []armotypes.VulnerabilityExceptionPolicy{
		{
			PortalBase:            armotypes.PortalBase{Name: "cloud-rule"},
			PolicyType:            "vulnerabilityExceptionPolicy",
			VulnerabilityPolicies: []armotypes.VulnerabilityPolicy{{Name: "CVE-2024-0001"}},
		},
	}

	mockRepo := &mockSecurityExceptionRepo{
		exceptions: []sev1beta1.SecurityException{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "crd-rule", Namespace: "default"},
				Spec: sev1beta1.SecurityExceptionSpec{
					Vulnerabilities: []sev1beta1.VulnerabilityException{
						{Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-2024-0001"}, Status: sev1beta1.VulnerabilityStatusNotAffected},
						{Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-2024-0002"}, Status: sev1beta1.VulnerabilityStatusNotAffected},
					},
				},
			},
		},
	}

	a := &BackendAdapter{
		clusterConfig: armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient: &MockBackendClient{
			GetCVEExceptionsFunc: func(context.Context, string, string, *identifiers.PortalDesignator, map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				return cloudPolicies, nil
			},
		},
		securityExceptionRepo: mockRepo,
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid: "wlid://cluster-test/namespace-default/deployment-myapp",
	})

	exceptions, _, err := a.GetCVEExceptions(ctx)
	require.NoError(t, err)

	var names []string
	for _, e := range exceptions {
		for _, vp := range e.VulnerabilityPolicies {
			names = append(names, vp.Name)
		}
	}
	assert.ElementsMatch(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, names,
		"CVE-2024-0001 must appear exactly once (cloud's), not twice; CVE-2024-0002 (CRD-only) must still come through")

	// The one CVE-2024-0001 entry must be the cloud's own policy (identifiable by its rule
	// name), not the CRD's - the CRD's conflicting entry must be dropped, not merely deduplicated.
	for _, e := range exceptions {
		if e.VulnerabilityPolicies[0].Name == "CVE-2024-0001" {
			assert.Equal(t, "cloud-rule", e.Name, "the surviving CVE-2024-0001 policy must be the cloud's, per the documented precedence")
		}
	}
}

func TestExcludeCloudCoveredPolicies(t *testing.T) {
	cloud := func(names ...string) []armotypes.VulnerabilityExceptionPolicy {
		var vp []armotypes.VulnerabilityPolicy
		for _, n := range names {
			vp = append(vp, armotypes.VulnerabilityPolicy{Name: n})
		}
		return []armotypes.VulnerabilityExceptionPolicy{{VulnerabilityPolicies: vp}}
	}
	crd := func(names ...string) []armotypes.VulnerabilityExceptionPolicy {
		var vp []armotypes.VulnerabilityPolicy
		for _, n := range names {
			vp = append(vp, armotypes.VulnerabilityPolicy{Name: n})
		}
		return []armotypes.VulnerabilityExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: "crd-rule"}, VulnerabilityPolicies: vp}}
	}

	tests := []struct {
		name        string
		crdPolicies []armotypes.VulnerabilityExceptionPolicy
		cloud       []armotypes.VulnerabilityExceptionPolicy
		wantLen     int
	}{
		{"no cloud policies: CRD passes through unchanged", crd("CVE-1"), nil, 1},
		{"no CRD policies: nothing to filter", nil, cloud("CVE-1"), 0},
		{"no overlap: CRD policy is kept", crd("CVE-1"), cloud("CVE-2"), 1},
		{"exact overlap: CRD policy is dropped", crd("CVE-1"), cloud("CVE-1"), 0},
		{"case-insensitive overlap: CRD policy is dropped", crd("cve-1"), cloud("CVE-1"), 0},
		{
			"alias overlap: a CRD policy naming the CVE by an alias the cloud policy names by its canonical ID is still dropped",
			crd("CVE-2024-ALIAS"), cloud("CVE-2024-0001", "CVE-2024-ALIAS"), 0,
		},
		{
			"a CRD policy listing multiple names (ID + aliases) is dropped entirely if any one of them overlaps",
			crd("CVE-2024-0001", "CVE-2024-ALIAS"), cloud("CVE-2024-ALIAS"), 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := excludeCloudCoveredPolicies(tt.crdPolicies, tt.cloud)
			assert.Len(t, got, tt.wantLen)
		})
	}
}

// A cloud and a CRD policy can independently scope to specific packages via the
// Attributes["subcomponents"] purl list, the same mechanism ConvertToVulnerabilityExceptionPolicies
// uses for a CRD exception's own vuln.Subcomponents field. Naming the same CVE is not the same
// as covering the same package, so exclusion must also account for scope (#875).
func TestExcludeCloudCoveredPolicies_SubcomponentScope(t *testing.T) {
	policy := func(ruleName, cve string, subcomponents interface{}) armotypes.VulnerabilityExceptionPolicy {
		p := armotypes.VulnerabilityExceptionPolicy{
			PortalBase:            armotypes.PortalBase{Name: ruleName},
			VulnerabilityPolicies: []armotypes.VulnerabilityPolicy{{Name: cve}},
		}
		if subcomponents != nil {
			p.Attributes = map[string]interface{}{attrSubcomponents: subcomponents}
		}
		return p
	}

	tests := []struct {
		name        string
		crdPolicies []armotypes.VulnerabilityExceptionPolicy
		cloud       []armotypes.VulnerabilityExceptionPolicy
		wantLen     int
	}{
		{
			name:        "disjoint packages: CRD policy scoped to a different package than cloud's survives",
			crdPolicies: []armotypes.VulnerabilityExceptionPolicy{policy("crd-rule", "CVE-1", []string{"pkg:npm/bar"})},
			cloud:       []armotypes.VulnerabilityExceptionPolicy{policy("cloud-rule", "CVE-1", []interface{}{"pkg:npm/foo"})},
			wantLen:     1,
		},
		{
			name:        "same package: CRD policy is dropped, matching #812's fix",
			crdPolicies: []armotypes.VulnerabilityExceptionPolicy{policy("crd-rule", "CVE-1", []string{"pkg:npm/bar"})},
			cloud:       []armotypes.VulnerabilityExceptionPolicy{policy("cloud-rule", "CVE-1", []interface{}{"pkg:npm/bar"})},
			wantLen:     0,
		},
		{
			name:        "unscoped cloud policy covers a scoped CRD policy for any package",
			crdPolicies: []armotypes.VulnerabilityExceptionPolicy{policy("crd-rule", "CVE-1", []string{"pkg:npm/bar"})},
			cloud:       []armotypes.VulnerabilityExceptionPolicy{policy("cloud-rule", "CVE-1", nil)},
			wantLen:     0,
		},
		{
			name:        "scoped cloud policy does not cover an unscoped (product-wide) CRD policy",
			crdPolicies: []armotypes.VulnerabilityExceptionPolicy{policy("crd-rule", "CVE-1", nil)},
			cloud:       []armotypes.VulnerabilityExceptionPolicy{policy("cloud-rule", "CVE-1", []interface{}{"pkg:npm/foo"})},
			wantLen:     1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := excludeCloudCoveredPolicies(tt.crdPolicies, tt.cloud)
			assert.Len(t, got, tt.wantLen)
		})
	}
}

func TestGetCVEExceptions_ScopesCRDByMatch(t *testing.T) {
	// A cluster exception scoped to redis images must NOT be applied to an
	// nginx workload — this is the fail-open regression the match logic fixes.
	mockRepo := &mockSecurityExceptionRepo{
		clusterExceptions: []sev1beta1.ClusterSecurityException{
			{
				Spec: sev1beta1.SecurityExceptionSpec{
					Match: sev1beta1.ExceptionMatch{Images: []string{"docker.io/library/redis:*"}},
					Vulnerabilities: []sev1beta1.VulnerabilityException{
						{Vulnerability: sev1beta1.VulnerabilityRef{ID: "CVE-REDIS-ONLY"}, Status: sev1beta1.VulnerabilityStatusNotAffected},
					},
				},
			},
		},
	}

	a := &BackendAdapter{
		clusterConfig: armometadata.ClusterConfig{AccountID: "test-account"},
		backendClient: &MockBackendClient{
			GetCVEExceptionsFunc: func(context.Context, string, string, *identifiers.PortalDesignator, map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				return nil, nil
			},
		},
		securityExceptionRepo: mockRepo,
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               "wlid://cluster-test/namespace-production/deployment-nginx",
		ImageTagNormalized: "docker.io/library/nginx:1.25",
	})

	exceptions, _, err := a.GetCVEExceptions(ctx)
	require.NoError(t, err)
	assert.Empty(t, exceptions, "redis-scoped exception must not apply to an nginx workload")
}

// recordingHTTPClient counts how many times it served a request, so tests can prove that the
// exact same client instance was reused across multiple call sites instead of merely asserting
// that a getter echoes back the field it was handed.
type recordingHTTPClient struct {
	mu    sync.Mutex
	calls int
}

func (c *recordingHTTPClient) Do(_ *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
}

func (c *recordingHTTPClient) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func TestBackendAdapter_HTTPClientReuse(t *testing.T) {
	stub := &recordingHTTPClient{}
	a := &BackendAdapter{
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
		eventReceiverRestURL: "http://example.invalid",
		httpClient:           stub,
	}

	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:          "wlid",
		ContainerName: "container",
		ImageTag:      "imageTag",
		ImageHash:     "imageHash",
	})
	require.NoError(t, a.ReportError(ctx, fmt.Errorf("boom")))
	assert.Equal(t, 1, stub.Calls(), "ReportError should use the shared httpClient")

	require.NoError(t, a.SendStatus(ctx, 0))
	assert.Equal(t, 2, stub.Calls(), "SendStatus should use the shared httpClient")

	require.NoError(t, a.postResults(ctx, v1.ScanResultReport{}, a.eventReceiverRestURL, "imageTag", "wlid"))
	assert.Equal(t, 3, stub.Calls(), "postResults should use the shared httpClient")

	require.NoError(t, a.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, scanfailure.ReasonSBOMGenerationFailed, nil))
	assert.Equal(t, 4, stub.Calls(), "ReportScanFailure should use the shared httpClient")

	assert.Same(t, stub, a.getHTTPClient(), "getHTTPClient should keep returning the exact configured instance")
}

func TestSendError_DeliversImmediatelyWhenChannelHasRoom(t *testing.T) {
	// Realistic shape from the reported bug: a buffered channel with free space, hit while ctx
	// is already cancelled. The send must still win deterministically instead of racing a
	// random select against ctx.Done().
	ch := make(chan error, 10)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	sendError(ctx, ch, fmt.Errorf("overflow error"))

	require.Len(t, ch, 1)
	assert.EqualError(t, <-ch, "overflow error")
}

func TestSendError_BlocksOnFullChannelUntilCtxCancelledThenDrops(t *testing.T) {
	// This is the scenario the PR description actually claims to guard: a full channel with a
	// live context. sendError must block until either the channel drains or ctx is cancelled,
	// only dropping the error once that happens.
	ch := make(chan error, 1)
	ch <- fmt.Errorf("first error")
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		sendError(ctx, ch, fmt.Errorf("second error"))
		close(done)
	}()

	select {
	case <-done:
		t.Fatal("sendError returned before the channel had room or ctx was cancelled")
	case <-time.After(100 * time.Millisecond):
	}

	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sendError did not return after context cancellation")
	}

	require.Len(t, ch, 1, "second error should have been dropped since the channel stayed full")
	assert.EqualError(t, <-ch, "first error")
}

// blockingHTTPClient's Do blocks until the request's own context is done, simulating how a real
// net/http.Transport aborts an in-flight request once its context is cancelled. It lets tests
// prove that cancelling the caller's ctx actually reaches the request (and the retry loop around
// it), instead of the call quietly running to completion regardless (#446).
type blockingHTTPClient struct {
	calls int32
}

func (c *blockingHTTPClient) Do(req *http.Request) (*http.Response, error) {
	atomic.AddInt32(&c.calls, 1)
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func (c *blockingHTTPClient) Calls() int32 {
	return atomic.LoadInt32(&c.calls)
}

func TestBackendAdapter_PostResultsAbortsPromptlyOnCtxCancellation(t *testing.T) {
	client := &blockingHTTPClient{}
	a := &BackendAdapter{
		eventReceiverRestURL: "http://example.invalid",
		httpClient:           client,
	}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- a.postResults(ctx, v1.ScanResultReport{}, a.eventReceiverRestURL, "imageTag", "wlid")
	}()

	// give postResults time to reach the (blocking) HTTP call before cancelling
	require.Eventually(t, func() bool { return client.Calls() > 0 }, time.Second, time.Millisecond)
	cancel()

	select {
	case err := <-done:
		assert.Error(t, err, "postResults should return an error once the request is aborted by ctx cancellation")
	case <-time.After(2 * time.Second):
		t.Fatal("postResults did not return promptly after ctx was cancelled; the retry loop is not ctx-aware")
	}
}

func TestBackendAdapter_ReportScanFailureAbortsPromptlyOnCtxCancellation(t *testing.T) {
	client := &blockingHTTPClient{}
	a := &BackendAdapter{
		eventReceiverRestURL: "http://example.invalid",
		clusterConfig:        armometadata.ClusterConfig{AccountID: "test-account"},
		httpClient:           client,
	}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:               "wlid://cluster-prod/namespace-default/deployment-nginx",
		ImageTagNormalized: "nginx:latest",
	}))

	done := make(chan error, 1)
	go func() {
		done <- a.ReportScanFailure(ctx, scanfailure.ScanFailureBackendPost, scanfailure.ReasonResultUploadFailed, fmt.Errorf("connection refused"))
	}()

	require.Eventually(t, func() bool { return client.Calls() > 0 }, time.Second, time.Millisecond)
	cancel()

	select {
	case err := <-done:
		assert.Error(t, err, "ReportScanFailure should return an error once the request is aborted by ctx cancellation")
	case <-time.After(2 * time.Second):
		t.Fatal("ReportScanFailure did not return promptly after ctx was cancelled; the retry loop is not ctx-aware")
	}
}

func TestBackendAdapter_SubmitCVE_SkipsChunksWhenSummaryFails(t *testing.T) {
	var chunkPosts int32
	httpPostFunc := func(_ context.Context, _ httputils.IHttpClient, _ string, _ map[string]string, body []byte, _ time.Duration) (*http.Response, error) {
		var report v1.ScanResultReport
		require.NoError(t, json.Unmarshal(body, &report))
		if report.Summary != nil {
			// this is the summary report (possibly combined with the first chunk) - fail it
			return nil, fmt.Errorf("simulated summary post failure")
		}
		atomic.AddInt32(&chunkPosts, 1)
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewBuffer(nil)),
		}, nil
	}

	a := &BackendAdapter{
		clusterConfig: armometadata.ClusterConfig{},
		backendClient: &MockBackendClient{
			GetCVEExceptionsFunc: func(context.Context, string, string, *identifiers.PortalDesignator, map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				return nil, nil
			},
			HttpPostFunc: httpPostFunc,
		},
		securityExceptionRepo: &repositories.NoOpSecurityExceptionRepository{},
	}
	ctx := context.TODO()
	ctx = context.WithValue(ctx, domain.TimestampKey{}, time.Now().Unix())
	ctx = context.WithValue(ctx, domain.ScanIDKey{}, uuid.New().String())
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, domain.ScanCommand{})

	cve := *testfixture.Load[domain.CVEManifest]("testdata/nginx-cve.json")
	err := a.SubmitCVE(ctx, cve, domain.CVEManifest{})

	require.Error(t, err, "SubmitCVE should surface the summary post failure")
	assert.Equal(t, int32(0), atomic.LoadInt32(&chunkPosts), "no vulnerability chunk should be posted once the summary failed")
}

func TestShouldRetryReport(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   bool
	}{
		{http.StatusOK, true},
		{http.StatusRequestTimeout, true}, // RFC 9110 15.5.9 permits repeating a 408 request
		{http.StatusBadRequest, false},
		{http.StatusUnauthorized, false},
		{http.StatusForbidden, false},
		{http.StatusNotFound, false},
		{http.StatusMethodNotAllowed, false},
		{http.StatusRequestEntityTooLarge, false},
		{http.StatusUnprocessableEntity, false},
		{http.StatusInternalServerError, true}, // #486
		{http.StatusTooManyRequests, true},
		{http.StatusBadGateway, true},
		{http.StatusServiceUnavailable, true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			got := shouldRetryReport(&http.Response{StatusCode: tc.status})
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSubmitCVE_NoPanicOnNonStringArgs(t *testing.T) {
	backend := &BackendAdapter{
		clusterConfig:         armometadata.ClusterConfig{},
		securityExceptionRepo: &testSecurityExceptionRepo{},
		backendClient: &MockBackendClient{
			GetCVEExceptionsFunc: func(context.Context, string, string, *identifiers.PortalDesignator, map[string]string) ([]armotypes.VulnerabilityExceptionPolicy, error) {
				return nil, nil
			},
			SendStatusFunc: func(*beClientV1.BaseReportSender, string, bool) {},
			HttpPostFunc: func(context.Context, httputils.IHttpClient, string, map[string]string, []byte, time.Duration) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			},
		},
	}
	ctx := context.WithValue(context.Background(), domain.TimestampKey{}, int64(123456))
	ctx = context.WithValue(ctx, domain.ScanIDKey{}, "56275825-4c07-4e3f-9a4c-53f05b0d0c2e")

	// Create a scan command with non-string args
	workload := domain.ScanCommand{
		Wlid: "wlid://cluster-x/namespace-y/deployment-z",
		Args: map[string]interface{}{
			identifiers.AttributeRegistryName: 12345, // Not a string!
		},
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	cve := domain.CVEManifest{
		Content: &v1beta1.GrypeDocument{},
	}
	cvep := domain.CVEManifest{}

	// Ensure it does NOT panic
	assert.NotPanics(t, func() {
		_ = backend.SubmitCVE(ctx, cve, cvep)
	})
}

func TestBackendAdapter_ReportError_NilError(t *testing.T) {
	backend := &BackendAdapter{}
	err := backend.ReportError(context.Background(), nil)
	assert.NoError(t, err)
}

func TestBackendAdapter_ReportErrorAbortsPromptlyOnCtxCancellation(t *testing.T) {
	backend := &BackendAdapter{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := backend.ReportError(ctx, errors.New("boom"))
	assert.ErrorIs(t, err, context.Canceled)
}

func TestBackendAdapter_SendStatusAbortsPromptlyOnCtxCancellation(t *testing.T) {
	backend := &BackendAdapter{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := backend.SendStatus(ctx, 0)
	assert.ErrorIs(t, err, context.Canceled)
}

// TestHttpPostWithContext_IncludesResponseBodyInError verifies that httpPostWithContext captures non-200 response body snippets up to 512 bytes and truncates beyond that boundary.
func TestHttpPostWithContext_IncludesResponseBodyInError(t *testing.T) {
	// Marker 'B' is at byte index 512 (the 513th byte), proving truncation occurs at exactly 512 bytes.
	longBody := strings.Repeat("A", 512) + "B" + "EXCLUSIVE_TAIL_HEADER"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(longBody))
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := httpPostWithContext(ctx, http.DefaultClient, ts.URL, nil, []byte("data"), 100*time.Millisecond)
	assert.Error(t, err)
	assert.Nil(t, resp)
	assert.Contains(t, err.Error(), "received status code: 429")
	assert.Contains(t, err.Error(), strings.Repeat("A", 512))
	assert.NotContains(t, err.Error(), "B")
	assert.NotContains(t, err.Error(), "EXCLUSIVE_TAIL_HEADER")
}

// TestHttpPostWithContext_EmptyResponseBody verifies the status-code-only error format when non-200 response body is empty.
func TestHttpPostWithContext_EmptyResponseBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := httpPostWithContext(ctx, http.DefaultClient, ts.URL, nil, []byte("data"), 100*time.Millisecond)
	assert.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, "received status code: 500", err.Error())
}

// TestHttpPostWithContext_Accepts2xxResponses verifies that valid 2xx status codes (200, 201, 202, 204) are treated as successful.
func TestHttpPostWithContext_Accepts2xxResponses(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusCreated, http.StatusAccepted, http.StatusNoContent} {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(code)
			}))
			defer ts.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			resp, err := httpPostWithContext(ctx, http.DefaultClient, ts.URL, nil, []byte("data"), 100*time.Millisecond)
			assert.NoError(t, err)
			if assert.NotNil(t, resp) {
				assert.Equal(t, code, resp.StatusCode)
				_ = resp.Body.Close()
			}
		})
	}
}

func TestBackendAdapter_PostResults_RateLimitLogging(t *testing.T) {
	report := v1.ScanResultReport{
		Designators: identifiers.PortalDesignator{
			Attributes: map[string]string{identifiers.AttributeCustomerGUID: "test-guid"},
		},
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusTooManyRequests, "quota\texceeded"},
		{http.StatusServiceUnavailable, "upstream 429\nToo Many Requests"},
		{http.StatusBadRequest, "invalid item 429"},
		{http.StatusForbidden, "Too Many Requests"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.status == http.StatusTooManyRequests || tc.status == http.StatusServiceUnavailable {
					// Exceed the retry budget so the wrapped first error is final.
					w.Header().Set("Retry-After", "120")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer ts.Close()

			oldStderr := os.Stderr
			r, w, err := os.Pipe()
			require.NoError(t, err)
			defer r.Close()
			os.Stderr = w
			logger.InitLogger("pretty")
			defer func() {
				os.Stderr = oldStderr
				logger.InitLogger("pretty")
			}()

			backend := &BackendAdapter{}
			err = backend.postResults(context.Background(), report, ts.URL, "nginx:latest", "wlid")
			require.NoError(t, w.Close())
			output, readErr := io.ReadAll(r)
			require.NoError(t, readErr)
			var statusErr *reportHTTPError
			require.ErrorAs(t, err, &statusErr)
			assert.EqualError(t, statusErr, fmt.Sprintf("received status code: %d, body: %q", tc.status, tc.body))
			const guidance = "failed sending vulnerabilities report due to rate limiting"
			if tc.status == http.StatusTooManyRequests {
				assert.Contains(t, string(output), guidance)
			} else {
				assert.NotContains(t, string(output), guidance)
				assert.Contains(t, string(output), "failed posting to event")
			}
		})
	}
}

// The first response is throttled. If a retry starts, it blocks until cancellation.
type throttledHTTPClient struct {
	retryAfter string
	calls      int
}

func (c *throttledHTTPClient) Do(req *http.Request) (*http.Response, error) {
	c.calls++
	if c.calls > 1 {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	return &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": {c.retryAfter}},
		Body:       io.NopCloser(strings.NewReader("quota exceeded")),
	}, nil
}

func TestHttpPostWithContext_CancelledRetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		retryAfter string
		wantCalls  int
	}{
		{"during backoff", "30", 1},
		{"during next request", "1", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				client := &throttledHTTPClient{retryAfter: tc.retryAfter}
				_, err := httpPostWithContext(ctx, client, "https://example.invalid", nil, nil, time.Minute)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Equal(t, tc.wantCalls, client.calls)
				var statusErr *reportHTTPError
				if tc.wantCalls == 1 {
					require.ErrorAs(t, err, &statusErr)
					assert.Equal(t, http.StatusTooManyRequests, statusErr.statusCode)
					assert.Equal(t, "quota exceeded", statusErr.body)
				} else {
					assert.False(t, errors.As(err, &statusErr), "the previous 429 is stale")
				}
			})
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	tests := []struct {
		name      string
		header    string
		wantOK    bool
		wantAbout time.Duration
	}{
		{"absent header", "", false, 0},
		{"valid seconds", "120", true, 120 * time.Second},
		{"zero seconds", "0", true, 0},
		{"negative seconds rejected", "-5", false, 0},
		{"overflowing seconds rejected", "9223372037", false, 0},
		{"garbage value rejected", "not-a-valid-value", false, 0},
		{"valid future HTTP-date", time.Now().Add(2 * time.Hour).UTC().Format(http.TimeFormat), true, 2 * time.Hour},
		{"past HTTP-date clamped to zero, not negative", time.Now().Add(-2 * time.Hour).UTC().Format(http.TimeFormat), true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{Header: http.Header{}}
			if tt.header != "" {
				resp.Header.Set("Retry-After", tt.header)
			}
			wait, ok := parseRetryAfter(resp)
			assert.Equal(t, tt.wantOK, ok)
			if tt.wantOK {
				assert.InDelta(t, tt.wantAbout.Seconds(), wait.Seconds(), 5,
					"parsed wait should be close to the expected duration")
			}
		})
	}
}

// TestHttpPostWithContext_HonorsRetryAfter is the real end-to-end proof: a server that
// responds 429 with an explicit Retry-After, then 200 on the next attempt. The elapsed
// time should be close to the server's requested wait, not the default exponential
// backoff's much shorter initial interval (~500ms), proving the header is actually read
// and honored rather than ignored.
func TestHttpPostWithContext_HonorsRetryAfter(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	start := time.Now()
	resp, err := httpPostWithContext(context.Background(), server.Client(), server.URL, nil, nil, 10*time.Second)
	elapsed := time.Since(start)

	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), atomic.LoadInt32(&attempts))
	assert.GreaterOrEqual(t, elapsed, 900*time.Millisecond,
		"should have waited close to the requested 1s, not the default ~500ms backoff interval")
	assert.Less(t, elapsed, 5*time.Second, "should not have waited far longer than requested")
}

// A 408 Request Timeout means the event receiver gave up waiting for the request before it was
// fully received, not that the request was rejected; RFC 9110 15.5.9 explicitly permits repeating
// it unmodified. Treating it as permanent (like the other 4xx statuses) would drop the report on
// the first timeout instead of retrying.
func TestHttpPostWithContext_RetriesRequestTimeout(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			w.WriteHeader(http.StatusRequestTimeout)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	resp, err := httpPostWithContext(context.Background(), server.Client(), server.URL, nil, nil, 10*time.Second)

	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(2), atomic.LoadInt32(&attempts))
}

// A Retry-After of zero used to be honoured literally. backoff resets its interval whenever
// it sees a RetryAfterError, so a zero one left no backoff at all and the retry spun for the
// rest of the budget: measured at roughly 25,000 requests in two seconds against about three
// with ordinary backoff. Zero arrives from an explicit "0" and from a date-form header that
// has already passed, which a few seconds of clock skew produces on its own, and this path
// retries 429, so the request being throttled was the one that would spin.
func TestHttpPostWithContext_ZeroRetryAfterDoesNotSpin(t *testing.T) {
	tests := []struct {
		name   string
		header func() string
	}{
		{"explicit zero", func() string { return "0" }},
		{"date already passed", func() string {
			return time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var attempts int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&attempts, 1)
				w.Header().Set("Retry-After", tt.header())
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			defer server.Close()

			_, err := httpPostWithContext(context.Background(), server.Client(), server.URL, nil, nil, 3*time.Second)
			require.Error(t, err, "the server never succeeds, so the budget should be spent and give up")

			got := atomic.LoadInt32(&attempts)
			// one second floor over a three second budget, so a handful of attempts. the
			// bound is loose on purpose: what it rules out is the thousands the hot loop made.
			assert.LessOrEqual(t, got, int32(10),
				"a zero Retry-After must still back off, got %d attempts", got)
			assert.GreaterOrEqual(t, got, int32(2), "should still have retried at least once")
		})
	}
}
