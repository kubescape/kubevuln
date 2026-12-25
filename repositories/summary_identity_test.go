package repositories

import (
	"context"
	"sync"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

func collidingWorkloads(t *testing.T) [2]context.Context {
	t.Helper()
	var contexts [2]context.Context
	for i, workload := range []domain.ScanCommand{
		{Wlid: "wlid://cluster-c/namespace-n/pod-a-b", ContainerName: "c"},
		{Wlid: "wlid://cluster-c/namespace-n/pod-a", ContainerName: "b-c"},
	} {
		ctx := context.WithValue(t.Context(), domain.WorkloadKey{}, workload)
		contexts[i] = context.WithValue(ctx, domain.TimestampKey{}, int64(i+1))
		name, err := GetCVESummaryK8sResourceName(contexts[i])
		require.NoError(t, err)
		require.Equal(t, "pod-a-b-c", name)
	}
	return contexts
}

func TestSummaryCollisionRoundTrip(t *testing.T) {
	for _, first := range []int{0, 1} {
		store := NewFakeAPIServerStorage("kubescape")
		contexts := collidingWorkloads(t)
		a, b := contexts[first], contexts[1-first]
		require.NoError(t, store.StoreCVESummary(a, domain.CVEManifest{Name: "one"}, domain.CVEManifest{Name: "one-runtime"}, true))
		missing, err := store.GetCVESummary(b)
		require.NoError(t, err)
		require.Nil(t, missing, "the other workload's summary is not a cache hit")

		require.NoError(t, store.StoreCVESummaryStub(b, helpersv1.UnsupportedSchema))
		stub, err := store.GetCVESummary(b)
		require.NoError(t, err)
		require.NotNil(t, stub)
		require.NotEqual(t, "pod-a-b-c", stub.Name)
		require.Equal(t, helpersv1.UnsupportedSchema, stub.Annotations[helpersv1.StatusMetadataKey])
		require.NoError(t, store.StoreCVESummary(b, domain.CVEManifest{Name: "two"}, domain.CVEManifest{Name: "two-runtime"}, true))
		for i, ctx := range []context.Context{a, b} {
			got, err := store.GetCVESummary(ctx)
			require.NoError(t, err)
			require.NotNil(t, got)
			require.True(t, ownsSummary(ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand), got))
			require.Equal(t, []string{"pod-a-b-c", stub.Name}[i], got.Name)
			refs := got.Spec.Vulnerabilities
			require.Equal(t, []string{"one", "two"}[i], refs.ImageVulnerabilitiesObj.Name)
			require.Equal(t, []string{"one-runtime", "two-runtime"}[i], refs.WorkloadVulnerabilitiesObj.Name)
		}

		// Deleting the first workload must not make the second migrate back.
		summaries := store.StorageClient.VulnerabilityManifestSummaries("n")
		require.NoError(t, summaries.Delete(a, "pod-a-b-c", metav1.DeleteOptions{}))
		require.NoError(t, store.StoreCVESummary(b, domain.CVEManifest{Name: "updated"}, domain.CVEManifest{}, false))
		all, err := summaries.List(b, metav1.ListOptions{})
		require.NoError(t, err)
		require.Len(t, all.Items, 1)
		require.Equal(t, stub.Name, all.Items[0].Name)
		require.Equal(t, "updated", all.Items[0].Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
	}
}

func TestConcurrentSummaryCollision(t *testing.T) {
	store := NewFakeAPIServerStorage("kubescape")
	contexts := collidingWorkloads(t)
	var wg sync.WaitGroup
	start := make(chan struct{})
	var errs [2]error
	for i, ctx := range contexts {
		wg.Go(func() {
			<-start
			errs[i] = store.StoreCVESummary(ctx, domain.CVEManifest{Name: []string{"one", "two"}[i]}, domain.CVEManifest{}, false)
		})
	}
	close(start)
	wg.Wait()
	for i, ctx := range contexts {
		require.NoError(t, errs[i])
		got, err := store.GetCVESummary(ctx)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, []string{"one", "two"}[i], got.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
	}
}

func TestSummaryCollisionOnUpdateRetry(t *testing.T) {
	client := newFakeStorageClientset()
	store := newFakeAPIServerStore("kubescape", client.SpdxV1beta1())
	contexts := collidingWorkloads(t)
	a, b := contexts[0], contexts[1]
	require.NoError(t, store.StoreCVESummary(a, domain.CVEManifest{Name: "original"}, domain.CVEManifest{}, false))
	other := NewFakeAPIServerStorage("kubescape")
	require.NoError(t, other.StoreCVESummary(b, domain.CVEManifest{Name: "other"}, domain.CVEManifest{}, false))
	replacement, err := other.GetCVESummary(b)
	require.NoError(t, err)
	require.NotNil(t, replacement)
	// The original owner disappears and another workload claims its name
	// between Get and Update. The retry must check the new owner.
	client.PrependReactor("update", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		gvr := action.GetResource()
		require.NoError(t, client.Tracker().Update(gvr, replacement.DeepCopy(), "n"))
		return true, nil, apierrors.NewConflict(gvr.GroupResource(), replacement.Name, nil)
	})
	require.NoError(t, store.StoreCVESummary(a, domain.CVEManifest{Name: "refreshed"}, domain.CVEManifest{}, false))
	for i, ctx := range contexts {
		got, err := store.GetCVESummary(ctx)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, []string{"refreshed", "other"}[i], got.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
	}
}
