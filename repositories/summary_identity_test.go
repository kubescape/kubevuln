package repositories

import (
	"context"
	"sync"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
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
		require.Equal(t, "pod-a-b-c", legacySummaryName(workload))
	}
	return contexts
}

// seedLegacySummary simulates a report stored before the upgrade.
func seedLegacySummary(t *testing.T, store *APIServerStore, ctx context.Context) {
	t.Helper()
	workload := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	_, err := store.StorageClient.VulnerabilityManifestSummaries("n").Create(ctx, &v1beta1.VulnerabilityManifestSummary{
		ObjectMeta: metav1.ObjectMeta{Name: legacySummaryName(workload), Namespace: "n", Annotations: map[string]string{
			helpersv1.WlidMetadataKey:          workload.Wlid,
			helpersv1.ContainerNameMetadataKey: workload.ContainerName,
		}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
}

func TestSummaryCollisionRoundTrip(t *testing.T) {
	for _, first := range []int{0, 1} {
		store := NewFakeAPIServerStorage("kubescape")
		contexts := collidingWorkloads(t)
		a, b := contexts[first], contexts[1-first]
		seedLegacySummary(t, store, a)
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
			// An incomplete exception lookup must preserve both the legacy and alternate reports.
			err := store.StoreCVESummary(ctx, domain.CVEManifest{Name: "partial", CreateOnly: true}, domain.CVEManifest{}, false)
			require.ErrorIs(t, err, domain.ErrExceptionsDegraded)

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

func TestSummaryCollisionLegacyStub(t *testing.T) {
	client := newFakeStorageClientset()
	store := newFakeAPIServerStore("kubescape", client.SpdxV1beta1())
	ctx := collidingWorkloads(t)[0]
	seedLegacySummary(t, store, ctx)
	require.NoError(t, store.StoreCVESummaryStub(ctx, helpersv1.UnsupportedSchema))
	stub, err := store.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, stub)
	require.Equal(t, "pod-a-b-c", stub.Name)
	require.Equal(t, helpersv1.UnsupportedSchema, stub.Annotations[helpersv1.StatusMetadataKey])

	// A failed alternate lookup is not proof that the stub is the only copy.
	alternate, err := GetCVESummaryK8sResourceName(ctx)
	require.NoError(t, err)
	unavailable := apierrors.NewServiceUnavailable("temporary read failure")
	client.PrependReactor("get", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.(k8stesting.GetAction).GetName() == alternate {
			return true, nil, unavailable
		}
		return false, nil, nil
	})
	_, err = store.GetCVESummary(ctx)
	require.ErrorIs(t, err, unavailable)
	err = store.StoreCVESummary(ctx, domain.CVEManifest{Name: "image"}, domain.CVEManifest{}, false)
	require.ErrorIs(t, err, unavailable)
}

func TestSummaryCollisionOlderScanAfterLegacyStub(t *testing.T) {
	store := NewFakeAPIServerStorage("kubescape")
	ctx := collidingWorkloads(t)[0]
	seedLegacySummary(t, store, ctx)
	newer := context.WithValue(ctx, domain.TimestampKey{}, int64(2))
	require.NoError(t, store.StoreCVESummaryStub(newer, helpersv1.UnsupportedSchema))
	before, err := store.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, before)

	require.NoError(t, store.StoreCVESummary(ctx, domain.CVEManifest{Name: "delayed"}, domain.CVEManifest{}, false))
	after, err := store.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, after)
	require.Equal(t, before.Name, after.Name)
	require.Equal(t, before, after)

	latest := context.WithValue(ctx, domain.TimestampKey{}, int64(3))
	require.NoError(t, store.StoreCVESummary(latest, domain.CVEManifest{Name: "latest"}, domain.CVEManifest{}, false))
	got, err := store.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.NotEqual(t, before.Name, got.Name)
	require.Equal(t, "latest", got.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
}

func TestSummaryCollisionAlternateDeletedDuringWrite(t *testing.T) {
	client := newFakeStorageClientset()
	store := newFakeAPIServerStore("kubescape", client.SpdxV1beta1())
	ctx := collidingWorkloads(t)[0]
	require.NoError(t, store.StoreCVESummary(ctx, domain.CVEManifest{Name: "original"}, domain.CVEManifest{Name: "runtime"}, true))
	alternate, err := GetCVESummaryK8sResourceName(ctx)
	require.NoError(t, err)
	seedLegacySummary(t, store, ctx)
	require.NoError(t, store.StoreCVESummaryStub(ctx, helpersv1.UnsupportedSchema))

	// Pause the newer scan's Create after key selection. Delete its target
	// and complete the older scan before allowing the newer one to resume.
	// The two clients share storage, but each has its own reactor lock.
	peer := newFakeStorageClientset()
	peer.PrependReactor("*", "*", k8stesting.ObjectReaction(client.Tracker()))
	older := newFakeAPIServerStore("kubescape", peer.SpdxV1beta1())
	interleaved := false
	client.PrependReactor("create", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		require.NoError(t, client.Tracker().Delete(action.GetResource(), "n", alternate))
		earlier := context.WithValue(ctx, domain.TimestampKey{}, int64(2))
		require.NoError(t, older.StoreCVESummary(earlier, domain.CVEManifest{Name: "older"}, domain.CVEManifest{}, false))
		interleaved = true
		return false, nil, nil
	})
	later := context.WithValue(ctx, domain.TimestampKey{}, int64(3))
	require.NoError(t, store.StoreCVESummary(later, domain.CVEManifest{Name: "newer"}, domain.CVEManifest{Name: "new-runtime"}, true))
	require.True(t, interleaved)
	got, err := store.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "newer", got.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
	require.Equal(t, "new-runtime", got.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name)
	require.Equal(t, alternate, got.Name)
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
	seedLegacySummary(t, store, a)
	require.NoError(t, store.StoreCVESummary(a, domain.CVEManifest{Name: "original"}, domain.CVEManifest{}, false))
	other := NewFakeAPIServerStorage("kubescape")
	seedLegacySummary(t, other, b)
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

func TestSummaryCollisionDuringOwnerDeletion(t *testing.T) {
	client := newFakeStorageClientset()
	store := newFakeAPIServerStore("kubescape", client.SpdxV1beta1())
	contexts := collidingWorkloads(t)
	a, b := contexts[0], contexts[1]
	seedLegacySummary(t, store, a)
	// A second scan of B stores its result while A still owns the legacy
	// key. Then A is removed, just before the newer scan of B creates.
	other := NewFakeAPIServerStorage("kubescape")
	seedLegacySummary(t, other, a)
	require.NoError(t, other.StoreCVESummary(b, domain.CVEManifest{Name: "older"}, domain.CVEManifest{}, false))
	older, err := other.GetCVESummary(b)
	require.NoError(t, err)
	require.NotNil(t, older)
	interleaved := false
	client.PrependReactor("create", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if !interleaved {
			interleaved = true
			require.NoError(t, client.Tracker().Create(action.GetResource(), older, "n"))
			require.NoError(t, client.Tracker().Delete(action.GetResource(), "n", "pod-a-b-c"))
		}
		return false, nil, nil
	})
	newer := context.WithValue(b, domain.TimestampKey{}, int64(3))
	require.NoError(t, store.StoreCVESummary(newer, domain.CVEManifest{Name: "newer"}, domain.CVEManifest{}, false))
	require.True(t, interleaved)
	got, err := store.GetCVESummary(b)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "newer", got.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
	all, err := store.StorageClient.VulnerabilityManifestSummaries("n").List(b, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, all.Items, 1)
	require.Equal(t, older.Name, got.Name)
}

func TestSummaryCollisionLegacyDeletedDuringUpdate(t *testing.T) {
	client := newFakeStorageClientset()
	store := newFakeAPIServerStore("kubescape", client.SpdxV1beta1())
	a := collidingWorkloads(t)[0]
	seedLegacySummary(t, store, a)
	client.PrependReactor("update", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		gvr := action.GetResource()
		require.NoError(t, client.Tracker().Delete(gvr, "n", "pod-a-b-c"))
		return true, nil, apierrors.NewNotFound(gvr.GroupResource(), "pod-a-b-c")
	})
	require.NoError(t, store.StoreCVESummaryStub(a, helpersv1.UnsupportedSchema))
	got, err := store.GetCVESummary(a)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "pod.a-b-c-06ef3daf27e40e64", got.Name)
	require.Equal(t, helpersv1.UnsupportedSchema, got.Annotations[helpersv1.StatusMetadataKey])
}
