package vexsource

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
)

func subscription(name, namespace, url string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"kind": "VEXSource", "apiVersion": "kubescape.io/v1beta1",
		"metadata": map[string]any{"name": name, "namespace": namespace, "generation": int64(1)},
		"spec":     map[string]any{"url": url, "format": "openvex", "imageMatch": []any{"registry.example.com/team/*", "docker.io/library/alpine"}, "refreshInterval": "5m"},
	}}
}

func TestSubscriptionRefreshAndScope(t *testing.T) {
	ctx := context.Background()
	var requests atomic.Int32
	var broken atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		if broken.Load() {
			_, _ = w.Write([]byte("{}"))
			return
		}
		_, _ = w.Write([]byte(validOpenVEX))
	}))
	defer server.Close()
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sourceResource: "VEXSourceList"},
		subscription("vendor", "scanner", server.URL), subscription("other", "tenant", server.URL))
	_, err := NewSubscriptions(client, "")
	require.Error(t, err)
	s, err := NewSubscriptions(client, "scanner")
	require.NoError(t, err)
	s.ingestor.Fetcher.Client = server.Client()
	now := time.Now().UTC().Truncate(time.Second)
	delay, err := s.refresh(ctx, "vendor", now)
	require.NoError(t, err)
	require.Equal(t, 5*time.Minute, delay)
	delay, err = s.refresh(ctx, "vendor", now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, 4*time.Minute, delay)
	require.EqualValues(t, 1, requests.Load())

	resources := client.Resource(sourceResource).Namespace("scanner")
	get := func() *unstructured.Unstructured {
		obj, err := resources.Get(ctx, "vendor", metav1.GetOptions{})
		require.NoError(t, err)
		return obj
	}
	obj := get()
	require.Equal(t, "Validated", field(obj, "status", "reason"))
	require.NotContains(t, field(obj, "status", "document"), server.URL)
	check := func(image string, want int) {
		t.Helper()
		batch := Batch{}
		defer batch.Cleanup()
		require.NoError(t, s.Stage(ctx, image, &batch))
		require.Len(t, batch.Documents, want)
		if want > 0 {
			doc := batch.Documents[0]
			require.Equal(t, "scanner", doc.SourceNamespace)
			require.Equal(t, "vendor", doc.SourceName)
			raw, err := os.ReadFile(doc.Path)
			require.NoError(t, err)
			require.Equal(t, validOpenVEX, string(raw))
			batch.Cleanup()
			_, err = os.Stat(doc.Path)
			require.ErrorIs(t, err, os.ErrNotExist)
		}
	}
	const image = "registry.example.com/team/nested/app:v1"
	check(image, 1)
	check("alpine:latest", 1)
	check("docker.io/library/alpine-other:latest", 0)
	check("registry.example.com/team-other/app:v1", 0)
	check("other.example.com/team/app:v1", 0)
	require.EqualValues(t, 1, requests.Load(), "scanning must not fetch a subscribed URL")

	duplicate := obj.DeepCopy()
	duplicate.SetName("zduplicate")
	_, err = resources.Create(ctx, duplicate, metav1.CreateOptions{})
	require.NoError(t, err)
	check(image, 1)
	require.NoError(t, resources.Delete(ctx, "zduplicate", metav1.DeleteOptions{}))

	for key, value := range map[string]string{"digest": strings.Repeat("0", 64), "validUntil": now.Add(-time.Minute).Format(time.RFC3339), "document": "invalid"} {
		invalid := obj.DeepCopy()
		require.NoError(t, unstructured.SetNestedField(invalid.Object, value, "status", key))
		_, err = resources.UpdateStatus(ctx, invalid, metav1.UpdateOptions{})
		require.NoError(t, err)
		check(image, 0)
	}
	obj.SetGeneration(2)
	_, err = resources.Update(ctx, obj, metav1.UpdateOptions{})
	require.NoError(t, err)
	check(image, 0)
	_, err = s.refresh(ctx, "vendor", now.Add(time.Minute))
	require.NoError(t, err)
	check(image, 1)
	broken.Store(true)
	_, err = s.refresh(ctx, "vendor", now.Add(6*time.Minute))
	require.NoError(t, err)
	require.EqualValues(t, 3, requests.Load())
	check(image, 0)
	require.Equal(t, "IngestionFailed", field(get(), "status", "reason"))
	require.Empty(t, field(get(), "status", "document"))
	require.NoError(t, resources.Delete(ctx, "vendor", metav1.DeleteOptions{}))
	delay, err = s.refresh(ctx, "vendor", now)
	require.NoError(t, err)
	require.Zero(t, delay)
}

func TestSubscriptionController(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(validOpenVEX))
	}))
	defer server.Close()
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sourceResource: "VEXSourceList"},
		subscription("vendor", "scanner", server.URL), subscription("tenant", "other", server.URL))
	s, err := NewSubscriptions(client, "scanner")
	require.NoError(t, err)
	s.ingestor.Fetcher.Client = server.Client()
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	resources := client.Resource(sourceResource).Namespace("scanner")
	waitFor := func(generation int64) {
		t.Helper()
		require.Eventually(t, func() bool {
			obj, err := resources.Get(ctx, "vendor", metav1.GetOptions{})
			if err != nil {
				return false
			}
			observed, _, _ := unstructured.NestedInt64(obj.Object, "status", "observedGeneration")
			return observed == generation
		}, 5*time.Second, 10*time.Millisecond)
	}
	waitFor(1)
	obj, err := resources.Get(ctx, "vendor", metav1.GetOptions{})
	require.NoError(t, err)
	obj.SetGeneration(2)
	_, err = resources.Update(ctx, obj, metav1.UpdateOptions{})
	require.NoError(t, err)
	waitFor(2)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("controller did not stop")
	}
	require.EqualValues(t, 2, requests.Load())
}
