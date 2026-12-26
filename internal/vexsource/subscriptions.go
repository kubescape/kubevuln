package vexsource

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubevuln/internal/safefetch"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

var sourceResource = schema.GroupVersionResource{Group: "kubescape.io", Version: "v1beta1", Resource: "vexsources"}

// Leave room for base64, metadata and the spec in a single API object.
const maxDocumentBytes = 512 << 10

// Subscriptions reads only the installation namespace. Image manifests are
// shared across workloads, so tenant namespaces cannot define image policy.
type Subscriptions struct {
	client    dynamic.Interface
	namespace string
	ingestor  Ingestor
}

func NewSubscriptions(client dynamic.Interface, namespace string) (*Subscriptions, error) {
	if client == nil || namespace == "" {
		return nil, fmt.Errorf("VEXSource requires storage and an installation namespace")
	}
	fetcher := safefetch.New()
	fetcher.MaxBytes = maxDocumentBytes
	return &Subscriptions{client: client, namespace: namespace, ingestor: Ingestor{Fetcher: fetcher}}, nil
}

// Run schedules refreshes by name. Re-read the resource before fetching and
// use its resourceVersion on UpdateStatus so an edit invalidates an in-flight fetch.
func (s *Subscriptions) Run(ctx context.Context) {
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	defer queue.ShutDown()
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(s.client, 0, s.namespace, nil)
	informer := factory.ForResource(sourceResource).Informer()
	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) { queue.Add(obj.(*unstructured.Unstructured).GetName()) },
		UpdateFunc: func(old, current any) {
			before, after := old.(*unstructured.Unstructured), current.(*unstructured.Unstructured)
			if before.GetGeneration() != after.GetGeneration() || before.GetUID() != after.GetUID() {
				queue.Add(after.GetName())
			}
		},
	})
	if err != nil {
		logger.L().Ctx(ctx).Error("registering VEXSource controller", helpers.Error(err))
		return
	}
	factory.Start(ctx.Done())
	stop := context.AfterFunc(ctx, queue.ShutDown)
	defer stop()
	for ctx.Err() == nil {
		key, shutdown := queue.Get()
		if shutdown {
			return
		}
		next, err := s.refresh(ctx, key, time.Now().UTC())
		if err != nil {
			logger.L().Ctx(ctx).Warning("reconciling VEXSource", helpers.String("name", key), helpers.Error(err))
			queue.AddRateLimited(key)
		} else {
			queue.Forget(key)
			if next > 0 {
				queue.AddAfter(key, next)
			}
		}
		queue.Done(key)
	}
}

func (s *Subscriptions) refresh(ctx context.Context, name string, now time.Time) (time.Duration, error) {
	sources := s.client.Resource(sourceResource).Namespace(s.namespace)
	obj, err := sources.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if obj.GetDeletionTimestamp() != nil {
		return 0, nil
	}

	interval, err := time.ParseDuration(field(obj, "spec", "refreshInterval"))
	if err != nil || interval < 5*time.Minute || interval > 24*time.Hour {
		return 0, fmt.Errorf("invalid VEXSource refresh interval")
	}
	observed, _, _ := unstructured.NestedInt64(obj.Object, "status", "observedGeneration")
	if last, err := time.Parse(time.RFC3339, field(obj, "status", "lastAttempt")); err == nil && observed == obj.GetGeneration() && !last.After(now) {
		if delay := last.Add(interval).Sub(now); delay > 0 {
			return delay, nil
		}
	}
	obj.Object["status"] = s.fetchStatus(ctx, obj, now, interval)
	_, err = sources.UpdateStatus(ctx, obj, metav1.UpdateOptions{})
	return interval, err
}

// Start with an empty snapshot. On failure, remove the previous content and
// expose a reason without copying a potentially sensitive URL or fetch error.
func (s *Subscriptions) fetchStatus(ctx context.Context, obj *unstructured.Unstructured, now time.Time, interval time.Duration) map[string]any {
	status := map[string]any{
		"observedGeneration": obj.GetGeneration(),
		"lastAttempt":        now.Format(time.RFC3339),
		"ready":              false,
		"reason":             "InvalidSource",
	}
	src := Source{URL: field(obj, "spec", "url"), Format: vexbatch.Format(field(obj, "spec", "format"))}
	u, err := url.Parse(src.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		(src.Format != vexbatch.FormatOpenVEX && src.Format != vexbatch.FormatCSAF) {
		return status
	}

	status["reason"] = "IngestionFailed"
	doc, err := s.ingestor.Ingest(ctx, src)
	if err != nil {
		return status
	}
	// Check that the Grype loader can consume the validated document.
	staged, cleanup, err := doc.BatchDocument()
	if err != nil {
		return status
	}
	cleanup()
	status["ready"] = true
	status["reason"] = "Validated"
	status["validUntil"] = now.Add(2 * interval).Format(time.RFC3339)
	status["digest"] = staged.Digest
	status["document"] = base64.StdEncoding.EncodeToString(doc.Data)
	return status
}

func field(obj *unstructured.Unstructured, parent, key string) string {
	value, _, _ := unstructured.NestedString(obj.Object, parent, key)
	return value
}

func matchesRepository(obj *unstructured.Unstructured, repo string) bool {
	patterns, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "imageMatch")
	for _, pattern := range patterns {
		if pattern == repo || (strings.HasSuffix(pattern, "/*") && strings.HasPrefix(repo, strings.TrimSuffix(pattern, "*"))) {
			return true
		}
	}
	return false
}

// Stage takes one consistent snapshot for the full and filtered SBOMs.
// Read the API directly so a rescan dispatched by another process cannot
// race a lagging local watch. An edit immediately invalidates the old generation.
func (s *Subscriptions) Stage(ctx context.Context, image string, batch *Batch) error {
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return fmt.Errorf("cannot scope VEX sources to image: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	list, err := s.client.Resource(sourceResource).Namespace(s.namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	slices.SortFunc(list.Items, func(a, b unstructured.Unstructured) int { return strings.Compare(a.GetName(), b.GetName()) })
	now := time.Now()
	seen := map[string]bool{}
	for i := range list.Items {
		obj := &list.Items[i]
		observed, _, _ := unstructured.NestedInt64(obj.Object, "status", "observedGeneration")
		ready, _, _ := unstructured.NestedBool(obj.Object, "status", "ready")
		until, err := time.Parse(time.RFC3339, field(obj, "status", "validUntil"))
		if obj.GetDeletionTimestamp() != nil || !ready || observed <= 0 || observed != obj.GetGeneration() || err != nil || !now.Before(until) || !matchesRepository(obj, named.Name()) {
			continue
		}
		format := vexbatch.Format(field(obj, "spec", "format"))
		data, err := base64.StdEncoding.DecodeString(field(obj, "status", "document"))
		digest := field(obj, "status", "digest")
		if err != nil || len(data) > maxDocumentBytes || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
			continue
		}
		if seen[digest] {
			continue
		}
		doc := Document{Data: data, Format: format}
		if err := doc.validate(); err != nil {
			continue
		}
		staged, cleanup, err := doc.BatchDocument()
		if err != nil {
			batch.Failures = append(batch.Failures, SourceFailure{URL: obj.GetName(), Err: err})
			continue
		}
		seen[digest] = true
		staged.SourceName = obj.GetName()
		staged.SourceNamespace = s.namespace
		batch.Documents = append(batch.Documents, staged)
		batch.cleanups = append(batch.cleanups, cleanup)
	}
	return nil
}
