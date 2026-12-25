package vexsource

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/kubevuln/internal/metrics"
	"github.com/kubescape/kubevuln/internal/safefetch"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	"github.com/stretchr/testify/require"
)

func TestIngestorIngestBatchKeepsSuccessfulSources(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/valid", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validOpenVEX))
	})
	mux.HandleFunc("/invalid", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	ingestor := Ingestor{
		Fetcher: &safefetch.Fetcher{
			Client:   server.Client(),
			MaxBytes: 1 << 20,
		},
	}

	batch := ingestor.IngestBatch(context.Background(), []Source{
		{URL: server.URL + "/valid"},
		{URL: server.URL + "/invalid"},
	})

	require.Len(t, batch.Documents, 1)
	require.Len(t, batch.Failures, 1)
	require.Equal(t, server.URL+"/invalid", batch.Failures[0].URL)
	require.ErrorContains(t, batch.Err(), server.URL+"/invalid")

	stagedPath := batch.Documents[0].Path
	_, err := os.Stat(stagedPath)
	require.NoError(t, err)

	batch.Cleanup()
	_, err = os.Stat(stagedPath)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Cleanup is intentionally idempotent for deferred and error paths.
	batch.Cleanup()
}

// Every document here passes vexvalidate, but Grype's OpenVEX loader accepts only the first.
func TestIngestorIngestBatchRejectsUnloadableOpenVEX(t *testing.T) {
	documents := map[string]string{
		"/valid":               validOpenVEX,
		"/no-timestamp":        strings.Replace(validOpenVEX, `"timestamp": "2026-01-01T00:00:00Z",`, "", 1),
		"/unversioned-context": strings.Replace(validOpenVEX, "/ns/v0.2.0", "/ns", 1),
		"/unknown-version":     strings.Replace(validOpenVEX, "/ns/v0.2.0", "/ns/v0.2.1", 1),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(documents[r.URL.Path]))
	}))
	defer server.Close()

	ingestor := Ingestor{Fetcher: &safefetch.Fetcher{Client: server.Client(), MaxBytes: 1 << 20}}
	batch := ingestor.IngestBatch(context.Background(), []Source{
		{URL: server.URL + "/valid"},
		{URL: server.URL + "/no-timestamp"},
		{URL: server.URL + "/unversioned-context"},
		{URL: server.URL + "/unknown-version"},
	})
	defer batch.Cleanup()

	require.Len(t, batch.Documents, 1)
	require.Len(t, batch.Failures, 3)
	require.Equal(t, server.URL+"/no-timestamp", batch.Failures[0].URL)
	require.Equal(t, server.URL+"/unversioned-context", batch.Failures[1].URL)
	require.Equal(t, server.URL+"/unknown-version", batch.Failures[2].URL)
}

func TestIngestorIngestBatchEmptySources(t *testing.T) {
	batch := (Ingestor{}).IngestBatch(context.Background(), nil)

	require.Empty(t, batch.Documents)
	require.Empty(t, batch.Failures)
	require.NoError(t, batch.Err())
	batch.Cleanup()
}

// TestIngestorIngestBatchRecordsSourceOutcomes checks every source is counted once, under
// its own format, whether it fails to fetch, fails validation or is staged.
func TestIngestorIngestBatchRecordsSourceOutcomes(t *testing.T) {
	m, err := metrics.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })

	mux := http.NewServeMux()
	mux.HandleFunc("/openvex", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validOpenVEX))
	})
	mux.HandleFunc("/unavailable", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	ingestor := Ingestor{
		Fetcher: &safefetch.Fetcher{
			Client:   server.Client(),
			MaxBytes: 1 << 20,
		},
	}

	batch := ingestor.IngestBatch(context.Background(), []Source{
		{URL: server.URL + "/openvex"},
		{URL: server.URL + "/unavailable", Format: vexbatch.FormatOpenVEX},
		// An OpenVEX body declared as CSAF fails validation, not the fetch.
		{URL: server.URL + "/openvex", Format: vexbatch.FormatCSAF},
	})
	defer batch.Cleanup()
	require.Len(t, batch.Documents, 1)
	require.Len(t, batch.Failures, 2)
	require.Equal(t, server.URL+"/unavailable", batch.Failures[0].URL)
	require.Equal(t, server.URL+"/openvex", batch.Failures[1].URL)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, req)
	body := w.Body.String()
	require.Contains(t, body, `kubevuln_external_vex_sources_total{format="openvex",result="ingested"} 1`)
	require.Contains(t, body, `kubevuln_external_vex_sources_total{format="openvex",result="failed"} 1`)
	require.Contains(t, body, `kubevuln_external_vex_sources_total{format="csaf",result="failed"} 1`)
	require.NotContains(t, body, server.URL, "source URLs must not become metric labels")
}


func TestIngestorIngestBatchBoundsConcurrencyAndPreservesOrder(t *testing.T) {
	const sourceCount = defaultIngestConcurrency * 3

	initialStarted := make(chan struct{}, sourceCount)
	initialRelease := make(chan struct{})
	firstRelease := make(chan struct{})
	otherFinished := make(chan struct{}, sourceCount-1)

	var active atomic.Int32
	var maximum atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		defer active.Add(-1)

		for {
			old := maximum.Load()
			if current <= old || maximum.CompareAndSwap(old, current) {
				break
			}
		}

		initialStarted <- struct{}{}
		<-initialRelease

		if r.URL.Path == "/doc-0" {
			<-firstRelease
		}

		index := strings.TrimPrefix(r.URL.Path, "/doc-")
		document := strings.Replace(
			validOpenVEX,
			"https://example.com/vex-1",
			"https://example.com/vex-"+index,
			1,
		)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(document))

		if r.URL.Path != "/doc-0" {
			otherFinished <- struct{}{}
		}
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	sources := make([]Source, sourceCount)
	for index := range sources {
		sources[index] = Source{URL: fmt.Sprintf("%s/doc-%d", server.URL, index)}
	}

	ingestor := Ingestor{Fetcher: &safefetch.Fetcher{Client: server.Client(), MaxBytes: 1 << 20}}
	batchResult := make(chan Batch, 1)
	go func() {
		batchResult <- ingestor.IngestBatch(context.Background(), sources)
	}()

	// Hold the first four requests until all workers are active. This proves
	// the concurrency ceiling without relying on scheduler timing or sleeps.
	for index := 0; index < defaultIngestConcurrency; index++ {
		select {
		case <-initialStarted:
		case <-time.After(5 * time.Second):
			close(initialRelease)
			close(firstRelease)
			t.Fatal("timed out waiting for all ingestion workers to start")
		}
	}
	close(initialRelease)

	// Keep source zero blocked until every later source has completed. The
	// resulting completion order is therefore different from input order.
	for index := 1; index < sourceCount; index++ {
		select {
		case <-otherFinished:
		case <-time.After(5 * time.Second):
			close(firstRelease)
			t.Fatal("timed out waiting for later sources to finish")
		}
	}
	close(firstRelease)

	var batch Batch
	select {
	case batch = <-batchResult:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for batch ingestion")
	}
	defer batch.Cleanup()

	require.Len(t, batch.Documents, sourceCount)
	require.Empty(t, batch.Failures)
	require.Equal(t, int32(defaultIngestConcurrency), maximum.Load())

	for index, document := range batch.Documents {
		data, err := os.ReadFile(document.Path)
		require.NoError(t, err)
		require.Contains(t, string(data), fmt.Sprintf("https://example.com/vex-%d", index))
	}
}

func TestIngestorIngestBatchCancellationMarksUndispatchedSources(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	batch := (Ingestor{}).IngestBatch(ctx, []Source{
		{URL: "https://example.com/one"},
		{URL: "https://example.com/two"},
	})
	require.Empty(t, batch.Documents)
	require.Len(t, batch.Failures, 2)
	for _, failure := range batch.Failures {
		require.ErrorIs(t, failure.Err, context.Canceled)
	}
	batch.Cleanup()
}

// BenchmarkIngestBatchSequentialVsConcurrent compares the former sequential
// ingestion behavior with the bounded worker-pool implementation using the
// same delayed HTTP sources. Run with -benchtime=1x for a direct before/after
// wall-clock comparison without benchmark auto-calibration changing the input.
func BenchmarkIngestBatchSequentialVsConcurrent(b *testing.B) {
	const (
		sourceCount   = 8
		responseDelay = 20 * time.Millisecond
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(responseDelay)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validOpenVEX))
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	sources := make([]Source, sourceCount)
	for index := range sources {
		sources[index] = Source{URL: fmt.Sprintf("%s/source-%d", server.URL, index)}
	}
	ingestor := Ingestor{Fetcher: &safefetch.Fetcher{Client: server.Client(), MaxBytes: 1 << 20}}

	b.Run("before_sequential", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for index := 0; index < b.N; index++ {
			batch := ingestBatchSequential(context.Background(), ingestor, sources)
			batch.Cleanup()
		}
	})

	b.Run("after_bounded_parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for index := 0; index < b.N; index++ {
			batch := ingestor.IngestBatch(context.Background(), sources)
			batch.Cleanup()
		}
	})
}

// ingestBatchSequential mirrors the pre-worker-pool IngestBatch loop and is
// kept only as the benchmark's baseline implementation.
func ingestBatchSequential(ctx context.Context, ingestor Ingestor, sources []Source) Batch {
	batch := Batch{
		Documents: make([]vexbatch.Document, 0, len(sources)),
		Failures:  make([]SourceFailure, 0),
		cleanups:  make([]func(), 0, len(sources)),
	}

	for _, source := range sources {
		document, err := ingestor.Ingest(ctx, source)
		if err != nil {
			batch.Failures = append(batch.Failures, SourceFailure{URL: source.URL, Err: err})
			continue
		}

		staged, cleanup, err := document.BatchDocument()
		if err != nil {
			batch.Failures = append(batch.Failures, SourceFailure{URL: document.URL, Err: err})
			continue
		}

		batch.Documents = append(batch.Documents, staged)
		batch.cleanups = append(batch.cleanups, cleanup)
	}

	return batch
}
