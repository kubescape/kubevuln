package vexsource

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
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

	ingestor := Ingestor{Fetcher: &safefetch.Fetcher{Client: server.Client(), MaxBytes: 1 << 20}}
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
	batch.Cleanup()
}

func TestIngestorIngestBatchEmptySources(t *testing.T) {
	batch := (Ingestor{}).IngestBatch(context.Background(), nil)
	require.Empty(t, batch.Documents)
	require.Empty(t, batch.Failures)
	require.NoError(t, batch.Err())
	batch.Cleanup()
}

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

	ingestor := Ingestor{Fetcher: &safefetch.Fetcher{Client: server.Client(), MaxBytes: 1 << 20}}
	batch := ingestor.IngestBatch(context.Background(), []Source{
		{URL: server.URL + "/openvex"},
		{URL: server.URL + "/unavailable", Format: vexbatch.FormatOpenVEX},
		{URL: server.URL + "/openvex", Format: vexbatch.FormatCSAF},
	})
	defer batch.Cleanup()
	require.Len(t, batch.Documents, 1)
	require.Len(t, batch.Failures, 2)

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
	var active atomic.Int32
	var maximum atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		current := active.Add(1)
		for {
			old := maximum.Load()
			if current <= old || maximum.CompareAndSwap(old, current) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
		active.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validOpenVEX))
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	sources := make([]Source, defaultIngestConcurrency*3)
	for index := range sources {
		sources[index] = Source{URL: server.URL + "/doc-" + string(rune('a'+index))}
	}
	batch := (Ingestor{Fetcher: &safefetch.Fetcher{Client: server.Client(), MaxBytes: 1 << 20}}).IngestBatch(context.Background(), sources)
	defer batch.Cleanup()

	require.Len(t, batch.Documents, len(sources))
	require.Empty(t, batch.Failures)
	require.Equal(t, int32(defaultIngestConcurrency), maximum.Load())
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
