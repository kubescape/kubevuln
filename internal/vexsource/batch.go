package vexsource

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/kubescape/kubevuln/internal/metrics"
	"github.com/kubescape/kubevuln/internal/vexbatch"
)

const defaultIngestConcurrency = 4

// SourceFailure records an ingestion or staging failure for one configured
// source. A failure does not discard documents successfully ingested from
// other sources in the same batch.
type SourceFailure struct {
	URL string
	Err error
}

// Batch contains the staged documents and any sources that could not be
// ingested. Call Cleanup when the documents are no longer needed.
type Batch struct {
	Documents []vexbatch.Document
	Failures  []SourceFailure
	cleanups  []func()
}

// Err returns the failures as one error suitable for logging or reporting.
// Successfully staged documents remain available even when Err is non-nil.
func (b Batch) Err() error {
	failures := make([]error, 0, len(b.Failures))
	for _, failure := range b.Failures {
		failures = append(failures, fmt.Errorf("VEX source %q: %w", failure.URL, failure.Err))
	}
	return errors.Join(failures...)
}

// Cleanup removes every staged document file. It is safe to call more than
// once and should be deferred immediately after a successful IngestBatch.
func (b *Batch) Cleanup() {
	if b == nil {
		return
	}
	for _, cleanup := range b.cleanups {
		cleanup()
	}
	b.cleanups = nil
}

type ingestResult struct {
	document vexbatch.Document
	cleanup  func()
	failure  *SourceFailure
	format   string
	ingested bool
}

// IngestBatch fetches, validates, and stages sources with bounded concurrency.
// Results are collected in configuration order, regardless of completion order.
// Unavailable or malformed sources are recorded in Failures while valid
// sources remain usable. Per-source metrics never include source URLs.
func (i Ingestor) IngestBatch(ctx context.Context, sources []Source) Batch {
	batch := Batch{
		Documents: make([]vexbatch.Document, 0, len(sources)),
		Failures:  make([]SourceFailure, 0),
		cleanups:  make([]func(), 0, len(sources)),
	}
	if len(sources) == 0 {
		return batch
	}

	workerCount := defaultIngestConcurrency
	if workerCount > len(sources) {
		workerCount = len(sources)
	}

	results := make([]ingestResult, len(sources))
	jobs := make(chan int)
	var workers sync.WaitGroup
	workers.Add(workerCount)

	for range workerCount {
		go func() {
			defer workers.Done()
			for index := range jobs {
				source := sources[index]
				result := ingestResult{format: string(source.Format)}
				document, err := i.Ingest(ctx, source)
				if err == nil {
					var staged vexbatch.Document
					var cleanup func()
					staged, cleanup, err = document.BatchDocument()
					if err == nil {
						result.document = staged
						result.cleanup = cleanup
						result.ingested = true
					} else {
						result.failure = &SourceFailure{URL: document.URL, Err: err}
					}
				} else {
					result.failure = &SourceFailure{URL: source.URL, Err: err}
				}
				results[index] = result
			}
		}()
	}

	next := 0
dispatch:
	for next < len(sources) {
		select {
		case jobs <- next:
			next++
		case <-ctx.Done():
			for remaining := next; remaining < len(sources); remaining++ {
				results[remaining] = ingestResult{
					format: string(sources[remaining].Format),
					failure: &SourceFailure{
						URL: sources[remaining].URL,
						Err: ctx.Err(),
					},
				}
			}
			break dispatch
		}
	}
	close(jobs)
	workers.Wait()

	for index := range results {
		result := results[index]
		if result.failure != nil {
			batch.Failures = append(batch.Failures, *result.failure)
		}
		if result.ingested {
			batch.Documents = append(batch.Documents, result.document)
			batch.cleanups = append(batch.cleanups, result.cleanup)
		}
		metrics.RecordExternalVEXSource(ctx, result.format, result.ingested)
	}

	return batch
}
