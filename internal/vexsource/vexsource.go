package vexsource

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/kubescape/kubevuln/internal/safefetch"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	"github.com/kubescape/kubevuln/internal/vexdoc"
	"github.com/kubescape/kubevuln/internal/vexvalidate"
	"github.com/openvex/go-vex/pkg/vex"
)

// Source describes an external VEX document source.
type Source struct {
	URL    string
	Format vexbatch.Format
}

// Document is a validated VEX document fetched from an external source.
type Document struct {
	URL    string
	Data   []byte
	Format vexbatch.Format
}

// BatchDocument stages the validated document for Grype and returns a cleanup
// function that removes the temporary file. OpenVEX remains the default for
// callers that constructed Source before format selection was introduced.
func (d Document) BatchDocument() (vexbatch.Document, func(), error) {
	format := d.Format
	if format == "" {
		format = vexbatch.FormatOpenVEX
	}

	path, cleanup, err := vexdoc.WriteToTempFile(d.Data)
	if err != nil {
		return vexbatch.Document{}, func() {}, err
	}

	if format == vexbatch.FormatOpenVEX {
		// Grype merges all OpenVEX files in one call, so one it cannot load fails the batch.
		if _, err := vex.MergeFiles([]string{path}); err != nil {
			cleanup()
			return vexbatch.Document{}, func() {}, fmt.Errorf("loading OpenVEX document: %w", err)
		}
	}

	return vexbatch.Document{Format: format, Path: path, Digest: fmt.Sprintf("%x", sha256.Sum256(d.Data))}, cleanup, nil
}

// Fetch retrieves and validates the VEX document from the source.
func (s Source) Fetch(ctx context.Context, fetcher *safefetch.Fetcher) (Document, error) {
	s.URL = strings.TrimSpace(s.URL)
	if s.URL == "" {
		return Document{}, fmt.Errorf("vexsource: URL is empty")
	}

	if fetcher == nil {
		return Document{}, fmt.Errorf("vexsource: fetcher is nil")
	}

	data, err := fetcher.Fetch(ctx, s.URL)
	if err != nil {
		return Document{}, fmt.Errorf("fetching VEX source: %w", err)
	}

	format := s.Format
	if format == "" {
		format = vexbatch.FormatOpenVEX
	}

	doc := Document{URL: s.URL, Data: data, Format: format}
	if err := doc.validate(); err != nil {
		return Document{}, err
	}
	return doc, nil
}

func (d Document) validate() error {
	switch d.Format {
	case vexbatch.FormatOpenVEX:
		if err := vexvalidate.Validate(d.Data); err != nil {
			return fmt.Errorf("validating OpenVEX source: %w", err)
		}
	case vexbatch.FormatCSAF:
		if err := vexvalidate.ValidateCSAF(d.Data); err != nil {
			return fmt.Errorf("validating CSAF source: %w", err)
		}
	default:
		return fmt.Errorf("vexsource: unsupported format %q", d.Format)
	}
	return nil
}
