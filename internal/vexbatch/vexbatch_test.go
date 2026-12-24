package vexbatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vex"
	"github.com/anchore/grype/grype/vex/status"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/source"
	"github.com/kubescape/kubevuln/internal/vexvalidate"
	"github.com/stretchr/testify/require"
)

const testPURL = "pkg:apk/alpine/libcrypto3@3.0.8-r3"

func TestApply_MixedFormats(t *testing.T) {
	openvexPath := "testdata/openvex.json"
	csafPath := "testdata/csaf.json"

	pkgContext := &pkg.Context{
		Source: &source.Description{
			Name:    "alpine",
			Version: "3.17",
			Metadata: source.ImageMetadata{
				RepoDigests: []string{
					"alpine@sha256:124c7d2707904eea7431fffe91522a01e5a861a624ee31d03372cc1d138a3126",
				},
			},
		},
	}

	libCryptoPackage := pkg.Package{
		ID:      "cc8f90662d91481d",
		Name:    "libcrypto3",
		Version: "3.0.8-r3",
		Type:    "apk",
		PURL:    testPURL,
		Upstreams: []pkg.UpstreamPackage{
			{Name: "openssl"},
		},
	}

	newMatches := func() match.Matches {
		return match.NewMatches(
			match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{
						ID:        "CVE-2023-1255",
						Namespace: "alpine:distro:alpine:3.17",
					},
				},
				Package: libCryptoPackage,
			},
			match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{
						ID:        "CVE-2023-3817",
						Namespace: "alpine:distro:alpine:3.17",
					},
				},
				Package: libCryptoPackage,
			},
			// This finding has no corresponding statement in either VEX
			// document and must remain in the scan results.
			match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{
						ID:        "CVE-2099-9999",
						Namespace: "alpine:distro:alpine:3.17",
					},
				},
				Package: libCryptoPackage,
			},
		)
	}

	ignoreRules := []match.IgnoreRule{
		{
			VexStatus: string(status.Fixed),
		},
		{
			VexStatus:        string(status.NotAffected),
			VexJustification: "vulnerable_code_not_present",
		},
	}

	t.Run("old single processor", func(t *testing.T) {
		matches := newMatches()

		processor, err := vex.NewProcessor(vex.ProcessorOptions{
			Documents:   []string{openvexPath, csafPath},
			IgnoreRules: ignoreRules,
		})
		require.NoError(t, err)

		remaining, ignored, err := processor.ApplyVEX(
			pkgContext,
			&matches,
			nil,
		)
		require.NoError(t, err)

		// A single Grype processor selects its parser from the first
		// document, so the CSAF document is not applied when OpenVEX
		// is first in the mixed batch.
		require.Len(t, remaining.GetByPkgID(libCryptoPackage.ID), 2)
		require.Len(t, ignored, 1)
		require.Equal(
			t,
			"CVE-2023-1255",
			ignored[0].Match.Vulnerability.Reference.ID,
		)
	})

	t.Run("grouped processors", func(t *testing.T) {
		matches := newMatches()

		remaining, ignored, err := Apply(
			[]Document{
				{
					Format: FormatOpenVEX,
					Path:   openvexPath,
				},
				{
					Format: FormatCSAF,
					Path:   csafPath,
				},
			},
			pkgContext,
			&matches,
			nil,
			ignoreRules,
		)
		require.NoError(t, err)

		require.Len(t, remaining.GetByPkgID(libCryptoPackage.ID), 1)
		require.Equal(t, "CVE-2099-9999", remaining.GetByPkgID(libCryptoPackage.ID)[0].Vulnerability.Reference.ID)
		require.Len(t, ignored, 2)

		ignoredIDs := make(map[string]struct{}, len(ignored))
		for _, m := range ignored {
			ignoredIDs[m.Match.Vulnerability.Reference.ID] = struct{}{}
		}

		require.Contains(t, ignoredIDs, "CVE-2023-1255")
		require.Contains(t, ignoredIDs, "CVE-2023-3817")
	})

	t.Run("uppercase and mixed-case formats", func(t *testing.T) {
		matches := newMatches()

		remaining, ignored, err := Apply(
			[]Document{
				{
					Format: "OpenVEX",
					Path:   openvexPath,
				},
				{
					Format: "CSAF",
					Path:   csafPath,
				},
			},
			pkgContext,
			&matches,
			nil,
			ignoreRules,
		)
		require.NoError(t, err)

		require.Len(t, remaining.GetByPkgID(libCryptoPackage.ID), 1)
		require.Equal(t, "CVE-2099-9999", remaining.GetByPkgID(libCryptoPackage.ID)[0].Vulnerability.Reference.ID)
		require.Len(t, ignored, 2)
	})

	t.Run("formats with surrounding whitespace", func(t *testing.T) {
		matches := newMatches()

		remaining, ignored, err := Apply(
			[]Document{
				{
					Format: "  openvex  ",
					Path:   openvexPath,
				},
				{
					Format: "\tcsaf \n",
					Path:   csafPath,
				},
			},
			pkgContext,
			&matches,
			nil,
			ignoreRules,
		)
		require.NoError(t, err)

		require.Len(t, remaining.GetByPkgID(libCryptoPackage.ID), 1)
		require.Equal(t, "CVE-2099-9999", remaining.GetByPkgID(libCryptoPackage.ID)[0].Vulnerability.Reference.ID)
		require.Len(t, ignored, 2)
	})
}

// product_status, and product_ids on a threat, are optional in CSAF. Grype v0.121.0 panics
// without them.
func TestApply_CSAFWithoutOptionalFields(t *testing.T) {
	for name, vulnerabilityFields := range map[string]map[string]any{
		"no product_status": {},
		"impact threat without product_ids": {
			"product_status": map[string]any{"known_not_affected": []string{"LIBCRYPTO3-3.0.8-r3"}},
			"threats":        []any{map[string]any{"category": "impact", "details": "not reachable"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile("testdata/csaf.json")
			require.NoError(t, err)
			var advisory map[string]any
			require.NoError(t, json.Unmarshal(data, &advisory))
			vulnerabilityFields["cve"] = "CVE-2023-3817"
			advisory["vulnerabilities"] = []any{vulnerabilityFields}
			data, err = json.Marshal(advisory)
			require.NoError(t, err)
			require.NoError(t, vexvalidate.ValidateCSAF(data), "the advisory passes ingestion")
			path := filepath.Join(t.TempDir(), "csaf.json")
			require.NoError(t, os.WriteFile(path, data, 0o600))

			matches := match.NewMatches(match.Match{
				Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "CVE-2023-3817"}},
				Package:       pkg.Package{ID: "libcrypto3", PURL: testPURL},
			})
			_, _, err = Apply([]Document{{Format: FormatCSAF, Path: path}}, &pkg.Context{}, &matches, nil, nil)
			require.ErrorContains(t, err, "panicked")
		})
	}
}

func TestNormalizeDocuments_DeduplicatesAndNormalizesFormats(t *testing.T) {
	groups, order, err := normalizeDocuments([]Document{
		{Format: " OpenVEX ", Path: "openvex.json"},
		{Format: FormatOpenVEX, Path: "openvex.json"},
		{Format: "\tCSAF\n", Path: "advisory.json"},
		{Format: FormatCSAF, Path: "openvex.json"},
	})
	require.NoError(t, err)
	require.Equal(t, []Format{FormatOpenVEX, FormatCSAF}, order)
	require.Len(t, groups[FormatOpenVEX], 1)
	require.Equal(t, "openvex.json", groups[FormatOpenVEX][0].Path)
	require.Len(t, groups[FormatCSAF], 2)
	require.Equal(t, "advisory.json", groups[FormatCSAF][0].Path)
	require.Equal(t, "openvex.json", groups[FormatCSAF][1].Path)
}

func TestNormalizeDocuments_EmptyPath(t *testing.T) {
	_, _, err := normalizeDocuments([]Document{
		{Format: FormatOpenVEX, Path: " \t "},
	})
	require.EqualError(t, err, "VEX document 0 has an empty path")
}

func TestNormalizeDocuments_UnsupportedFormat(t *testing.T) {
	_, _, err := normalizeDocuments([]Document{
		{Format: "cyclonedx", Path: "vex.json"},
	})
	require.EqualError(t, err, "unsupported VEX format \"cyclonedx\"")
}
