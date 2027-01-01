package v1

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	kernelTestImageDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	kernelTestNamespace   = "debian:distro:debian:12"
	// kernelCVE is filed against the kernel source package, so every package built from
	// it gets an indirect match.
	kernelCVE = "CVE-2099-0001"
	// libcDevCVE is filed against linux-libc-dev itself, so it is a direct match that the
	// kernel-header rules must leave alone.
	libcDevCVE = "CVE-2099-0002"
)

func kernelTestPURL(name string) string {
	return "pkg:deb/debian/" + name + "@6.1.0-1?arch=amd64&distro=debian-12"
}

// kernelTestSBOM returns a Debian 12 image with two packages built from the linux source
// package: linux-libc-dev, a kernel-header package, and linux-perf, which is not one.
func kernelTestSBOM(t *testing.T) domain.SBOM {
	t.Helper()
	artifact := func(id, name string) map[string]any {
		return map[string]any{
			"id": id, "name": name, "version": "6.1.0-1", "type": "deb",
			"purl":         kernelTestPURL(name),
			"metadataType": "dpkg-db-entry",
			"metadata": map[string]any{
				"package": name, "source": "linux", "version": "6.1.0-1", "architecture": "amd64",
			},
		}
	}
	doc := map[string]any{
		"artifacts": []any{artifact("libc-dev", "linux-libc-dev"), artifact("perf", "linux-perf")},
		"source": map[string]any{
			"id": "kernel-test", "name": "example/kernel", "version": kernelTestImageDigest, "type": "image",
			"metadata": map[string]any{
				"userInput":   "example/kernel@" + kernelTestImageDigest,
				"repoDigests": []string{"example/kernel@" + kernelTestImageDigest},
				"tags":        []string{},
			},
		},
		"distro": map[string]any{"id": "debian", "versionID": "12", "name": "Debian GNU/Linux"},
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var content v1beta1.SyftDocument
	require.NoError(t, json.Unmarshal(raw, &content))
	return domain.SBOM{Name: "example/kernel@" + kernelTestImageDigest, Content: &content}
}

func kernelTestVuln(id, packageName string) vulnerability.Vulnerability {
	return vulnerability.Vulnerability{
		PackageName: packageName,
		Constraint:  version.MustGetConstraint("< 6.1.200-1", version.DebFormat),
		Reference:   vulnerability.Reference{ID: id, Namespace: kernelTestNamespace},
	}
}

func kernelTestAdapter(matchUpstreamKernelHeaders bool) *GrypeAdapter {
	return kernelTestAdapterWith(matchUpstreamKernelHeaders,
		kernelTestVuln(kernelCVE, "linux"), kernelTestVuln(libcDevCVE, "linux-libc-dev"))
}

func kernelTestAdapterWith(matchUpstreamKernelHeaders bool, vulns ...vulnerability.Vulnerability) *GrypeAdapter {
	g := NewGrypeAdapter("", config.CVEMatchingOff, nil).WithMatchUpstreamKernelHeaders(matchUpstreamKernelHeaders)
	g.store = mock.VulnerabilityProvider(vulns...)
	g.dbStatus = &vulnerability.ProviderStatus{From: "test-db"}
	return g
}

type findingKey struct{ id, pkg string }

func findingKeys(doc *v1beta1.GrypeDocument) (matches, ignored []findingKey) {
	for _, m := range doc.Matches {
		matches = append(matches, findingKey{m.Vulnerability.ID, m.Artifact.Name})
	}
	for _, m := range doc.IgnoredMatches {
		ignored = append(ignored, findingKey{m.Vulnerability.ID, m.Artifact.Name})
	}
	return matches, ignored
}

func TestGrypeAdapter_ScanSBOM_KernelHeaders(t *testing.T) {
	t.Run("ignored by default, like the grype CLI", func(t *testing.T) {
		got, err := kernelTestAdapter(false).ScanSBOM(context.Background(), kernelTestSBOM(t))
		require.NoError(t, err)

		matches, ignored := findingKeys(got.Content)
		assert.ElementsMatch(t, []findingKey{
			{libcDevCVE, "linux-libc-dev"}, // direct match on the header package
			{kernelCVE, "linux-perf"},      // indirect match, but not a header package
		}, matches)
		assert.Equal(t, []findingKey{{kernelCVE, "linux-libc-dev"}}, ignored)

		rules := got.Content.IgnoredMatches[0].AppliedIgnoreRules
		require.Len(t, rules, 1)
		require.NotNil(t, rules[0].Package)
		assert.Equal(t, "linux-libc-dev", rules[0].Package.Name)
		// a Grype rule carries a package, so cache reconciliation must not mistake it for
		// a SecurityException suppression and restore the match
		assert.Equal(t, got.Content, RestoreSuppressedMatches(got.Content))
	})

	// The same CVE filed against linux-libc-dev and against linux gives Grype one match
	// with a direct and an indirect detail. The Grype CLI ignores the whole match because
	// one detail is indirect; kubevuln keeps it, since the direct record is evidence
	// against the header package itself.
	t.Run("kept when the same CVE also matches directly", func(t *testing.T) {
		g := kernelTestAdapterWith(false,
			kernelTestVuln(kernelCVE, "linux"), kernelTestVuln(kernelCVE, "linux-libc-dev"))
		got, err := g.ScanSBOM(context.Background(), kernelTestSBOM(t))
		require.NoError(t, err)

		matches, ignored := findingKeys(got.Content)
		assert.ElementsMatch(t, []findingKey{
			{kernelCVE, "linux-libc-dev"},
			{kernelCVE, "linux-perf"},
		}, matches)
		assert.Empty(t, ignored)

		var types []string
		for _, m := range got.Content.Matches {
			if m.Artifact.Name != "linux-libc-dev" {
				continue
			}
			for _, d := range m.MatchDetails {
				types = append(types, d.Type)
			}
		}
		assert.ElementsMatch(t, []string{string(match.ExactDirectMatch), string(match.ExactIndirectMatch)}, types,
			"one merged finding that keeps both records")
	})

	t.Run("reported when matchUpstreamKernelHeaders is set", func(t *testing.T) {
		got, err := kernelTestAdapter(true).ScanSBOM(context.Background(), kernelTestSBOM(t))
		require.NoError(t, err)

		matches, ignored := findingKeys(got.Content)
		assert.ElementsMatch(t, []findingKey{
			{libcDevCVE, "linux-libc-dev"},
			{kernelCVE, "linux-libc-dev"},
			{kernelCVE, "linux-perf"},
		}, matches)
		assert.Empty(t, ignored)
	})
}

// An external VEX document must not undo the kernel-header rules: given no VEX ignore
// rules, Grype's VEX processor moves an ignored match back to the results when a statement
// says affected, so the ignored matches must not reach it.
func TestGrypeAdapter_ScanSBOMWithVEX_KernelHeaders(t *testing.T) {
	product := "pkg:oci/kernel@" + kernelTestImageDigest
	statement := func(status, purl string) map[string]any {
		s := map[string]any{
			"vulnerability": map[string]any{"name": kernelCVE},
			"products":      []any{map[string]any{"@id": product, "subcomponents": []any{map[string]any{"@id": purl}}}},
			"status":        status,
		}
		if status == "not_affected" {
			s["justification"] = "vulnerable_code_not_present"
		}
		return s
	}
	raw, err := json.Marshal(map[string]any{
		"@context":  "https://openvex.dev/ns/v0.2.0",
		"@id":       "https://example.com/vex/kernel",
		"author":    "test",
		"timestamp": "2026-01-01T00:00:00Z",
		"version":   1,
		"statements": []any{
			statement("affected", kernelTestPURL("linux-libc-dev")),
			statement("not_affected", kernelTestPURL("linux-perf")),
		},
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "kernel.openvex.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	documents := []vexbatch.Document{{Format: vexbatch.FormatOpenVEX, Path: path}}

	got, err := kernelTestAdapter(false).ScanSBOMWithVEX(context.Background(), kernelTestSBOM(t), documents)
	require.NoError(t, err)

	matches, ignored := findingKeys(got.Content)
	assert.Equal(t, []findingKey{{libcDevCVE, "linux-libc-dev"}}, matches)
	// the ignore rules' matches first, then the VEX document's, as in the grype CLI
	assert.Equal(t, []findingKey{{kernelCVE, "linux-libc-dev"}, {kernelCVE, "linux-perf"}}, ignored)
	vexRule := got.Content.IgnoredMatches[1].AppliedIgnoreRules[0]
	require.Equal(t, "ExternalVEX", vexRule.SourceKind)
	require.Regexp(t, "^sha256:[0-9a-f]{64}#/statements/1$", vexRule.SourceName)
	require.Equal(t, "not_affected", vexRule.FixState)
	require.Equal(t, "vulnerable_code_not_present", vexRule.Justification)
	require.Equal(t, got.Content, RestoreSuppressedMatches(got.Content))
	assert.Nil(t, vexRule.Package, "the VEX document, not a kernel-header rule, ignored linux-perf")
}

func TestGrypeAdapter_Version_KernelHeaders(t *testing.T) {
	ignoring := NewGrypeAdapter("", config.CVEMatchingAdaptive, nil)
	matching := NewGrypeAdapter("", config.CVEMatchingAdaptive, nil).WithMatchUpstreamKernelHeaders(true)

	// The cache reuses a manifest only for the same version, so the two settings must
	// differ even though both carry the same matching mode and policy revision.
	assert.NotEqual(t, ignoring.Version(), matching.Version())
	assert.Equal(t, matching.Version()+kernelHeadersIgnoredVersionSuffix, ignoring.Version())
	assert.Contains(t, matching.Version(), "-matching-adaptive-policy-"+grypeMatchingPolicyRevision)
}

func TestGrypeAdapter_ignoreRules(t *testing.T) {
	g := NewGrypeAdapter("", config.CVEMatchingOn, nil)
	rules := g.ignoreRules()
	assert.Equal(t, ignoreLinuxKernelHeaders, rules)
	rules[0].Package.Name = "changed"
	assert.Equal(t, "kernel-headers", ignoreLinuxKernelHeaders[0].Package.Name, "callers must get a copy")

	assert.Empty(t, g.WithMatchUpstreamKernelHeaders(true).ignoreRules())
}
