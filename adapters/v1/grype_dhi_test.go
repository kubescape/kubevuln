package v1

import (
	"encoding/json"
	"testing"

	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
)

// A Docker Hardened Image reports ID=dhi and ID_LIKE=debian. ID_LIKE only names
// the package family: the image has to be matched against DHI advisories, not
// Debian's.
func TestScanSBOMKeepsDockerHardenedImageDistro(t *testing.T) {
	const input = `{
		"source":{"type":"directory","metadata":{"path":"/fixture"}},
		"distro":{"id":"dhi","idLike":["debian"],"versionID":"13"}
	}`
	var doc v1beta1.SyftDocument
	require.NoError(t, json.Unmarshal([]byte(input), &doc))

	report, err := kernelTestAdapterWith(false).ScanSBOM(t.Context(), domain.SBOM{Content: &doc})
	require.NoError(t, err)
	require.Equal(t, "dhi", report.Content.Distro.Name)
}

const (
	dhiTestDebianAdvisory = "CVE-2099-0301"
	dhiTestDHIAdvisory    = "DHI-CVE-2099-0301"
)

func dhiTestVuln(id, namespace string) vulnerability.Vulnerability {
	return vulnerability.Vulnerability{
		PackageName: "coreutils",
		Constraint:  version.MustGetConstraint("< 9.7-3+dhi4", version.DebFormat),
		Reference:   vulnerability.Reference{ID: id, Namespace: namespace},
	}
}

// dhiTestSBOM is a Docker Hardened Image (ID=dhi, ID_LIKE=debian, VERSION_ID=13) with one
// package, coreutils 9.7-3+dhi3, taken from a DHI provider.
func dhiTestSBOM(t *testing.T) domain.SBOM {
	t.Helper()
	const input = `{
		"artifacts":[{"id":"coreutils","name":"coreutils","version":"9.7-3+dhi3","type":"deb",
			"purl":"pkg:deb/dhi/coreutils@9.7-3%2Bdhi3?arch=amd64&distro=dhi-13",
			"metadataType":"dpkg-db-entry",
			"metadata":{"package":"coreutils","source":"coreutils","version":"9.7-3+dhi3","architecture":"amd64"}}],
		"source":{"id":"dhi-test","name":"example/dhi","version":"sha256:2222222222222222222222222222222222222222222222222222222222222222","type":"image",
			"metadata":{"userInput":"example/dhi","repoDigests":[],"tags":[]}},
		"distro":{"id":"dhi","idLike":["debian"],"versionID":"13"}
	}`
	var doc v1beta1.SyftDocument
	require.NoError(t, json.Unmarshal([]byte(input), &doc))
	return domain.SBOM{Name: "example/dhi", Content: &doc}
}

// The database holds one advisory per distro for the same package and version. The report of a
// DHI image must carry the DHI advisory, not the Debian one.
func TestScanSBOMDockerHardenedImageUsesDHIAdvisories(t *testing.T) {
	g := kernelTestAdapterWith(false,
		dhiTestVuln(dhiTestDebianAdvisory, "debian:distro:debian:13"),
		dhiTestVuln(dhiTestDHIAdvisory, "dhi:distro:dhi:13"))

	report, err := g.ScanSBOM(t.Context(), dhiTestSBOM(t))
	require.NoError(t, err)

	matches, _ := findingKeys(report.Content)
	t.Logf("distro: %s %s", report.Content.Distro.Name, report.Content.Distro.Version)
	for _, m := range report.Content.Matches {
		t.Logf("match: %s on %s %s (namespace %s)", m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version, m.Vulnerability.Namespace)
	}
	require.Equal(t, []findingKey{{dhiTestDHIAdvisory, "coreutils"}}, matches)
}
