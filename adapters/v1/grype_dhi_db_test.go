package v1

import (
	"path/filepath"
	"testing"

	"github.com/anchore/grype/grype"
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/kubevuln/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	dhiDBDebianAdvisory = "CVE-2099-0401"
	dhiDBAdvisory       = "DHI-CVE-2099-0401"
	// dhiDBFixedAdvisory is fixed in a version older than the scanned one.
	dhiDBFixedAdvisory = "DHI-CVE-2099-0402"
)

type dhiDBRecord struct {
	id, provider string
	// affected is the constraint on the affected versions, fix the version that resolves it.
	affected, fix string
}

// writeDHITestDB writes a Grype database holding the given advisories for the coreutils
// package of Debian 13 or of Docker Hardened Images 13, one per record.
func writeDHITestDB(t *testing.T, dir string, records []dhiDBRecord) {
	t.Helper()
	db, err := v6.NewWriter(v6.Config{DBDirPath: dir, CacheSizeKiB: 4096})
	require.NoError(t, err)
	require.NoError(t, db.SetDBMetadata())

	providers := map[string]*v6.Provider{}
	systems := map[string]*v6.OperatingSystem{}
	pkg := &v6.Package{Ecosystem: "deb", Name: "coreutils"}

	for _, r := range records {
		if providers[r.provider] == nil {
			providers[r.provider] = &v6.Provider{ID: r.provider, Version: "1", Processor: "kubevuln-test", InputDigest: "sha256:test"}
			systems[r.provider] = &v6.OperatingSystem{Name: r.provider, ReleaseID: r.provider, MajorVersion: "13"}
			require.NoError(t, db.AddProvider(*providers[r.provider]))
		}
		vuln := &v6.VulnerabilityHandle{
			Name:       r.id,
			Status:     v6.VulnerabilityActive,
			ProviderID: r.provider,
			Provider:   providers[r.provider],
			BlobValue:  &v6.VulnerabilityBlob{ID: r.id},
		}
		require.NoError(t, db.AddVulnerabilities(vuln))
		require.NoError(t, db.AddAffectedPackages(&v6.AffectedPackageHandle{
			VulnerabilityID: vuln.ID,
			OperatingSystem: systems[r.provider],
			Package:         pkg,
			BlobValue: &v6.PackageBlob{Ranges: []v6.Range{{
				Version: v6.Version{Type: "dpkg", Constraint: r.affected},
				Fix:     &v6.Fix{Version: r.fix, State: v6.FixedStatus},
			}}},
		}))
	}
	require.NoError(t, db.Close())
}

// TestScanSBOMDockerHardenedImageWithGrypeDatabase scans a DHI image against a database on
// disk, loaded and queried by Grype itself, so that it covers the database provider and the
// Syft and Stereoscope replacements this module builds with.
func TestScanSBOMDockerHardenedImageWithGrypeDatabase(t *testing.T) {
	source := t.TempDir()
	writeDHITestDB(t, source, []dhiDBRecord{
		{id: dhiDBDebianAdvisory, provider: "debian", affected: "< 9.7-3+dhi4", fix: "9.7-3+dhi4"},
		{id: dhiDBAdvisory, provider: "dhi", affected: "< 9.7-3+dhi4", fix: "9.7-3+dhi4"},
		{id: dhiDBFixedAdvisory, provider: "dhi", affected: "< 9.7-3+dhi2", fix: "9.7-3+dhi2"},
	})

	installCfg := installation.Config{DBRootDir: t.TempDir(), ValidateChecksum: true}
	client, err := distribution.NewClient(distribution.DefaultConfig())
	require.NoError(t, err)
	curator, err := installation.NewCurator(installCfg, client)
	require.NoError(t, err)
	require.NoError(t, curator.Import(filepath.Join(source, v6.VulnerabilityDBFileName)))

	g := NewGrypeAdapter("", config.CVEMatchingOff, nil).WithDBLoader(VulnerabilityDBLoaderFunc(
		func(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			// Same call as DefaultVulnerabilityDBLoader, without the update from the network.
			return grype.LoadVulnerabilityDB(distCfg, installCfg, false)
		}))
	g.installCfg = installCfg
	require.True(t, g.Ready(t.Context()), "the database must load")
	// Registered after the temporary directories, so it runs before they are removed:
	// Windows does not remove a database that is still open.
	t.Cleanup(func() { assert.NoError(t, g.store.Close()) })

	report, err := g.ScanSBOM(t.Context(), dhiTestSBOM(t))
	require.NoError(t, err)

	require.NotNil(t, report.Content.Distro)
	assert.Equal(t, "dhi", report.Content.Distro.Name)
	t.Logf("distro: %s %s", report.Content.Distro.Name, report.Content.Distro.Version)
	for _, m := range report.Content.Matches {
		t.Logf("match: %s on %s %s (namespace %s)", m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version, m.Vulnerability.Namespace)
	}
	matches, _ := findingKeys(report.Content)
	assert.Equal(t, []findingKey{{dhiDBAdvisory, "coreutils"}}, matches)
}
