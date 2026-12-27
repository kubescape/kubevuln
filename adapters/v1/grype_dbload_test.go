package v1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// importTestDB replaces the database in installCfg with one holding a single advisory, the
// way an update does: the new file takes the path of the old one.
func importTestDB(t *testing.T, installCfg installation.Config, advisory string) {
	t.Helper()
	source := t.TempDir()
	db, err := v6.NewWriter(v6.Config{DBDirPath: source, CacheSizeKiB: 4096})
	require.NoError(t, err)
	require.NoError(t, db.SetDBMetadata())
	provider := &v6.Provider{ID: "debian", Version: "1", Processor: "kubevuln-test", InputDigest: "sha256:test"}
	require.NoError(t, db.AddProvider(*provider))
	vuln := &v6.VulnerabilityHandle{
		Name: advisory, Status: v6.VulnerabilityActive, ProviderID: provider.ID, Provider: provider,
		BlobValue: &v6.VulnerabilityBlob{ID: advisory},
	}
	require.NoError(t, db.AddVulnerabilities(vuln))
	require.NoError(t, db.AddAffectedPackages(&v6.AffectedPackageHandle{
		VulnerabilityID: vuln.ID,
		OperatingSystem: &v6.OperatingSystem{Name: "debian", ReleaseID: "debian", MajorVersion: "13"},
		Package:         &v6.Package{Ecosystem: "deb", Name: "coreutils"},
		BlobValue: &v6.PackageBlob{Ranges: []v6.Range{{
			Version: v6.Version{Type: "dpkg", Constraint: "< 10"},
			Fix:     &v6.Fix{Version: "10", State: v6.FixedStatus},
		}}},
	}))
	require.NoError(t, db.Close())

	client, err := distribution.NewClient(distribution.DefaultConfig())
	require.NoError(t, err)
	curator, err := installation.NewCurator(installCfg, client)
	require.NoError(t, err)
	require.NoError(t, curator.Import(filepath.Join(source, v6.VulnerabilityDBFileName)))
}

func advisories(t *testing.T, store vulnerability.Provider) []string {
	t.Helper()
	debian := distro.New(distro.Debian, "13", "")
	found, err := store.FindVulnerabilities(search.ByPackageName("coreutils"), search.ByDistro(*debian))
	require.NoError(t, err)
	var ids []string
	for _, v := range found {
		ids = append(ids, v.ID)
	}
	return ids
}

// heldDeletedFiles lists the deleted files under dir that the process still has open. It
// finds none on a system without /proc.
func heldDeletedFiles(t *testing.T, dir string) []string {
	t.Helper()
	fds, err := filepath.Glob("/proc/self/fd/*")
	require.NoError(t, err)
	var held []string
	for _, fd := range fds {
		target, err := os.Readlink(fd)
		if err == nil && strings.HasPrefix(target, dir) && strings.HasSuffix(target, "(deleted)") {
			held = append(held, target)
		}
	}
	return held
}

// An update puts the new database at the path of the old one while the old store is still
// serving. The store loaded after it has to read the new database.
func TestDefaultVulnerabilityDBLoaderReadsTheUpdatedDatabase(t *testing.T) {
	installCfg := installation.Config{DBRootDir: t.TempDir(), ValidateChecksum: true}
	// Nothing listens here, so the loader keeps the database that importTestDB installed.
	distCfg := distribution.DefaultConfig()
	distCfg.LatestURL = "http://127.0.0.1:1/latest.json"
	distCfg.CheckTimeout = time.Second
	distCfg.RequireUpdateCheck = false

	load := func() vulnerability.Provider {
		store, status, err := DefaultVulnerabilityDBLoader{}.LoadDB(distCfg, installCfg)
		require.NoError(t, err)
		require.NoError(t, status.Error)
		return store
	}

	importTestDB(t, installCfg, "CVE-2099-0001")
	old := load()
	assert.Equal(t, []string{"CVE-2099-0001"}, advisories(t, old))

	importTestDB(t, installCfg, "CVE-2099-0002")
	updated := load()
	assert.Equal(t, []string{"CVE-2099-0002"}, advisories(t, updated), "the store loaded after the update")
	assert.Equal(t, []string{"CVE-2099-0001"}, advisories(t, old), "the store serving during the update")

	require.NoError(t, old.Close())
	assert.Equal(t, []string{"CVE-2099-0002"}, advisories(t, updated), "after the old store closed")
	assert.Empty(t, heldDeletedFiles(t, installCfg.DBRootDir), "replaced database files still open")

	assert.Implements(t, (*vulnerability.StoreMetadataProvider)(nil), updated)
	assert.Implements(t, (*vulnerability.EOLChecker)(nil), updated)
	require.NoError(t, updated.Close())
}
