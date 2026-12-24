package v1

import (
	"slices"
	"testing"
	"time"

	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const nginxPath = "/usr/sbin/nginx"

// rpmOwning is an RPM whose file list claims path, as the rpmdb cataloger records it.
func rpmOwning(name, ver, path string) syftPkg.Package {
	p := syftPkg.Package{
		Name:      name,
		Version:   ver,
		Type:      syftPkg.RpmPkg,
		Locations: file.NewLocationSet(file.NewLocation("/var/lib/rpm/rpmdb.sqlite")),
		Metadata:  syftPkg.RpmDBEntry{Name: name, Version: ver, Files: []syftPkg.RpmFileRecord{{Path: path}}},
	}
	p.SetID()
	return p
}

// binaryAt is a package the binary classifier found at path, with the CPE it emits.
func binaryAt(name, ver, path string) syftPkg.Package {
	p := syftPkg.Package{
		Name:      name,
		Version:   ver,
		Type:      syftPkg.BinaryPkg,
		Locations: file.NewLocationSet(file.NewLocation(path)),
		CPEs:      []cpe.CPE{cpe.Must("cpe:2.3:a:f5:nginx:"+ver+":*:*:*:*:*:*:*", cpe.GeneratedSource)},
	}
	p.SetID()
	return p
}

// fromSBOM builds grype packages the way ScanSBOM does, from an SBOM without
// explicit relationships so FromPackages derives ownership from the RPM file lists.
func fromSBOM(d *distro.Distro, syftPkgs ...syftPkg.Package) []*pkg.Package {
	return pkg.FromPackages(syftPkgs, nil, pkg.SynthesisConfig{Distro: pkg.DistroConfig{Override: d}})
}

func names(pkgs []*pkg.Package) []string {
	var out []string
	for _, p := range pkgs {
		out = append(out, string(p.Type)+":"+p.Name)
	}
	return out
}

func TestWithoutEpoch(t *testing.T) {
	for in, want := range map[string]string{
		"2:1.26.3-16.el10_3.3": "1.26.3-16.el10_3.3",
		"1.26.3":               "1.26.3",
		"":                     "",
		"a:1.0":                "a:1.0",
		":1.0":                 ":1.0",
	} {
		assert.Equal(t, want, withoutEpoch(in), in)
	}
}

func TestVersionHasPrefix(t *testing.T) {
	for _, tt := range []struct {
		v, prefix string
		want      bool
	}{
		{"1.26.3-16.el10_3.3", "1.26.3", true},
		{"1.26.3", "1.26.3", true},
		{"1.26.3-16.el10_3.3", "1.26", true},
		{"1.26.3.1", "1.26.3", true},
		{"1.26.3+build", "1.26.3", true},
		{"1.26.3~rc1", "1.26.3", true},
		{"1.26.3_p1", "1.26.3", true},
		{"1.26.3", "", true},
		{"1.26.3-16.el10_3.3", "1.2", false},
		{"1.26.3", "1.26.30", false},
		{"1.26.3rc1", "1.26.3", false},
		{"1.30.7", "1.26.3", false},
	} {
		assert.Equal(t, tt.want, versionHasPrefix(tt.v, tt.prefix), "%q has prefix %q", tt.v, tt.prefix)
	}
}

func TestUnownedBinaries(t *testing.T) {
	rhel := distro.New(distro.RedHat, "9.4", "")
	owned := binaryAt("nginx", "1.30.7", nginxPath) // kept by removePackagesByOverlap: another version
	unowned := binaryAt("nginx", "1.30.7", "/opt/nginx/sbin/nginx")
	syftPkgs := []syftPkg.Package{rpmOwning("nginx", "1.26.3-16.el10_3.3", nginxPath), owned, unowned}
	packages := pkg.FromPtrs(removePackagesByOverlap(fromSBOM(rhel, syftPkgs...)))

	got := unownedBinaries(syftPkg.NewCollection(syftPkgs...), nil, packages)
	require.Len(t, got, 1)
	assert.Equal(t, "/opt/nginx/sbin/nginx", got[0].Locations.ToSlice()[0].RealPath)

	listless := syftPkg.Package{Name: "openssl", Version: "3.2.2-6.el10", Type: syftPkg.RpmPkg, Metadata: syftPkg.RpmDBEntry{Name: "openssl", Size: 1_900_000}}
	listless.SetID()
	partial := append(slices.Clone(syftPkgs), listless)
	assert.Empty(t, unownedBinaries(syftPkg.NewCollection(partial...), nil, packages), "an RPM that installed files has no list: the inventory is incomplete")
	assert.Empty(t, unownedBinaries(syftPkg.NewCollection(listless, unowned), nil, pkg.FromPtrs(fromSBOM(rhel, listless, unowned))), "no file lists: none can be told unowned")
	noMetadata := syftPkg.Package{Name: "zlib", Version: "1.2.11-40.el9", Type: syftPkg.RpmPkg}
	noMetadata.SetID()
	assert.Empty(t, unownedBinaries(syftPkg.NewCollection(append(slices.Clone(syftPkgs), noMetadata)...), nil, packages), "an RPM without database metadata: ownership unknown")
	empty := syftPkg.Package{Name: "basesystem", Version: "11-13.el9", Type: syftPkg.RpmPkg, Metadata: syftPkg.RpmDBEntry{Name: "basesystem"}}
	empty.SetID()
	assert.Len(t, unownedBinaries(syftPkg.NewCollection(append(slices.Clone(syftPkgs), empty)...), nil, packages), 1, "an RPM that installed nothing needs no list")
	assert.Empty(t, unownedBinaries(nil, nil, packages))

	// What StripSBOM leaves of the nginx RPM: no file list, but the relationship syft made from it.
	stripped := syftPkg.Package{Name: "nginx", Version: "1.26.3-16.el10_3.3", Type: syftPkg.RpmPkg, Metadata: syftPkg.RpmDBEntry{}}
	stripped.SetID()
	contains := []artifact.Relationship{{From: stripped, To: file.NewCoordinates(nginxPath, ""), Type: artifact.ContainsRelationship}}
	got = unownedBinaries(syftPkg.NewCollection(stripped, owned, unowned), contains, packages)
	require.Len(t, got, 1)
	assert.Equal(t, "/opt/nginx/sbin/nginx", got[0].Locations.ToSlice()[0].RealPath)
}

// Collection.Enumerate sends on an unbuffered channel while it holds the collection's read
// lock. If unownedBinaries stopped reading at the first RPM without a file list, the
// enumerating goroutine would block on its next send and keep the lock, so a later Add,
// which takes the write lock, would never return.
func TestUnownedBinariesDrainsTheEnumerationWhenAFileListIsMissing(t *testing.T) {
	listless := syftPkg.Package{Name: "openssl", Version: "3.2.2-6.el10", Type: syftPkg.RpmPkg, Metadata: syftPkg.RpmDBEntry{Name: "openssl", Size: 1_900_000}}
	listless.SetID()
	// The RPMs are enumerated in the order they were added: two are left after the
	// one without a list.
	catalog := syftPkg.NewCollection(listless, rpmOwning("nginx", "1.26.3-16.el10_3.3", nginxPath), rpmOwning("bash", "5.2.26-6.el10", "/usr/bin/bash"))

	require.Empty(t, unownedBinaries(catalog, nil, nil))

	added := make(chan struct{})
	go func() {
		catalog.Add(binaryAt("nginx", "1.30.7", "/opt/nginx/sbin/nginx"))
		close(added)
	}()
	select {
	case <-added:
	case <-time.After(5 * time.Second):
		t.Fatal("the enumeration was abandoned: its goroutine still holds the collection's lock")
	}
}

func TestRemovePackagesByOverlap(t *testing.T) {
	rhel := distro.New(distro.RedHat, "10.1", "")
	alpine := distro.New(distro.Alpine, "3.20", "")

	tests := []struct {
		name string
		dist *distro.Distro
		pkgs []syftPkg.Package
		want []string
	}{
		{
			name: "binary owned by an RPM with an epoch is dropped",
			dist: rhel,
			pkgs: []syftPkg.Package{rpmOwning("nginx", "2:1.26.3-16.el10_3.3", nginxPath), binaryAt("nginx", "1.26.3", nginxPath)},
			want: []string{"rpm:nginx"},
		},
		{
			name: "binary owned by the RPM is dropped (no epoch)",
			dist: rhel,
			pkgs: []syftPkg.Package{rpmOwning("nginx", "1.26.3-16.el10_3.3", nginxPath), binaryAt("nginx", "1.26.3", nginxPath)},
			want: []string{"rpm:nginx"},
		},
		{
			name: "binary at a path the RPM does not own is kept",
			dist: rhel,
			pkgs: []syftPkg.Package{rpmOwning("nginx", "1.26.3-16.el10_3.3", nginxPath), binaryAt("nginx", "1.26.3", "/opt/nginx/sbin/nginx")},
			want: []string{"rpm:nginx", "binary:nginx"},
		},
		{
			name: "binary of a different version than its owner is kept",
			dist: rhel,
			pkgs: []syftPkg.Package{rpmOwning("nginx", "1.26.3-16.el10_3.3", nginxPath), binaryAt("nginx", "1.30.7", nginxPath)},
			want: []string{"rpm:nginx", "binary:nginx"},
		},
		{
			name: "binary whose version is only a string prefix of its owner's is kept",
			dist: rhel,
			pkgs: []syftPkg.Package{rpmOwning("nginx", "2:1.26.3-16.el10_3.3", nginxPath), binaryAt("nginx", "1.2", nginxPath)},
			want: []string{"rpm:nginx", "binary:nginx"},
		},
		{
			name: "binary is dropped even when the distro feed is not comprehensive",
			dist: alpine,
			pkgs: []syftPkg.Package{rpmOwning("nginx", "1.26.3-r0", nginxPath), binaryAt("nginx", "1.26.3", nginxPath)},
			want: []string{"rpm:nginx"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := removePackagesByOverlap(fromSBOM(tt.dist, tt.pkgs...))
			assert.ElementsMatch(t, tt.want, names(got))
		})
	}
}

// The case from the field: Red Hat's nginx 1.26.3-16.el10_3.3 carries the fix as a
// backport, so the only finding left was the upstream NVD record matched by CPE against
// the binary-cataloged copy of /usr/sbin/nginx, with a fix version (1.30.7) the RPM can
// never reach. With CPE matching on, dropping the owned binary removes that finding.
func TestScanPackages_RPMOwnedBinaryNoUpstreamCPEMatch(t *testing.T) {
	provider := mock.VulnerabilityProvider(vulnerability.Vulnerability{
		PackageName: "nginx",
		Constraint:  version.MustGetConstraint("< 1.30.7", version.UnknownFormat),
		Reference:   vulnerability.Reference{ID: "CVE-2026-123634", Namespace: "nvd:cpe"},
		CPEs:        []cpe.CPE{cpe.Must("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "")},
	})
	rhel := distro.New(distro.RedHat, "10.1", "")
	sbomPkgs := []syftPkg.Package{rpmOwning("nginx", "1.26.3-16.el10_3.3", nginxPath), binaryAt("nginx", "1.26.3", nginxPath)}

	count := func(pkgs []*pkg.Package) int {
		vm := grype.VulnerabilityMatcher{VulnerabilityProvider: provider, Matchers: getMatchers(false), NormalizeByCVE: true}
		matches, _, err := vm.FindMatches(pkg.FromPtrs(pkgs), pkg.Context{Distro: rhel})
		require.NoError(t, err)
		return matches.Count()
	}

	require.Equal(t, 1, count(fromSBOM(rhel, sbomPkgs...)), "precondition: the owned binary matches the upstream CPE record")
	assert.Equal(t, 0, count(removePackagesByOverlap(fromSBOM(rhel, sbomPkgs...))))
}
