package v1

import (
	"slices"
	"strings"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// removePackagesByOverlap drops packages that another package owns by file overlap
// (for example the binary-cataloged nginx at /usr/sbin/nginx, owned by the nginx RPM)
// before matching.
//
// grype's CLI does this in pkg.Provide / pkg.ProvideFromReader, but ScanSBOM builds its
// packages with pkg.FromCollection, which only records the ownership relationships and
// keeps every package. Without this step the binary package reaches the stock matcher
// and, with CPE matching on, matches the upstream NVD record: a finding with an upstream
// fix version that the distro's backported build can never reach, while the distro
// feed already says the RPM is fixed.
//
// This is a port of grype's unexported removePackagesByOverlap / excludePackage
// (grype/pkg/package.go, grype v0.121.0). Keep it in step with grype when upgrading.
func removePackagesByOverlap(pkgs []*pkg.Package) []*pkg.Package {
	return slices.DeleteFunc(pkgs, func(p *pkg.Package) bool {
		if p == nil || p.RelatedPackages == nil {
			return false
		}
		for _, owner := range p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship] {
			if excludeOwnedPackage(p, owner) {
				return true
			}
		}
		return false
	})
}

func excludeOwnedPackage(p *pkg.Package, owner *pkg.Package) bool {
	if p == nil || owner == nil || owner.Distro == nil {
		return false
	}

	// The names are not compared on purpose: grype accepts pairs such as
	// "python 3.9.2 (binary)" owned by "python3.9 3.9.2-1 (deb)".
	// If the versions are not approximately the same, keep both. Unlike grype, the
	// epoch is ignored: RHEL's nginx is "2:1.26.3-16.el10_3.3" while the binary
	// classifier reports "1.26.3", and grype's plain prefix test keeps both. Without
	// the epoch, a plain prefix test would also take "1.2" for "1.26.3-16.el10_3.3",
	// so the shorter version has to end where a component of the longer one ends.
	ownerVersion, version := withoutEpoch(owner.Version), withoutEpoch(p.Version)
	if !versionHasPrefix(ownerVersion, version) && !versionHasPrefix(version, ownerVersion) {
		return false
	}

	// An OS package from a distro whose feed also lists unfixed vulnerabilities covers
	// any non-OS package it owns.
	if distroFeedIsComprehensive(owner.Distro) && isOSPackage(owner) && !isOSPackage(p) {
		return true
	}

	// Binary packages are dropped even for distros without a comprehensive feed.
	return p.Type == syftPkg.BinaryPkg
}

// versionHasPrefix reports whether v starts with prefix and, if v is longer,
// continues with a separator rather than a letter or digit: "1.26.3-16.el10"
// starts with "1.26.3" and "1.26", not with "1.2".
func versionHasPrefix(v, prefix string) bool {
	if !strings.HasPrefix(v, prefix) {
		return false
	}
	if prefix == "" || len(v) == len(prefix) {
		return true
	}
	next := v[len(prefix)]
	return !('0' <= next && next <= '9' || 'a' <= next && next <= 'z' || 'A' <= next && next <= 'Z')
}

// Syft emits contains relationships for the installed files, but not
// necessarily for directories. Track each APK separately. Another package's
// files cannot fill in for an APK whose database record lost its file lines.
func apkFileOwners(relationships []artifact.Relationship) map[artifact.ID]bool {
	owners := map[artifact.ID]bool{}
	for _, r := range relationships {
		owner, fromPackage := r.From.(syftPkg.Package)
		f, toFile := r.To.(file.Coordinates)
		if fromPackage && toFile && f.RealPath != "" && r.Type == artifact.ContainsRelationship && owner.Type == syftPkg.ApkPkg {
			owners[owner.ID()] = true
		}
	}
	return owners
}

// Only the original catalog can distinguish a package that installed
// nothing from an incomplete record. StripSBOM discards installed sizes.
func completeAPKInventory(catalog *syftPkg.Collection, relationships []artifact.Relationship, beforeStrip bool) bool {
	if catalog == nil {
		return false
	}
	owners := apkFileOwners(relationships)
	if len(owners) == 0 {
		return false
	}
	complete := true
	for p := range catalog.Enumerate() {
		if !isOSPackageType(p.Type) {
			continue
		}
		entry, ok := p.Metadata.(syftPkg.ApkDBEntry)
		if p.Type != syftPkg.ApkPkg || !ok ||
			(!owners[p.ID()] && (!beforeStrip || entry.InstalledSize != 0 || len(entry.Files) != 0)) {
			complete = false
		}
	}
	return complete
}

// unownedBinaries requires either the original file lists or relationships
// covering every installed APK. Runtime subsets cannot
// establish that an omitted package does not own the binary.
func unownedBinaries(catalog *syftPkg.Collection, relationships []artifact.Relationship, packages []pkg.Package) []pkg.Package {
	if catalog == nil {
		return nil
	}
	owned := map[string]bool{}
	inventoryComplete, onlyAPKs := true, true
	// Read the enumeration to its end even once a list is missing: Enumerate sends on an
	// unbuffered channel and holds the collection's read lock until it is drained, so
	// leaving the loop early would leak its goroutine and the collection with it.
	for p := range catalog.Enumerate() {
		if !inventoryComplete || !isOSPackageType(p.Type) {
			continue
		}
		onlyAPKs = onlyAPKs && p.Type == syftPkg.ApkPkg
		files, complete := osPackageFiles(p.Metadata)
		if !complete {
			inventoryComplete = false
			continue
		}
		for _, f := range files {
			owned[f] = true
		}
	}
	if len(owned) == 0 && onlyAPKs {
		for _, r := range relationships {
			owner, fromPackage := r.From.(syftPkg.Package)
			f, toFile := r.To.(file.Coordinates)
			if fromPackage && toFile && r.Type == artifact.ContainsRelationship && owner.Type == syftPkg.ApkPkg {
				owned[f.RealPath] = true
			}
		}
	}
	if !inventoryComplete || len(owned) == 0 {
		return nil
	}
	var unowned []pkg.Package
	for _, p := range packages {
		if p.Type != syftPkg.BinaryPkg {
			continue
		}
		locations := p.Locations.ToUnorderedSlice()
		if len(locations) == 0 || slices.ContainsFunc(locations, func(l file.Location) bool { return l.RealPath == "" || owned[l.RealPath] }) {
			continue
		}
		unowned = append(unowned, p)
	}
	return unowned
}

// osPackageFiles returns the files an OS package's database entry lists, and whether
// that list is the package's whole inventory. It is when it is not empty, or when the
// package installed nothing (installed size 0, like gpg-pubkey or basesystem). An empty
// list with a non-zero installed size was not recorded: syft drops a package's list when
// it cannot read it from the package database, and other SBOM tools may leave lists out.
// Metadata that is not a package database entry says nothing about ownership, except an
// .rpm file lying in the image, which installed nothing.
func osPackageFiles(metadata any) (files []string, complete bool) {
	var size int
	switch m := metadata.(type) {
	case syftPkg.RpmDBEntry:
		files, size = m.OwnedFiles(), m.Size
	case syftPkg.DpkgDBEntry:
		files, size = m.OwnedFiles(), m.InstalledSize
	case syftPkg.ApkDBEntry:
		files, size = m.OwnedFiles(), m.InstalledSize
	case syftPkg.AlpmDBEntry:
		files, size = m.OwnedFiles(), m.Size
	case syftPkg.PortageEntry:
		files, size = m.OwnedFiles(), m.InstalledSize
	case syftPkg.RpmArchive:
		return nil, true
	default:
		return nil, false
	}
	return files, len(files) > 0 || size == 0
}

// withoutEpoch strips an RPM/deb style "N:" epoch prefix from a version.
func withoutEpoch(v string) string {
	if i := strings.IndexByte(v, ':'); i > 0 && strings.Trim(v[:i], "0123456789") == "" {
		return v[i+1:]
	}
	return v
}

// comprehensiveDistros mirrors grype's list of distros whose feed includes
// vulnerabilities that are not fixed (wont-fix / not-fixed), so a package owned by
// one of their OS packages needs no separate matching.
var comprehensiveDistros = []distro.Type{
	distro.ArchLinux,
	distro.Azure,
	distro.Debian,
	distro.Mariner,
	distro.RedHat,
	distro.SLES,
	distro.Ubuntu,
}

func distroFeedIsComprehensive(d *distro.Distro) bool {
	if d == nil {
		return false
	}
	if d.Type == distro.AmazonLinux {
		// Amazon Linux declares itself "like rhel" but does not have an exhaustive feed.
		return false
	}
	for _, t := range comprehensiveDistros {
		if strings.EqualFold(string(t), d.Name()) {
			return true
		}
		for _, like := range d.IDLike {
			if strings.EqualFold(string(t), like) {
				return true
			}
		}
	}
	return false
}

func isOSPackage(p *pkg.Package) bool {
	return isOSPackageType(p.Type)
}

func isOSPackageType(t syftPkg.Type) bool {
	switch t {
	case syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.PortagePkg, syftPkg.AlpmPkg, syftPkg.ApkPkg:
		return true
	default:
		return false
	}
}
