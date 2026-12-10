package v1

import (
	"slices"
	"strings"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft/artifact"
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
	// classifier reports "1.26.3", and grype's plain prefix test keeps both.
	ownerVersion, version := withoutEpoch(owner.Version), withoutEpoch(p.Version)
	if !strings.HasPrefix(ownerVersion, version) && !strings.HasPrefix(version, ownerVersion) {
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
	switch p.Type {
	case syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.PortagePkg, syftPkg.AlpmPkg, syftPkg.ApkPkg:
		return true
	default:
		return false
	}
}
