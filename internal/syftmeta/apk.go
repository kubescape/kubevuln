package syftmeta

import (
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// Catalog keeps the result of checking the original image with its document
// across the scan deadline. Neither the resolver nor installed sizes survive
// closing the source and stripping the SBOM.
type Catalog struct {
	Document       *sbom.SBOM
	APKSizeChecked bool
}

// CheckAPKSizes compares each APK's installed size with the image metadata for
// the file relationships that will survive stripping. Counting relationships
// alone misses a truncated package record that kept its first file. A package
// with no files is acceptable only if its installed size is also zero.
//
// This deliberately declines the fallback when links, package accounting or
// later image changes prevent reconciliation. No file contents are read.
func CheckAPKSizes(src source.Source, doc *sbom.SBOM) bool {
	if doc == nil || src == nil {
		return false
	}
	remaining := make(map[artifact.ID]int64)
	// Drain the collection even on malformed metadata. Enumerate holds a read lock.
	valid := true
	for p := range doc.Artifacts.Packages.Enumerate(pkg.ApkPkg, pkg.DebPkg, pkg.RpmPkg, pkg.AlpmPkg, pkg.PortagePkg) {
		entry, ok := p.Metadata.(pkg.ApkDBEntry)
		if !ok || p.Type != pkg.ApkPkg || entry.InstalledSize < 0 {
			valid = false
			continue
		}
		remaining[p.ID()] = int64(entry.InstalledSize)
	}
	if !valid || len(remaining) == 0 {
		return false
	}
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil || resolver == nil {
		return false
	}
	seen := make(map[string]bool)
	for _, rel := range doc.Relationships {
		p, ok := rel.From.(pkg.Package)
		f, isFile := rel.To.(file.Coordinates)
		if !ok || p.Type != pkg.ApkPkg || !isFile || rel.Type != artifact.ContainsRelationship {
			continue
		}
		left, known := remaining[p.ID()]
		if !known || f.RealPath == "" || seen[f.RealPath] {
			return false
		}
		paths, err := resolver.FilesByPath(f.RealPath)
		if err != nil || len(paths) != 1 || paths[0].RealPath != f.RealPath {
			return false
		}
		meta, err := resolver.FileMetadataByLocation(paths[0])
		if err != nil || meta.FileInfo == nil || !meta.Mode().IsRegular() || meta.Size() < 0 || meta.Size() > left {
			return false
		}
		remaining[p.ID()] -= meta.Size()
		seen[f.RealPath] = true
	}
	for _, left := range remaining {
		if left != 0 {
			return false
		}
	}
	return len(seen) > 0
}
