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

// CheckAPKSizes compares each APK's installed size with its recorded regular
// files before stripping. A relationship alone cannot rule out a truncated
// package record that kept its first file. No file contents are read.
func CheckAPKSizes(src source.Source, doc *sbom.SBOM) bool {
	if doc == nil || src == nil || doc.Artifacts.Packages == nil {
		return false
	}
	entries := make(map[artifact.ID]pkg.ApkDBEntry)
	// Drain the collection even on malformed metadata. Enumerate holds a read lock.
	valid := true
	for p := range doc.Artifacts.Packages.Enumerate(pkg.ApkPkg, pkg.DebPkg, pkg.RpmPkg, pkg.AlpmPkg, pkg.PortagePkg) {
		entry, ok := p.Metadata.(pkg.ApkDBEntry)
		if !ok || p.Type != pkg.ApkPkg || entry.InstalledSize < 0 {
			valid = false
			continue
		}
		entries[p.ID()] = entry
	}
	if !valid || len(entries) == 0 {
		return false
	}
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil || resolver == nil {
		return false
	}

	// Syft records the resolved target in the relationship, even for a
	// different APK that only owns a symlink to that target.
	type ownership struct {
		id   artifact.ID
		path string
	}
	contains := make(map[ownership]bool)
	for _, rel := range doc.Relationships {
		p, ok := rel.From.(pkg.Package)
		f, isFile := rel.To.(file.Coordinates)
		if ok && isFile && p.Type == pkg.ApkPkg && rel.Type == artifact.ContainsRelationship {
			contains[ownership{p.ID(), f.RealPath}] = true
		}
	}

	regular := make(map[string]bool)
	links := make(map[string]bool)
	for id, entry := range entries {
		left := int64(entry.InstalledSize)
		hasLink := false
		for _, record := range entry.Files {
			if record.Path == "" {
				return false
			}
			paths, err := resolver.FilesByPath(record.Path)
			if err != nil || len(paths) > 1 {
				return false
			}
			if len(paths) == 0 {
				// The APK database also lists directories. Missing file bytes
				// will leave the installed size unreconciled below.
				continue
			}
			path := paths[0].RealPath
			if path == "" || !contains[ownership{id, path}] {
				return false
			}
			if path != record.Path {
				links[path] = true
				hasLink = true
				continue
			}
			meta, err := resolver.FileMetadataByLocation(paths[0])
			if err != nil || meta.FileInfo == nil || !meta.Mode().IsRegular() || regular[path] {
				return false
			}
			if meta.Size() < 0 || meta.Size() > left {
				return false
			}
			left -= meta.Size()
			regular[path] = true
		}
		// abuild uses 1 for a package with links but no regular file bytes
		// so apk-tools 2 will extract it. Never forgive a partial byte count.
		linkOnly := hasLink && entry.InstalledSize == 1 && left == 1
		if left != 0 && !linkOnly {
			return false
		}
	}
	for target := range links {
		if !regular[target] {
			return false
		}
	}
	return len(regular) > 0
}
