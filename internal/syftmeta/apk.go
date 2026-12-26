package syftmeta

import (
	"context"
	"io/fs"
	"path"
	"strings"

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
func CheckAPKSizes(ctx context.Context, src source.Source, doc *sbom.SBOM) bool {
	if ctx.Err() != nil || doc == nil || src == nil || doc.Artifacts.Packages == nil {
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
	if ctx.Err() != nil || !valid || len(entries) == 0 {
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
		if ctx.Err() != nil {
			return false
		}
		p, ok := rel.From.(pkg.Package)
		f, isFile := rel.To.(file.Coordinates)
		if ok && isFile && p.Type == pkg.ApkPkg && rel.Type == artifact.ContainsRelationship {
			contains[ownership{p.ID(), f.RealPath}] = true
		}
	}

	var aliases map[string]string
	regular := make(map[string]bool)
	links := make(map[string]bool)
	for id, entry := range entries {
		left := int64(entry.InstalledSize)
		hasFile := false
		for _, record := range entry.Files {
			if ctx.Err() != nil || record.Path == "" {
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
			resolved := paths[0].RealPath
			if resolved == "" || !contains[ownership{id, resolved}] {
				return false
			}
			// A changed basename is a leaf link. When only the directory
			// changed, check the original links before assigning the bytes.
			hasFile = true
			original := record.Path
			if resolved != original && path.Base(resolved) == path.Base(original) {
				if aliases == nil {
					aliases = apkSymlinks(ctx, resolver)
				}
				original = resolveAPKParents(original, aliases)
				// Without a recorded leaf link, a mismatch is inconclusive.
				if ctx.Err() != nil || original == "" || (original != resolved && aliases[original] == "") {
					return false
				}
			}
			if resolved != original {
				links[resolved] = true
				continue
			}
			meta, err := resolver.FileMetadataByLocation(paths[0])
			if err != nil || meta.FileInfo == nil || !meta.Mode().IsRegular() || regular[resolved] {
				return false
			}
			if meta.Size() < 0 || meta.Size() > left {
				return false
			}
			left -= meta.Size()
			regular[resolved] = true
		}
		// abuild records one byte for links and empty files so apk-tools 2
		// extracts them. Never forgive missing records or a partial byte count.
		placeholder := hasFile && entry.InstalledSize == 1 && left == 1
		if left != 0 && !placeholder {
			return false
		}
	}
	for target := range links {
		if !regular[target] {
			return false
		}
	}
	return ctx.Err() == nil && len(regular) > 0
}

// FilesByPath follows even the last symlink. Only for ambiguous paths,
// index the original symlinks once. A link target may itself be an alias
// outside the set of directories listed in the APK database.
func apkSymlinks(ctx context.Context, resolver file.Resolver) map[string]string {
	links := make(map[string]string)
	for loc := range resolver.AllLocations(ctx) {
		if ctx.Err() != nil {
			continue // drain the producer before closing the image
		}
		meta, err := resolver.FileMetadataByLocation(loc)
		if err != nil || meta.FileInfo == nil || meta.Mode()&fs.ModeSymlink == 0 || meta.LinkDestination == "" {
			continue
		}
		dest := meta.LinkDestination
		if !path.IsAbs(dest) {
			dest = path.Join(path.Dir(loc.RealPath), dest)
		}
		links[loc.RealPath] = dest
	}
	return links
}

// Resolve directory links without following the leaf itself. A repeated
// directory link (including a link into its own subtree) is ambiguous.
func resolveAPKParents(record string, links map[string]string) string {
	seen := make(map[string]bool)
	for dir := path.Dir(record); dir != "/" && dir != "."; {
		dest, ok := links[dir]
		if !ok {
			dir = path.Dir(dir)
			continue
		}
		if seen[dir] {
			return ""
		}
		seen[dir] = true
		record = path.Join(dest, strings.TrimPrefix(record, dir))
		dir = path.Dir(record)
	}
	return record
}
