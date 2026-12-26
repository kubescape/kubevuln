package v1

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/linux"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/internal/syftmeta"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nodeBinaryAt is Node.js as the binary classifier reports it at path.
func nodeBinaryAt(ver, path string) syftPkg.Package {
	p := syftPkg.Package{
		Name:      "node",
		Version:   ver,
		Type:      syftPkg.BinaryPkg,
		PURL:      "pkg:generic/node@" + ver,
		Locations: file.NewLocationSet(file.NewLocation(path)),
		CPEs:      []cpe.CPE{cpe.Must("cpe:2.3:a:nodejs:node.js:"+ver+":*:*:*:*:*:*:*", cpe.GeneratedSource)},
	}
	p.SetID()
	return p
}

// rpmWithoutFileList is an RPM that installed size bytes but whose file list the SBOM
// does not have (syft drops it when it cannot read it from the RPM database).
func rpmWithoutFileList(name, ver string, size int) syftPkg.Package {
	p := syftPkg.Package{Name: name, Version: ver, Type: syftPkg.RpmPkg, Metadata: syftPkg.RpmDBEntry{Name: name, Version: ver, Size: size}}
	p.SetID()
	return p
}

// rhelSBOM is the SBOM kubevuln stores for a RHEL 9.4 image holding pkgs.
func rhelSBOM(t *testing.T, pkgs ...syftPkg.Package) domain.SBOM {
	t.Helper()
	s := sbom.SBOM{
		Artifacts: sbom.Artifacts{
			Packages:          syftPkg.NewCollection(pkgs...),
			LinuxDistribution: &linux.Release{ID: "rhel", VersionID: "9.4", Name: "Red Hat Enterprise Linux"},
		},
		Source: source.Description{Metadata: source.DirectoryMetadata{Path: "/test"}},
	}
	b, err := json.Marshal(syftjson.ToFormatModel(s, syftjson.EncoderConfig{}))
	require.NoError(t, err)
	var doc v1beta1.SyftDocument
	require.NoError(t, json.Unmarshal(b, &doc))
	return domain.SBOM{Name: "rhel-image", Content: &doc}
}

// CVE-2024-27983 is published for node.js before 18.20.4, by CPE only: no RPM or
// Red Hat record names an unowned binary.
func nodeCVEProvider() vulnerability.Provider {
	return mock.VulnerabilityProvider(vulnerability.Vulnerability{
		PackageName: "node.js",
		Constraint:  version.MustGetConstraint("< 18.20.4", version.UnknownFormat),
		Reference:   vulnerability.Reference{ID: "CVE-2024-27983", Namespace: "nvd:cpe"},
		CPEs:        []cpe.CPE{cpe.Must("cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "")},
	})
}

func scanBinaryReport(t *testing.T, mode config.CVEMatchingMode, s domain.SBOM) domain.CVEManifest {
	t.Helper()
	g := NewGrypeAdapter("", mode, []string{"redhat", "wolfi", "echo", "alpine"})
	g.store, g.dbStatus = nodeCVEProvider(), &vulnerability.ProviderStatus{}
	report, err := g.ScanSBOM(context.Background(), s)
	require.NoError(t, err)
	return report
}

func scanIDs(t *testing.T, mode config.CVEMatchingMode, s domain.SBOM) []string {
	t.Helper()
	report := scanBinaryReport(t, mode, s)
	var ids []string
	for _, m := range report.Content.Matches {
		ids = append(ids, m.Vulnerability.ID+" "+m.Artifact.Name+" "+m.Artifact.Version)
	}
	return ids
}

func TestGrypeAdapter_AdaptiveMatchesUnownedBinariesByCPE(t *testing.T) {
	bash := rpmOwning("bash", "5.1.8-9.el9", "/usr/bin/bash")
	found := []string{"CVE-2024-27983 node 18.0.0"}

	t.Run("a binary no RPM owns is matched by CPE", func(t *testing.T) {
		s := rhelSBOM(t, bash, nodeBinaryAt("18.0.0", "/usr/local/bin/node"))
		assert.Equal(t, found, scanIDs(t, config.CVEMatchingAdaptive, s))
		assert.Equal(t, found, scanIDs(t, config.CVEMatchingOn, s), "on: as before")
		assert.Empty(t, scanIDs(t, config.CVEMatchingOff, s), "off: no CPE matching at all")
	})

	t.Run("a binary an RPM owns stays without CPE matching", func(t *testing.T) {
		// The RPM's version differs, so removePackagesByOverlap keeps the binary.
		s := rhelSBOM(t, bash, rpmOwning("nodejs", "1:16.20.2-8.el9", "/usr/bin/node"), nodeBinaryAt("18.0.0", "/usr/bin/node"))
		require.Equal(t, found, scanIDs(t, config.CVEMatchingOn, s), "precondition: the binary reaches the matchers")
		assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, s))
	})

	t.Run("without RPM file lists, no binary is matched by CPE", func(t *testing.T) {
		// Owned and unowned binaries cannot be told apart, so the trusted vendor's
		// feed is relied on, as #1304 intended.
		s := rhelSBOM(t, rpmWithoutFileList("bash", "5.1.8-9.el9", 7_738_000), nodeBinaryAt("18.0.0", "/usr/local/bin/node"))
		require.Equal(t, found, scanIDs(t, config.CVEMatchingOn, s), "precondition: the binary reaches the matchers")
		assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, s))
	})
	t.Run("with one RPM's file list missing, no binary is matched by CPE", func(t *testing.T) {
		// bash lists its files, but the nodejs RPM that installed /usr/bin/node has
		// none in the SBOM: the binary may be Red Hat's backported build.
		s := rhelSBOM(t, bash, rpmWithoutFileList("nodejs", "1:16.20.2-8.el9", 52_000_000), nodeBinaryAt("18.0.0", "/usr/bin/node"))
		require.Equal(t, found, scanIDs(t, config.CVEMatchingOn, s), "precondition: the binary reaches the matchers")
		assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, s))
	})

	t.Run("a binary without a location is not matched by CPE", func(t *testing.T) {
		nowhere := nodeBinaryAt("18.0.0", "/usr/local/bin/node")
		nowhere.Locations = file.NewLocationSet()
		nowhere.SetID()
		s := rhelSBOM(t, bash, nowhere)
		require.Equal(t, found, scanIDs(t, config.CVEMatchingOn, s), "precondition: the binary reaches the matchers")
		assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, s))
	})

	t.Run("an RPM that installed nothing needs no file list", func(t *testing.T) {
		// basesystem and gpg-pubkey own no files: installed size 0.
		s := rhelSBOM(t, bash, rpmWithoutFileList("basesystem", "11-13.el9", 0), nodeBinaryAt("18.0.0", "/usr/local/bin/node"))
		assert.Equal(t, found, scanIDs(t, config.CVEMatchingAdaptive, s))
	})
}

func TestAdaptiveRuntimeUsesFullInventory(t *testing.T) {
	node := nodeBinaryAt("18.0.0", "/usr/local/bin/node")
	bash := rpmOwning("bash", "5.1.8-9.el9", "/usr/bin/bash")
	full := rhelSBOM(t, bash, node)
	filtered := rhelSBOM(t, node)
	filtered.Annotations = map[string]string{helpersv1.InstanceIDMetadataKey: "runtime"}
	assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, filtered), "a subset alone cannot establish ownership")
	filtered.FullInventory = &full
	want := scanIDs(t, config.CVEMatchingAdaptive, full)
	require.NotEmpty(t, want)
	assert.Equal(t, want, scanIDs(t, config.CVEMatchingAdaptive, filtered))

	// A package missing from the runtime subset may own this same binary.
	full = rhelSBOM(t, bash, rpmOwning("nodejs", "16.0", "/usr/local/bin/node"), node)
	assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, filtered))
}

// The SBOMs above keep the OS packages' file lists and installed sizes. StripSBOM removes
// both and leaves the relationships syft made from the lists.
func TestGrypeAdapter_AdaptiveMatchesUnownedBinariesInStrippedSBOM(t *testing.T) {
	apkOwning := func(name, ver, path string) syftPkg.Package {
		p := syftPkg.Package{Name: name, Version: ver, Type: syftPkg.ApkPkg, Metadata: syftPkg.ApkDBEntry{Package: name, Version: ver, InstalledSize: 900_000, Files: []syftPkg.ApkFileRecord{{Path: path}}}}
		p.SetID()
		return p
	}
	listlessDeb := syftPkg.Package{Name: "nodejs", Version: "16.20.2-1", Type: syftPkg.DebPkg, Metadata: syftPkg.DpkgDBEntry{Package: "nodejs", Version: "16.20.2-1", InstalledSize: 90_000}}
	listlessDeb.SetID()
	listlessRPM := rpmWithoutFileList("nodejs", "1:16.20.2-8.el9", 52_000_000)
	bash := rpmOwning("bash", "5.1.8-9.el9", "/usr/bin/bash")
	busybox := apkOwning("busybox", "1.36.1-r5", "/bin/busybox")
	listlessAPK := syftPkg.Package{Name: "vendor-runtime", Type: syftPkg.ApkPkg, Metadata: syftPkg.ApkDBEntry{Package: "vendor-runtime", InstalledSize: 90_000}}
	listlessAPK.SetID()
	// An unpacked JDK is a binary with relationships to its own files. That does not make it owned.
	ownFiles := nodeBinaryAt("18.0.0", "/opt/node/bin/node")
	ownFiles.Metadata = syftPkg.JavaVMInstallation{Files: []string{"/opt/node/bin/node"}}
	found := []string{"CVE-2024-27983 node 18.0.0"}

	for name, tc := range map[string]struct {
		distro string
		pkgs   []syftPkg.Package
		want   []string
	}{
		"a binary no APK owns is matched by CPE": {"wolfi", []syftPkg.Package{busybox, nodeBinaryAt("18.0.0", "/usr/local/bin/node")}, found},
		"a binary that lists its own files is":   {"wolfi", []syftPkg.Package{busybox, ownFiles}, found},
		"a binary an APK owns is not":            {"wolfi", []syftPkg.Package{busybox, apkOwning("nodejs-16", "16.20.2-r0", "/usr/bin/node"), nodeBinaryAt("18.0.0", "/usr/bin/node")}, nil},
		// Another package's relationship must not make up for the list that is missing.
		"an APK without its file list leaves ownership unknown":              {"wolfi", []syftPkg.Package{busybox, listlessAPK, nodeBinaryAt("18.0.0", "/usr/bin/node")}, nil},
		"a binary owned by an RPM without a file list is not":                {"rhel", []syftPkg.Package{bash, listlessRPM, nodeBinaryAt("18.0.0", "/usr/bin/node")}, nil},
		"a binary owned by an RPM without a file list next to an APK is not": {"wolfi", []syftPkg.Package{busybox, listlessRPM, nodeBinaryAt("18.0.0", "/usr/bin/node")}, nil},
		"a binary owned by a deb without a file list next to an APK is not":  {"wolfi", []syftPkg.Package{busybox, listlessDeb, nodeBinaryAt("18.0.0", "/usr/bin/node")}, nil},
		// It cannot be told from the RPM's binary above.
		"a binary no RPM owns is not": {"rhel", []syftPkg.Package{bash, nodeBinaryAt("18.0.0", "/usr/local/bin/node")}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s := sbom.SBOM{
				Artifacts: sbom.Artifacts{Packages: syftPkg.NewCollection(tc.pkgs...), LinuxDistribution: &linux.Release{ID: tc.distro}},
				Source:    source.Description{Metadata: source.DirectoryMetadata{Path: "/test"}},
			}
			for _, p := range tc.pkgs {
				if owner, ok := p.Metadata.(syftPkg.FileOwner); ok {
					for _, f := range owner.OwnedFiles() {
						s.Relationships = append(s.Relationships, artifact.Relationship{From: p, To: file.NewCoordinates(f, ""), Type: artifact.ContainsRelationship})
					}
				}
			}
			v1beta1.StripSBOM(&s)
			doc, err := syftmeta.ToDomain(s)
			require.NoError(t, err)
			stripped := domain.SBOM{Name: "stripped", Content: doc}
			assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, stripped), "legacy relationships cannot establish that the original record was complete")
			if len(tc.want) > 0 {
				stripped.Annotations = map[string]string{domain.APKOwnershipAnnotation: domain.APKOwnershipSizeChecked}
			}

			require.Equal(t, found, scanIDs(t, config.CVEMatchingOn, stripped), "precondition: the binary reaches the matchers")
			assert.Equal(t, tc.want, scanIDs(t, config.CVEMatchingAdaptive, stripped))
			if len(tc.want) > 0 {
				stripped.Annotations[domain.SBOMImportSource] = "oci-attestation-v1"
				assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, stripped), "an import cannot assert local inventory checks")
				delete(stripped.Annotations, domain.SBOMImportSource)
				full := stripped
				full.Annotations = map[string]string{domain.APKOwnershipAnnotation: domain.APKOwnershipSizeChecked}
				stripped.Annotations[helpersv1.InstanceIDMetadataKey] = "runtime"
				assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, stripped), "filtered inventories cannot prove ownership")
				delete(stripped.Annotations, domain.APKOwnershipAnnotation)
				stripped.FullInventory = &full
				checked := scanBinaryReport(t, config.CVEMatchingAdaptive, stripped)
				assert.Equal(t, domain.APKOwnershipSizeChecked, checked.Annotations[domain.APKOwnershipAnnotation])
				assert.Equal(t, tc.want, scanIDs(t, config.CVEMatchingAdaptive, stripped))
				full.Annotations = nil
				assert.Empty(t, scanIDs(t, config.CVEMatchingAdaptive, stripped))
				unchecked := scanBinaryReport(t, config.CVEMatchingAdaptive, stripped)
				assert.Equal(t, map[string]bool{"pkg:generic/node@18.0.0": true}, unchecked.UncheckedBinaryPURLs)
				report := scanBinaryReport(t, config.CVEMatchingAdaptive, full)
				assert.Equal(t, domain.APKOwnershipUnknown, report.Annotations[domain.APKOwnershipAnnotation])
			}
		})
	}
}

func TestGrypeAdapter_AdaptiveMatchesUnownedBinariesInGeneratedSBOM(t *testing.T) {
	node := []byte("\x7fELF\x00node.js/v18.0.0\x00")
	found := []string{"CVE-2024-27983 node 18.0.0"}
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()

	// Syft resolves both the shell symlink and its target to /bin/busybox.
	shellFiles := func(size string) map[string][]byte {
		return map[string][]byte{
			"etc/os-release": []byte("ID=alpine\nNAME=Alpine Linux\nVERSION_ID=3.23.0\n"),
			"lib/apk/db/installed": []byte("P:busybox\nV:1.37.0-r0\nA:x86_64\nI:7\no:busybox\nF:bin\nR:busybox\n\n" +
				"P:busybox-binsh\nV:1.37.0-r0\nA:x86_64\nI:" + size + "\no:busybox\nF:bin\nR:sh\n\n"),
			"bin/busybox":        []byte("busybox"),
			"usr/local/bin/node": node,
		}
	}

	for name, tc := range map[string]struct {
		files    map[string][]byte
		links    map[string]string
		on       []string
		adaptive []string
	}{
		"a binary no APK owns is matched by CPE": {
			files: map[string][]byte{
				"etc/os-release":       []byte("ID=wolfi\nNAME=Wolfi\nVERSION_ID=20230201\n"),
				"lib/apk/db/installed": []byte("P:busybox\nV:1.36.1-r5\nA:x86_64\nI:7\no:busybox\nF:bin\nR:busybox\n\n"),
				"bin/busybox":          []byte("busybox"),
				"usr/local/bin/node":   node,
			},
			on:       found,
			adaptive: found,
		},
		"a file in a linked directory still contributes its regular bytes": {
			files: map[string][]byte{
				"etc/os-release":       []byte("ID=alpine\nNAME=Alpine Linux\nVERSION_ID=3.23.0\n"),
				"lib/apk/db/installed": []byte("P:tool\nV:1-r0\nA:x86_64\nI:4\nF:bin\nR:tool\n\n"),
				"usr/bin/tool":         []byte("tool"),
				"usr/local/bin/node":   node,
			},
			links:    map[string]string{"bin": "/usr/bin"},
			on:       found,
			adaptive: found,
		},
		"a regular file reached through two linked directories still counts": {
			files: map[string][]byte{
				"etc/os-release":       []byte("ID=alpine\nNAME=Alpine Linux\nVERSION_ID=3.23.0\n"),
				"lib/apk/db/installed": []byte("P:tool\nV:1-r0\nA:x86_64\nI:4\nF:bin\nR:tool\n\n"),
				"opt/bin/tool":         []byte("tool"),
				"usr/local/bin/node":   node,
			},
			links:    map[string]string{"bin": "/usr/bin", "usr/bin": "/opt/bin"},
			on:       found,
			adaptive: found,
		},
		"abuild records one byte for an empty regular file": {
			files: map[string][]byte{
				"etc/os-release":       []byte("ID=alpine\nNAME=Alpine Linux\nVERSION_ID=3.23.0\n"),
				"lib/apk/db/installed": []byte("P:marker\nV:1-r0\nA:x86_64\nI:1\nF:etc\nR:marker\n\n"),
				"etc/marker":           {},
				"usr/local/bin/node":   node,
			},
			on:       found,
			adaptive: found,
		},
		"a shell link and its target belong to different APKs": {
			files:    shellFiles("1"),
			links:    map[string]string{"bin/sh": "/bin/busybox"},
			on:       found,
			adaptive: found,
		},
		"a shell link cannot explain other missing bytes": {
			files: shellFiles("8192"),
			links: map[string]string{"bin/sh": "/bin/busybox"},
			on:    found,
		},
		"a one-byte installed APK without file records leaves ownership unknown": {
			files: map[string][]byte{
				"etc/os-release": []byte("ID=wolfi\nNAME=Wolfi\nVERSION_ID=20230201\n"),
				"lib/apk/db/installed": []byte("P:busybox\nV:1.36.1-r5\nA:x86_64\nI:7\no:busybox\nF:bin\nR:busybox\n\n" +
					"P:vendor-runtime\nV:18.0.0-r0\nA:x86_64\nI:1\no:vendor-runtime\n\n"),
				"bin/busybox":  []byte("busybox"),
				"usr/bin/node": node,
			},
			on: found,
		},
		"one remaining file cannot account for an installed binary": {
			files: map[string][]byte{
				"etc/os-release":       []byte("ID=wolfi\nNAME=Wolfi\nVERSION_ID=20230201\n"),
				"lib/apk/db/installed": []byte("P:vendor-runtime\nV:18.0.0-r0\nA:x86_64\nI:" + strconv.Itoa(len(node)+1) + "\no:vendor-runtime\nF:usr/bin\nR:helper\n\n"),
				"usr/bin/helper":       []byte("x"),
				"usr/bin/node":         node,
			},
			on: found,
		},
		"a zero-size package may legitimately own no files": {
			files: map[string][]byte{
				"etc/os-release": []byte("ID=wolfi\nNAME=Wolfi\nVERSION_ID=20230201\n"),
				"lib/apk/db/installed": []byte("P:busybox\nV:1.36.1-r5\nA:x86_64\nI:7\no:busybox\nF:bin\nR:busybox\n\n" +
					"P:empty\nV:1.0-r0\nA:x86_64\nI:0\no:empty\n\n"),
				"bin/busybox":        []byte("busybox"),
				"usr/local/bin/node": node,
			},
			on:       found,
			adaptive: found,
		},
		// syft itself leaves out a binary that is in an OS package's file list.
		"a binary an APK owns is not in the SBOM": {
			files: map[string][]byte{
				"etc/os-release":       []byte("ID=wolfi\nNAME=Wolfi\nVERSION_ID=20230201\n"),
				"lib/apk/db/installed": []byte("P:app\nV:1.0-r0\nA:x86_64\nI:90000000\no:app\nF:usr/bin\nR:node\n\n"),
				"usr/bin/node":         node,
			},
		},
		// The nodejs deb installed /usr/bin/node, but its md5sums file is not in the image.
		"a binary owned by a deb without a file list is not": {
			files: map[string][]byte{
				"etc/os-release": []byte("ID=echo\nNAME=Echo\nVERSION_ID=1\n"),
				"var/lib/dpkg/status": []byte("Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nInstalled-Size: 13000\nVersion: 2.41-12+e1\n\n" +
					"Package: nodejs\nStatus: install ok installed\nArchitecture: amd64\nInstalled-Size: 90000\nVersion: 18.0.0-1+e5\n\n"),
				"var/lib/dpkg/info/libc6.md5sums": []byte("d41d8cd98f00b204e9800998ecf8427e  usr/lib/libc.so.6\n"),
				"usr/lib/libc.so.6":               []byte("libc"),
				"usr/bin/node":                    node,
			},
			on: found,
		},
	} {
		t.Run(name, func(t *testing.T) {
			img, err := crane.Image(tc.files)
			require.NoError(t, err)
			if len(tc.links) != 0 {
				var buf bytes.Buffer
				tw := tar.NewWriter(&buf)
				for name, target := range tc.links {
					require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777}))
				}
				require.NoError(t, tw.Close())
				layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
				})
				require.NoError(t, err)
				img, err = mutate.AppendLayers(img, layer)
				require.NoError(t, err)
			}
			ref := strings.TrimPrefix(server.URL, "http://") + "/app:v1"
			require.NoError(t, crane.Push(img, ref))

			s, err := NewSyftAdapter(time.Minute, 512<<20, 20<<20, false, nil).CreateSBOM(context.Background(), "app", "", ref, domain.RegistryOptions{InsecureUseHTTP: true})
			require.NoError(t, err)
			require.NotNil(t, s.Content)

			if len(tc.links) != 0 && len(tc.adaptive) == 0 {
				require.NotContains(t, s.Annotations, domain.APKOwnershipAnnotation)
			}
			if len(tc.adaptive) > 0 {
				require.Contains(t, s.Annotations, domain.APKOwnershipAnnotation)
				tooLarge, err := NewSyftAdapter(time.Minute, 512<<20, 1, false, nil).CreateSBOM(t.Context(), "app", "", ref, domain.RegistryOptions{InsecureUseHTTP: true})
				require.NoError(t, err)
				require.Equal(t, helpersv1.TooLarge, tooLarge.Status)
				require.Nil(t, tooLarge.Content)
				assert.NotContains(t, tooLarge.Annotations, domain.APKOwnershipAnnotation)
			}
			require.Equal(t, tc.on, scanIDs(t, config.CVEMatchingOn, s), "precondition: what reaches the matchers")
			assert.Equal(t, tc.adaptive, scanIDs(t, config.CVEMatchingAdaptive, s))
		})
	}
}
