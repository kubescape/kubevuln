package v1

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/linux"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/core/domain"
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

func scanIDs(t *testing.T, mode config.CVEMatchingMode, s domain.SBOM) []string {
	t.Helper()
	g := NewGrypeAdapter("", mode, []string{"redhat", "wolfi", "echo"})
	g.store, g.dbStatus = nodeCVEProvider(), &vulnerability.ProviderStatus{}
	report, err := g.ScanSBOM(context.Background(), s)
	require.NoError(t, err)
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

// The SBOMs above keep the OS packages' file lists. The ones CreateSBOM returns do not:
// StripSBOM removes them.
func TestGrypeAdapter_AdaptiveMatchesUnownedBinariesInGeneratedSBOM(t *testing.T) {
	node := []byte("\x7fELF\x00node.js/v18.0.0\x00")
	found := []string{"CVE-2024-27983 node 18.0.0"}
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()

	for name, tc := range map[string]struct {
		files map[string][]byte
		want  []string
	}{
		"a binary no APK owns is matched by CPE": {
			files: map[string][]byte{
				"etc/os-release":       []byte("ID=wolfi\nNAME=Wolfi\nVERSION_ID=20230201\n"),
				"lib/apk/db/installed": []byte("P:busybox\nV:1.36.1-r5\nA:x86_64\nI:900000\no:busybox\nF:bin\nR:busybox\n\n"),
				"bin/busybox":          []byte("busybox"),
				"usr/local/bin/node":   node,
			},
			want: found,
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
		},
	} {
		t.Run(name, func(t *testing.T) {
			img, err := crane.Image(tc.files)
			require.NoError(t, err)
			ref := strings.TrimPrefix(server.URL, "http://") + "/app:v1"
			require.NoError(t, crane.Push(img, ref))

			s, err := NewSyftAdapter(time.Minute, 512<<20, 20<<20, false, nil).CreateSBOM(context.Background(), "app", "", ref, domain.RegistryOptions{InsecureUseHTTP: true})
			require.NoError(t, err)
			require.NotNil(t, s.Content)

			require.Equal(t, found, scanIDs(t, config.CVEMatchingOn, s), "precondition: the binary reaches the matchers")
			assert.Equal(t, tc.want, scanIDs(t, config.CVEMatchingAdaptive, s))
		})
	}
}
