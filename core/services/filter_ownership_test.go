package services

import (
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	mapset "github.com/deckarep/golang-set/v2"
	instanceidhandlerv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/internal/syftmeta"
	"github.com/stretchr/testify/require"
)

func TestFilterSBOMDoesNotCarryFullInventoryOwnership(t *testing.T) {
	// Only the APK and the binary were opened. An APK-only view of this
	// runtime subset cannot establish who installed the binary.
	apk := syftPkg.Package{Name: "busybox", Version: "1.36.1-r5", Type: syftPkg.ApkPkg, Metadata: syftPkg.ApkDBEntry{Package: "busybox", InstalledSize: 900000, Files: []syftPkg.ApkFileRecord{{Path: "/bin/busybox"}}}}
	apk.SetID()
	// The RPM has a recorded non-zero installed size but its file list could not be read.
	rpm := syftPkg.Package{Name: "nodejs", Version: "16.20.2-1", Type: syftPkg.RpmPkg, Metadata: syftPkg.RpmDBEntry{Name: "nodejs", Size: 90000}}
	rpm.SetID()
	node := syftPkg.Package{Name: "node", Version: "18.0.0", Type: syftPkg.BinaryPkg, Locations: file.NewLocationSet(file.NewLocation("/usr/bin/node")), CPEs: []cpe.CPE{cpe.Must("cpe:2.3:a:nodejs:node.js:18.0.0:*:*:*:*:*:*:*", cpe.GeneratedSource)}}
	node.SetID()
	busyFile := file.NewCoordinates("/bin/busybox", "")
	nodeFile := file.NewCoordinates("/usr/bin/node", "")
	rpmDB := file.NewCoordinates("/var/lib/rpm/rpmdb.sqlite", "")
	s := sbom.SBOM{Artifacts: sbom.Artifacts{
		Packages: syftPkg.NewCollection(apk, rpm, node), LinuxDistribution: &linux.Release{ID: "wolfi"},
		FileMetadata: map[file.Coordinates]file.Metadata{busyFile: {}, nodeFile: {}, rpmDB: {}},
	}, Source: source.Description{Metadata: source.DirectoryMetadata{Path: "/test"}}, Relationships: []artifact.Relationship{
		{From: apk, To: busyFile, Type: artifact.ContainsRelationship},
		{From: node, To: nodeFile, Type: artifact.EvidentByRelationship},
		{From: rpm, To: rpmDB, Type: artifact.EvidentByRelationship},
	}}
	doc, err := syftmeta.ToDomain(s)
	require.NoError(t, err)
	input := domain.SBOM{Name: "full", Content: doc, Annotations: map[string]string{
		domain.APKOwnershipAnnotation: domain.APKOwnershipSizeChecked,
	}}
	id, err := instanceidhandlerv1.GenerateInstanceIDFromString("apiVersion-apps/v1/namespace-default/kind-Deployment/name-probe/containerName-probe")
	require.NoError(t, err)
	filtered, err := filterSBOM(input, id, "wlid://cluster-x/namespace-default/deployment-probe", mapset.NewSet("/bin/busybox", "/usr/bin/node"), map[string]string{}, helpersv1.Full)
	require.NoError(t, err)
	names := func(s domain.SBOM) []string {
		var out []string
		for _, p := range s.Content.Artifacts {
			out = append(out, p.Type+":"+p.Name)
		}
		return out
	}
	require.ElementsMatch(t, []string{"apk:busybox", "rpm:nodejs", "binary:node"}, names(input))
	require.ElementsMatch(t, []string{"apk:busybox", "binary:node"}, names(filtered))
	require.Contains(t, filtered.Annotations, helpersv1.InstanceIDMetadataKey)
	require.NotContains(t, filtered.Annotations, domain.APKOwnershipAnnotation)
	require.NotNil(t, filtered.FullInventory)
	require.Same(t, input.Content, filtered.FullInventory.Content)
}
