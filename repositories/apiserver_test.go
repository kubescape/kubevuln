package repositories

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akyoto/cache"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/internal/tools"
	sev1beta1 "github.com/kubescape/kubevuln/pkg/securityexception/v1beta1"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	spdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	metav1validation "k8s.io/apimachinery/pkg/apis/meta/v1/validation"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/dynamic"
	fakedynamic "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/retry"
)

const name = "k8s.gcr.io-kube-proxy-sha256-c1b13"

func TestAPIServerStore_GetCVE(t *testing.T) {
	type args struct {
		ctx                context.Context
		name               string
		SBOMCreatorVersion string
		CVEScannerVersion  string
		CVEDBVersion       string
	}
	tests := []struct {
		name         string
		args         args
		cve          domain.CVEManifest
		wantEmptyCVE bool
	}{
		{
			"valid CVE is retrieved",
			args{
				ctx:  context.TODO(),
				name: name,
			},
			domain.CVEManifest{
				Name: name,
				Annotations: map[string]string{
					"foo": "bar",
				},
				Content: &v1beta1.GrypeDocument{},
			},
			false,
		},
		{
			"CVEScannerVersion mismatch",
			args{
				ctx:               context.TODO(),
				name:              name,
				CVEScannerVersion: "v1.1.0",
			},
			domain.CVEManifest{
				Name:              name,
				CVEScannerVersion: "v1.0.0",
				Content:           &v1beta1.GrypeDocument{},
			},
			true,
		},
		{
			"CVEDBVersion mismatch",
			args{
				ctx:          context.TODO(),
				name:         name,
				CVEDBVersion: "v1.1.0",
			},
			domain.CVEManifest{
				Name:         name,
				CVEDBVersion: "v1.0.0",
				Content:      &v1beta1.GrypeDocument{},
			},
			true,
		},
		{
			"empty name",
			args{
				ctx:          context.TODO(),
				name:         "",
				CVEDBVersion: "v1.1.0",
			},
			domain.CVEManifest{
				Name:         "",
				CVEDBVersion: "v1.0.0",
				Content:      &v1beta1.GrypeDocument{},
			},
			true,
		},
	}
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := NewFakeAPIServerStorage("kubescape")
			_, err := a.GetCVE(tt.args.ctx, tt.args.name, tt.args.SBOMCreatorVersion, tt.args.CVEScannerVersion, tt.args.CVEDBVersion)
			require.NoError(t, err)
			tt.args.ctx = context.WithValue(tt.args.ctx, domain.WorkloadKey{}, workload)
			err = a.StoreCVE(tt.args.ctx, tt.cve, false)
			require.NoError(t, err)
			gotCve, _ := a.GetCVE(tt.args.ctx, tt.args.name, tt.args.SBOMCreatorVersion, tt.args.CVEScannerVersion, tt.args.CVEDBVersion)
			if !tt.wantEmptyCVE {
				assert.NotNil(t, gotCve.Content)
				assert.Equal(t, "bar", gotCve.Annotations["foo"])
			}
		})
	}
}

func TestAPIServerStore_UpdateCVE(t *testing.T) {
	ctx := context.TODO()
	a := NewFakeAPIServerStorage("kubescape")
	cvep := domain.CVEManifest{
		Name: name,
		Content: &v1beta1.GrypeDocument{
			Descriptor_: v1beta1.Descriptor{
				Version: "v1.0.0",
			},
		},
	}
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)
	err := a.StoreCVE(ctx, cvep, true)
	require.NoError(t, err)
	cvep.Content.Descriptor_.Version = "v1.1.0"
	err = a.StoreCVE(ctx, cvep, true)
	assert.NoError(t, err)
	got, err := a.GetCVE(ctx, name, "", "", "")
	require.NoError(t, err)
	assert.Equal(t, got.Content.Descriptor_.Version, "v1.1.0")
}

func TestAPIServerStore_CVEReportTimestampRoundTrip(t *testing.T) {
	t1 := time.Date(2026, time.October, 15, 10, 11, 12, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	createdAt := metav1.NewTime(t1.Add(-30 * 24 * time.Hour))
	for _, withRelevancy := range []bool{false, true} {
		for _, legacy := range []bool{false, true} {
			t.Run(fmt.Sprintf("relevant=%t/legacy=%t", withRelevancy, legacy), func(t *testing.T) {
				ctx := context.Background()
				clientset := newFakeStorageClientset()
				a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
				manifests := a.StorageClient.VulnerabilityManifests(a.Namespace)
				cve := domain.CVEManifest{
					Name:               name,
					SBOMCreatorVersion: "syft-1",
					CVEScannerName:     "grype",
					CVEScannerVersion:  "grype-1",
					CVEDBVersion:       "db-1",
					Annotations: map[string]string{
						helpersv1.ToolVersionMetadataKey: "syft-1",
						"retained-annotation":            "original",
					},
					Labels: map[string]string{"retained-label": "original"},
					Content: &v1beta1.GrypeDocument{
						Descriptor_: v1beta1.Descriptor{Version: "first-report"},
					},
				}
				if !legacy {
					// Storage normalizes the same instant to UTC on the wire.
					cve.ReportCreatedAt = t1.In(time.FixedZone("scan-worker", 5*60*60+30*60))
				}
				require.NoError(t, a.StoreCVE(ctx, cve, withRelevancy))
				stored, err := manifests.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				wire, err := json.Marshal(stored)
				require.NoError(t, err)
				if legacy {
					assert.Contains(t, string(wire), `"createdAt":null`)
				} else {
					assert.Contains(t, string(wire), `"createdAt":"2026-10-15T10:11:12Z"`)
				}
				var roundTripped v1beta1.VulnerabilityManifest
				require.NoError(t, json.Unmarshal(wire, &roundTripped))
				// The fake apiserver does not assign Kubernetes identity fields. Seed
				// them explicitly to verify that later report writes retain them.
				roundTripped.UID = "existing-manifest-uid"
				roundTripped.CreationTimestamp = createdAt
				_, err = manifests.Update(ctx, &roundTripped, metav1.UpdateOptions{})
				require.NoError(t, err)

				cached, err := a.GetCVE(ctx, name, "syft-1", "grype-1", "db-1")
				require.NoError(t, err)
				require.NotNil(t, cached.Content)
				assert.True(t, cve.ReportCreatedAt.Equal(cached.ReportCreatedAt))
				assert.Equal(t, *cve.Content, *cached.Content)
				// A cache-only rewrite must not manufacture an evaluation time,
				// including when the stored report predates this field.
				require.NoError(t, a.StoreCVE(ctx, cached, withRelevancy))
				stored, err = manifests.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				assert.True(t, cve.ReportCreatedAt.Equal(stored.Spec.Metadata.Report.CreatedAt.Time))

				cve.ReportCreatedAt = t2
				cve.CVEDBVersion = "db-2"
				cve.Content = &v1beta1.GrypeDocument{
					Descriptor_: v1beta1.Descriptor{Version: "second-report"},
					Matches: []v1beta1.Match{{
						Vulnerability: v1beta1.Vulnerability{
							VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-new-evaluation"},
						},
					}},
				}
				cve.Annotations = map[string]string{"new-annotation": "updated"}
				cve.Labels = map[string]string{"new-label": "updated"}
				require.NoError(t, a.StoreCVE(ctx, cve, withRelevancy))
				stored, err = manifests.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				assert.Equal(t, roundTripped.UID, stored.UID)
				assert.Equal(t, createdAt, stored.CreationTimestamp)
				assert.True(t, t2.Equal(stored.Spec.Metadata.Report.CreatedAt.Time))
				assert.Equal(t, *cve.Content, stored.Spec.Payload)
				assert.Equal(t, withRelevancy, stored.Spec.Metadata.WithRelevancy)
				assert.Equal(t, v1beta1.VulnerabilityManifestToolMeta{
					Name: "grype", Version: "grype-1", DatabaseVersion: "db-2",
				}, stored.Spec.Metadata.Tool)
				assert.Equal(t, "original", stored.Annotations["retained-annotation"])
				assert.Equal(t, "updated", stored.Annotations["new-annotation"])
				assert.Equal(t, "original", stored.Labels["retained-label"])
				assert.Equal(t, "updated", stored.Labels["new-label"])
				contextLabel := helpersv1.ContextMetadataKeyNonFiltered
				if withRelevancy {
					contextLabel = helpersv1.ContextMetadataKeyFiltered
				}
				assert.Equal(t, contextLabel, stored.Labels[helpersv1.ContextMetadataKey])
				rescanned, err := a.GetCVE(ctx, name, "syft-1", "grype-1", "db-2")
				require.NoError(t, err)
				assert.True(t, t2.Equal(rescanned.ReportCreatedAt))
				require.NotNil(t, rescanned.Content)
				assert.Equal(t, *cve.Content, *rescanned.Content)
			})
		}
	}
}

func TestAPIServerStore_GetSBOM(t *testing.T) {
	type args struct {
		ctx                context.Context
		name               string
		SBOMCreatorVersion string
	}
	tests := []struct {
		name                    string
		args                    args
		sbom                    domain.SBOM
		wantErr                 error
		wantEmptySBOM           bool
		wantSBOMCreatorVersion  string
		checkSBOMCreatorVersion bool
	}{
		{
			"valid SBOM is retrieved",
			args{
				ctx:  context.TODO(),
				name: name,
			},
			domain.SBOM{
				Name:    name,
				Content: &v1beta1.SyftDocument{},
			},
			nil,
			false,
			"",
			false,
		},
		{
			"invalid timestamp, SBOM is still retrieved",
			args{
				ctx:  context.TODO(),
				name: name,
			},
			domain.SBOM{
				Name:    name,
				Content: &v1beta1.SyftDocument{},
			},
			nil,
			false,
			"",
			false,
		},
		{
			// The stored manifest predates the version the caller wants: content it was
			// never validated against would otherwise be served as if it were current.
			"SBOMCreatorVersion mismatch, manifest older than requested",
			args{
				ctx:                context.TODO(),
				name:               name,
				SBOMCreatorVersion: "v1.1.0",
			},
			domain.SBOM{
				Name:               name,
				SBOMCreatorVersion: "v1.0.0",
				Content:            &v1beta1.SyftDocument{},
			},
			domain.ErrOutdatedSBOM,
			false,
			"v1.0.0",
			true,
		},
		{
			// The stored manifest is newer than the caller's version, e.g. written by a
			// different-versioned replica during a rolling deploy/rollback of the same
			// image slug. The caller's own version has no compatibility guarantee with it
			// either, so this must be discarded exactly like the older-manifest case (#768).
			"SBOMCreatorVersion mismatch, manifest newer than requested",
			args{
				ctx:                context.TODO(),
				name:               name,
				SBOMCreatorVersion: "v1.0.0",
			},
			domain.SBOM{
				Name:               name,
				SBOMCreatorVersion: "v1.1.0",
				Content:            &v1beta1.SyftDocument{},
			},
			domain.ErrOutdatedSBOM,
			false,
			"v1.1.0",
			true,
		},
		{
			// On a match, the returned SBOMCreatorVersion must be what the manifest actually
			// records, not merely echo the caller's requested value back (#768).
			"SBOMCreatorVersion match",
			args{
				ctx:                context.TODO(),
				name:               name,
				SBOMCreatorVersion: "v1.2.3",
			},
			domain.SBOM{
				Name:               name,
				SBOMCreatorVersion: "v1.2.3",
				Content:            &v1beta1.SyftDocument{},
			},
			nil,
			false,
			"v1.2.3",
			true,
		},
		{
			"empty name",
			args{
				ctx:                context.TODO(),
				name:               "",
				SBOMCreatorVersion: "v1.1.0",
			},
			domain.SBOM{
				Name:               "",
				SBOMCreatorVersion: "v1.0.0",
				Content:            &v1beta1.SyftDocument{},
			},
			nil,
			true,
			"",
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := NewFakeAPIServerStorage("kubescape")
			_, err := a.GetSBOM(tt.args.ctx, tt.args.name, tt.args.SBOMCreatorVersion)
			require.NoError(t, err)
			err = a.StoreSBOM(tt.args.ctx, tt.sbom, false)
			require.NoError(t, err)
			gotSBOM, err := a.GetSBOM(tt.args.ctx, tt.args.name, tt.args.SBOMCreatorVersion)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			if (gotSBOM.Content == nil) != tt.wantEmptySBOM {
				t.Errorf("GetSBOM() gotSBOM.Content = %v, wantEmptySBOM %v", gotSBOM.Content, tt.wantEmptySBOM)
				return
			}
			if tt.checkSBOMCreatorVersion {
				require.Equal(t, tt.wantSBOMCreatorVersion, gotSBOM.SBOMCreatorVersion,
					"GetSBOM() must return the manifest's own recorded version, not the caller's requested one")
			}
		})
	}
}

func TestAPIServerStore_parseSeverities(t *testing.T) {
	nginxCVECriticalSeveritiesNumber := int64(72)
	nginxCVEHighSeveritiesNumber := int64(128)
	nginxCVEMediumSeveritiesNumber := int64(98)
	nginxCVELowSeveritiesNumber := int64(56)
	nginxCVENegligibleSeveritiesNumber := int64(102)
	nginxCVEUnknownSeveritiesNumber := int64(0)

	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	severities := parseSeverities(cveManifest, cveManifest, false)
	assert.Equal(t, nginxCVECriticalSeveritiesNumber, severities.Critical.All)
	assert.Equal(t, nginxCVEHighSeveritiesNumber, severities.High.All)
	assert.Equal(t, nginxCVEMediumSeveritiesNumber, severities.Medium.All)
	assert.Equal(t, nginxCVELowSeveritiesNumber, severities.Low.All)
	assert.Equal(t, nginxCVENegligibleSeveritiesNumber, severities.Negligible.All)
	assert.Equal(t, nginxCVEUnknownSeveritiesNumber, severities.Unknown.All)

	assert.Equal(t, int64(0), severities.Critical.Relevant)
	assert.Equal(t, int64(0), severities.High.Relevant)
	assert.Equal(t, int64(0), severities.Medium.Relevant)
	assert.Equal(t, int64(0), severities.Low.Relevant)
	assert.Equal(t, int64(0), severities.Negligible.Relevant)
	assert.Equal(t, int64(0), severities.Unknown.Relevant)

	severities = parseSeverities(cveManifest, cveManifest, true)
	assert.Equal(t, nginxCVECriticalSeveritiesNumber, severities.Critical.All)
	assert.Equal(t, nginxCVEHighSeveritiesNumber, severities.High.All)
	assert.Equal(t, nginxCVEMediumSeveritiesNumber, severities.Medium.All)
	assert.Equal(t, nginxCVELowSeveritiesNumber, severities.Low.All)
	assert.Equal(t, nginxCVENegligibleSeveritiesNumber, severities.Negligible.All)
	assert.Equal(t, nginxCVEUnknownSeveritiesNumber, severities.Unknown.All)

	assert.Equal(t, nginxCVECriticalSeveritiesNumber, severities.Critical.Relevant)
	assert.Equal(t, nginxCVEHighSeveritiesNumber, severities.High.Relevant)
	assert.Equal(t, nginxCVEMediumSeveritiesNumber, severities.Medium.Relevant)
	assert.Equal(t, nginxCVELowSeveritiesNumber, severities.Low.Relevant)
	assert.Equal(t, nginxCVENegligibleSeveritiesNumber, severities.Negligible.Relevant)
	assert.Equal(t, nginxCVEUnknownSeveritiesNumber, severities.Unknown.Relevant)
}

func TestAPIServerStore_parseVulnerabilitiesComponents(t *testing.T) {
	namespace := "namespace"

	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	res := parseVulnerabilitiesComponents(cveManifest, cveManifest, namespace, false)
	assert.Equal(t, res.ImageVulnerabilitiesObj.Name, cveManifest.Name)
	assert.Equal(t, res.ImageVulnerabilitiesObj.Namespace, namespace)
	assert.Equal(t, res.WorkloadVulnerabilitiesObj.Name, "")
	assert.Equal(t, res.WorkloadVulnerabilitiesObj.Namespace, "")

	res = parseVulnerabilitiesComponents(cveManifest, cveManifest, namespace, true)
	assert.Equal(t, res.ImageVulnerabilitiesObj.Name, cveManifest.Name)
	assert.Equal(t, res.ImageVulnerabilitiesObj.Namespace, namespace)
	assert.Equal(t, res.WorkloadVulnerabilitiesObj.Name, cveManifest.Name)
	assert.Equal(t, res.WorkloadVulnerabilitiesObj.Namespace, namespace)
}

func TestAPIServerStore_StoreCVESummary_ReferencesStorageNamespace(t *testing.T) {
	for _, workloadNamespace := range []string{"application", "custom-storage", ""} {
		t.Run(workloadNamespace, func(t *testing.T) {
			a := NewFakeAPIServerStorage("custom-storage")
			workload := domain.ScanCommand{ImageSlug: "image", ContainerName: "app"}
			if workloadNamespace != "" {
				workload.Wlid = "wlid://cluster-test/namespace-" + workloadNamespace + "/deployment-app"
			}
			ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
			ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1))
			cve := domain.CVEManifest{Name: "image", Content: &v1beta1.GrypeDocument{}}
			cvep := domain.CVEManifest{Name: "runtime", Content: &v1beta1.GrypeDocument{}}
			require.NoError(t, a.StoreCVE(ctx, cve, false))
			require.NoError(t, a.StoreCVE(ctx, cvep, true))
			// Exercise both creation and the existing-object update path.
			for _, withRelevancy := range []bool{false, true} {
				require.NoError(t, a.StoreCVESummary(ctx, cve, cvep, withRelevancy))
				summary, err := a.GetCVESummary(ctx)
				require.NoError(t, err)
				require.NotNil(t, summary)
				wantNamespace := workloadNamespace
				if wantNamespace == "" {
					wantNamespace = a.Namespace
				}
				assert.Equal(t, wantNamespace, summary.Namespace)
				ref := summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj
				assert.Equal(t, a.Namespace, ref.Namespace)
				_, err = a.StorageClient.VulnerabilityManifests(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
				require.NoError(t, err)
				if withRelevancy {
					ref = summary.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj
					assert.Equal(t, a.Namespace, ref.Namespace)
					_, err = a.StorageClient.VulnerabilityManifests(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
					require.NoError(t, err)
				}
			}
		})
	}
}

// func TestAPIServerStore_storeCVESummary(t *testing.T) {
// 	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
// 	a := NewFakeAPIServerStorage("namespace")

// 	err := a.StoreCVESummary(context.TODO(), cveManifest, cveManifest, false)
// 	assert.Equal(t, nil, err, "1 StoreCVESummary")

// 	err = a.StoreCVESummary(context.TODO(), cveManifest, cveManifest, true)
// 	assert.Equal(t, nil, err, "2 StoreCVESummary")
// }

func TestAPIServerStore_storeVEX(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// Test first store and read
	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	assert.Equal(t, err, nil)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	assert.Equal(t, err, nil)
	assert.NotEqual(t, vexContainer, nil)
	assert.Equal(t, vexContainer.Name, cveManifest.Name)

	relevant := 0
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Status == v1beta1.Status(vex.StatusAffected) {
			relevant++
		}
	}
	all := len(vexContainer.Spec.Statements)

	// First store should have all the CVEs and the relevant ones
	assert.Equal(t, len(cveManifestFiltered.Content.Matches), relevant)
	assert.Equal(t, len(cveManifest.Content.Matches), all)

	// Test second store and read (update)
	cveManifestFiltered2 := tools.FileToCVEManifest("testdata/nginx-cve-filtered-2.json")

	err = a.StoreVEX(ctx, cveManifest, cveManifestFiltered2, false)
	assert.Equal(t, err, nil)

	vexContainer, err = a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	assert.Equal(t, err, nil)

	relevant2 := 0
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Status == v1beta1.Status(vex.StatusAffected) {
			relevant2++
		}
	}

	// Second should have one more relevant CVE than the first one
	assert.Equal(t, relevant+1, relevant2)
}

func TestAPIServerStore_storeVEX_ignoredMatches_append(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	// Inject an IgnoredMatch into the original cveManifest
	cveManifest.Content.IgnoredMatches = append(cveManifest.Content.IgnoredMatches, v1beta1.IgnoredMatch{
		Match: v1beta1.Match{
			Vulnerability: v1beta1.Vulnerability{
				VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
					ID:         "CVE-IGNORE-TEST",
					DataSource: "GHSA-IGNORE-TEST",
				},
			},
			Artifact: v1beta1.GrypePackage{
				Name:    "ignored-package",
				Version: "1.0",
			},
		},
	})

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	assert.NoError(t, err)

	// Inject a second IgnoredMatch to trigger updateVEX and verify it correctly handles new ignored matches
	// and preserves existing ones
	cveManifest.Content.IgnoredMatches = append(cveManifest.Content.IgnoredMatches, v1beta1.IgnoredMatch{
		Match: v1beta1.Match{
			Vulnerability: v1beta1.Vulnerability{
				VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
					ID:         "CVE-IGNORE-TEST-2",
					DataSource: "GHSA-IGNORE-TEST-2",
				},
			},
			Artifact: v1beta1.GrypePackage{
				Name:    "ignored-package-2",
				Version: "2.0",
			},
		},
	})

	// Second call triggers the updateVEX path
	err = a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	assert.NoError(t, err)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	assert.NoError(t, err)
	assert.NotNil(t, vexContainer)

	var foundIgnored1, foundIgnored2 bool
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Vulnerability.Name == "CVE-IGNORE-TEST" {
			foundIgnored1 = true
			assert.Equal(t, v1beta1.Status(vex.StatusNotAffected), stmt.Status)
			assert.Equal(t, v1beta1.Justification(vex.VulnerableCodeNotPresent), stmt.Justification)
			assert.Equal(t, "Vulnerability was ignored by an external VEX document or scanner configuration", stmt.ImpactStatement)
		}
		if stmt.Vulnerability.Name == "CVE-IGNORE-TEST-2" {
			foundIgnored2 = true
			assert.Equal(t, v1beta1.Status(vex.StatusNotAffected), stmt.Status)
			assert.Equal(t, v1beta1.Justification(vex.VulnerableCodeNotPresent), stmt.Justification)
			assert.Equal(t, "Vulnerability was ignored by an external VEX document or scanner configuration", stmt.ImpactStatement)
		}
	}
	assert.True(t, foundIgnored1, "First IgnoredMatch should be preserved in the VEX document during update")
	assert.True(t, foundIgnored2, "Second IgnoredMatch should be included in the VEX document during update")
}

func TestBuildIgnoredVEXAssessmentMap_DistinguishesVulnerabilityAndPURL(t *testing.T) {
	cve := &domain.CVEManifest{
		Content: &v1beta1.GrypeDocument{
			IgnoredMatches: []v1beta1.IgnoredMatch{
				{
					Match: v1beta1.Match{
						Vulnerability: v1beta1.Vulnerability{
							VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
								ID: "A",
							},
						},
						Artifact: v1beta1.GrypePackage{
							PURL: "BC",
						},
					},
					AppliedIgnoreRules: []v1beta1.IgnoreRule{{
						SourceKind:      "SecurityException",
						Justification:   "justification-A",
						ImpactStatement: "impact-A",
					}},
				},
				{
					Match: v1beta1.Match{
						Vulnerability: v1beta1.Vulnerability{
							VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
								ID: "AB",
							},
						},
						Artifact: v1beta1.GrypePackage{
							PURL: "C",
						},
					},
					AppliedIgnoreRules: []v1beta1.IgnoreRule{{
						SourceKind:      "SecurityException",
						Justification:   "justification-AB",
						ImpactStatement: "impact-AB",
					}},
				},
			},
		},
	}

	ignoredMap := buildIgnoredVEXAssessmentMap(cve)

	assessmentA, ok := ignoredMap[vexStatementKey{name: "A", purl: "BC"}]
	require.True(t, ok)

	assert.Equal(t, v1beta1.Justification("justification-A"), assessmentA.justification)
	assert.Equal(t, "impact-A", assessmentA.impactStatement)

	assessmentAB, ok := ignoredMap[vexStatementKey{name: "AB", purl: "C"}]
	require.True(t, ok)

	assert.Equal(t, v1beta1.Justification("justification-AB"), assessmentAB.justification)
	assert.Equal(t, "impact-AB", assessmentAB.impactStatement)
}

func TestAPIServerStore_storeVEX_ignoredMatchesDoNotCollide(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	// Keep the test completely focused on the two synthetic ignored matches.
	cveManifest.Content.Matches = nil
	cveManifest.Content.IgnoredMatches = nil
	cveManifestFiltered.Content.Matches = nil
	cveManifestFiltered.Content.IgnoredMatches = nil

	// These two (vulnerability, PURL) pairs collide when represented as
	// Vulnerability.ID + Artifact.PURL:
	//
	//   A  + BC = ABC
	//   AB + C  = ABC
	//
	// A composite key must keep these two findings distinct.
	cveManifest.Content.IgnoredMatches = []v1beta1.IgnoredMatch{
		{
			Match: v1beta1.Match{
				Vulnerability: v1beta1.Vulnerability{
					VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
						ID:         "A",
						DataSource: "https://example.test/A",
					},
				},
				Artifact: v1beta1.GrypePackage{
					PURL: "BC",
				},
			},
			AppliedIgnoreRules: []v1beta1.IgnoreRule{{
				Vulnerability:   "A",
				SourceKind:      "SecurityException",
				SourceName:      "SecurityException/default/A",
				SourceNamespace: "default",
				FixState:        string(sev1beta1.VulnerabilityStatusNotAffected),
				Justification:   "justification-A",
				ImpactStatement: "impact-A",
			}},
		},
		{
			Match: v1beta1.Match{
				Vulnerability: v1beta1.Vulnerability{
					VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
						ID:         "AB",
						DataSource: "https://example.test/AB",
					},
				},
				Artifact: v1beta1.GrypePackage{
					PURL: "C",
				},
			},
			AppliedIgnoreRules: []v1beta1.IgnoreRule{{
				Vulnerability:   "AB",
				SourceKind:      "SecurityException",
				SourceName:      "SecurityException/default/AB",
				SourceNamespace: "default",
				FixState:        string(sev1beta1.VulnerabilityStatusNotAffected),
				Justification:   "justification-AB",
				ImpactStatement: "impact-AB",
			}},
		},
	}

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// First call creates the VEX document with both ignored statements.
	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)

	// Change the filtered manifest before the second call so StoreVEX
	// must execute the update path instead of treating the scan as a no-op.
	secondFiltered := cveManifestFiltered
	secondFiltered.Content = &v1beta1.GrypeDocument{
		Matches: []v1beta1.Match{
			{
				Vulnerability: v1beta1.Vulnerability{
					VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
						ID:         "CVE-UPDATE-TRIGGER",
						DataSource: "https://example.test/CVE-UPDATE-TRIGGER",
					},
				},
				Artifact: v1beta1.GrypePackage{
					PURL: "pkg:deb/example/update-trigger@1.0",
				},
			},
		},
		IgnoredMatches: cveManifestFiltered.Content.IgnoredMatches,
	}

	// Second call must execute updateVEX. The ignored-match map is rebuilt
	// during this update, which is the path where the composite-key bug occurs.
	err = a.StoreVEX(ctx, cveManifest, secondFiltered, false)
	require.NoError(t, err)

	vexContainer, err := a.StorageClient.
		OpenVulnerabilityExchangeContainers(a.Namespace).
		Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, vexContainer)

	var statementA, statementAB *v1beta1.Statement

	for i := range vexContainer.Spec.Statements {
		stmt := &vexContainer.Spec.Statements[i]

		switch {
		case stmt.Vulnerability.Name == "A" &&
			statementHasPURL(stmt.Products, "BC"):
			statementA = stmt

		case stmt.Vulnerability.Name == "AB" &&
			statementHasPURL(stmt.Products, "C"):
			statementAB = stmt
		}
	}

	require.NotNil(t, statementA, "statement for A/BC should exist")
	require.NotNil(t, statementAB, "statement for AB/C should exist")

	// The assessments must remain associated with their own
	// (vulnerability, PURL) pair. With the old concatenated-string
	// lookup, A/BC and AB/C both resolve to the same key: "ABC".
	assert.Equal(t, "justification-A", string(statementA.Justification))
	assert.Equal(t, "impact-A", statementA.ImpactStatement)

	assert.Equal(t, "justification-AB", string(statementAB.Justification))
	assert.Equal(t, "impact-AB", statementAB.ImpactStatement)
}

func TestAPIServerStore_storeVEX_preservesSecurityExceptionSemantics(t *testing.T) {
	ignoredMatches := []v1beta1.IgnoredMatch{
		{
			Match: v1beta1.Match{
				Vulnerability: v1beta1.Vulnerability{
					VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-NOT-AFFECTED", DataSource: "https://example.test/CVE-NOT-AFFECTED"},
				},
				Artifact: v1beta1.GrypePackage{PURL: "pkg:deb/debian/not-affected@1.0"},
			},
			AppliedIgnoreRules: []v1beta1.IgnoreRule{{
				Vulnerability:   "CVE-NOT-AFFECTED",
				SourceKind:      "SecurityException",
				SourceName:      "SecurityException/default/not-affected",
				SourceNamespace: "default",
				FixState:        string(sev1beta1.VulnerabilityStatusNotAffected),
				Justification:   "component is compiled without the vulnerable feature",
				ImpactStatement: "runtime path is unreachable in this deployment",
			}},
		},
		{
			Match: v1beta1.Match{
				Vulnerability: v1beta1.Vulnerability{
					VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-FIXED", DataSource: "https://example.test/CVE-FIXED"},
				},
				Artifact: v1beta1.GrypePackage{PURL: "pkg:deb/debian/fixed@2.0"},
			},
			AppliedIgnoreRules: []v1beta1.IgnoreRule{{
				Vulnerability:   "CVE-FIXED",
				SourceKind:      "SecurityException",
				SourceName:      "SecurityException/default/fixed",
				SourceNamespace: "default",
				FixState:        string(sev1beta1.VulnerabilityStatusFixed),
				Justification:   "patch validated in downstream image build",
				ImpactStatement: "rolled out via golden base image",
			}},
		},
		{
			Match: v1beta1.Match{
				Vulnerability: v1beta1.Vulnerability{
					VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-AFFECTED", DataSource: "https://example.test/CVE-AFFECTED"},
				},
				Artifact: v1beta1.GrypePackage{PURL: "pkg:deb/debian/affected@3.0"},
			},
			AppliedIgnoreRules: []v1beta1.IgnoreRule{{
				Vulnerability:   "CVE-AFFECTED",
				SourceKind:      "SecurityException",
				SourceName:      "SecurityException/default/affected",
				SourceNamespace: "default",
				FixState:        string(sev1beta1.VulnerabilityStatusAffected),
				// For an affected entry, buildIgnoreRules repurposes Justification/ImpactStatement
				// to carry response/actionStatement instead of their usual not_affected meaning
				// (see adapters/v1/securityexception.go's buildIgnoreRules).
				Justification:   "will_not_fix",
				ImpactStatement: "Compensating controls limit exposure, reviewed by security lead",
			}},
		},
	}

	cveManifest := domain.CVEManifest{
		Name: name,
		Annotations: map[string]string{
			helpersv1.ImageIDMetadataKey: "registry.k8s.io/coredns/coredns:v1.10.1",
		},
		Content: &v1beta1.GrypeDocument{
			IgnoredMatches: ignoredMatches,
		},
	}
	cveManifestFiltered := cveManifest
	cveManifestFiltered.Content = &v1beta1.GrypeDocument{
		IgnoredMatches: append([]v1beta1.IgnoredMatch(nil), ignoredMatches...),
	}

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)
	err = a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err, "updateVEX should preserve the same SecurityException-derived semantics")

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	got := map[string]v1beta1.Statement{}
	for _, stmt := range vexContainer.Spec.Statements {
		got[stmt.Vulnerability.Name] = stmt
	}

	require.Contains(t, got, "CVE-NOT-AFFECTED")
	assert.Equal(t, v1beta1.Status(vex.StatusNotAffected), got["CVE-NOT-AFFECTED"].Status)
	assert.Equal(t, v1beta1.Justification("component is compiled without the vulnerable feature"), got["CVE-NOT-AFFECTED"].Justification)
	assert.Equal(t, "runtime path is unreachable in this deployment", got["CVE-NOT-AFFECTED"].ImpactStatement)
	assert.Empty(t, got["CVE-NOT-AFFECTED"].ActionStatement)
	assert.Empty(t, got["CVE-NOT-AFFECTED"].StatusNotes)

	require.Contains(t, got, "CVE-FIXED")
	assert.Equal(t, v1beta1.Status(sev1beta1.VulnerabilityStatusFixed), got["CVE-FIXED"].Status)
	assert.Empty(t, got["CVE-FIXED"].Justification)
	assert.Empty(t, got["CVE-FIXED"].ImpactStatement)
	assert.Empty(t, got["CVE-FIXED"].ActionStatement)
	assert.Equal(t, "justification: patch validated in downstream image build; impact: rolled out via golden base image", got["CVE-FIXED"].StatusNotes)

	require.Contains(t, got, "CVE-AFFECTED")
	assert.Equal(t, v1beta1.Status(vex.StatusAffected), got["CVE-AFFECTED"].Status)
	assert.Empty(t, got["CVE-AFFECTED"].Justification)
	assert.Empty(t, got["CVE-AFFECTED"].ImpactStatement)
	assert.Equal(t, "Compensating controls limit exposure, reviewed by security lead", got["CVE-AFFECTED"].ActionStatement,
		"the author's own actionStatement must surface, not the generic securityExceptionAcceptedRiskAction fallback (#866)")
	assert.Equal(t, "response: will_not_fix", got["CVE-AFFECTED"].StatusNotes)
}

// TestAPIServerStore_storeVEX_affectedFallsBackWithoutRepurposedProvenance guards the fallback
// path in affectedActionStatement/affectedStatusNotes: a rule with FixState=="affected" but no
// repurposed ImpactStatement/Justification (e.g. a manifest cached from before #866's fix, or a
// rule some other future writer produces without populating them) must still get the generic,
// always-valid action statement instead of an empty one.
func TestAPIServerStore_storeVEX_affectedFallsBackWithoutRepurposedProvenance(t *testing.T) {
	ignoredMatches := []v1beta1.IgnoredMatch{
		{
			Match: v1beta1.Match{
				Vulnerability: v1beta1.Vulnerability{
					VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-AFFECTED-LEGACY", DataSource: "https://example.test/CVE-AFFECTED-LEGACY"},
				},
				Artifact: v1beta1.GrypePackage{PURL: "pkg:deb/debian/affected-legacy@1.0"},
			},
			AppliedIgnoreRules: []v1beta1.IgnoreRule{{
				Vulnerability:   "CVE-AFFECTED-LEGACY",
				SourceKind:      "SecurityException",
				SourceName:      "SecurityException/default/affected-legacy",
				SourceNamespace: "default",
				FixState:        string(sev1beta1.VulnerabilityStatusAffected),
			}},
		},
	}

	cveManifest := domain.CVEManifest{
		Name: "legacy-affected-manifest",
		Annotations: map[string]string{
			helpersv1.ImageIDMetadataKey: "registry.k8s.io/coredns/coredns:v1.10.1",
		},
		Content: &v1beta1.GrypeDocument{IgnoredMatches: ignoredMatches},
	}
	cveManifestFiltered := cveManifest
	cveManifestFiltered.Content = &v1beta1.GrypeDocument{
		IgnoredMatches: append([]v1beta1.IgnoredMatch(nil), ignoredMatches...),
	}

	a := NewFakeAPIServerStorage("kubescape")
	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	require.NoError(t, a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false))

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	require.Len(t, vexContainer.Spec.Statements, 1)
	stmt := vexContainer.Spec.Statements[0]
	assert.Equal(t, v1beta1.Status(vex.StatusAffected), stmt.Status)
	assert.Equal(t, securityExceptionAcceptedRiskAction, stmt.ActionStatement)
	assert.Empty(t, stmt.StatusNotes)
}

// TestAPIServerStore_storeVEX_updateRestoresNotAffected guards against a regression where
// updateVEX only ever promoted statements to "affected" and never reset them back to
// "not_affected" once the corresponding CVE/package pair stopped being relevant.
func TestAPIServerStore_storeVEX_updateRestoresNotAffected(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")
	require.NotEmpty(t, cveManifestFiltered.Content.Matches)

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// First store makes the filtered CVEs "affected".
	require.NoError(t, a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false))

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	affectedBefore := 0
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Status == v1beta1.Status(vex.StatusAffected) {
			affectedBefore++
		}
	}
	assert.Equal(t, len(cveManifestFiltered.Content.Matches), affectedBefore)

	// Second store with an empty filtered manifest: none of the CVEs are relevant anymore,
	// so every previously "affected" statement should revert to "not_affected".
	emptyFiltered := cveManifestFiltered
	emptyContent := *cveManifestFiltered.Content
	emptyContent.Matches = nil
	emptyFiltered.Content = &emptyContent

	require.NoError(t, a.StoreVEX(ctx, cveManifest, emptyFiltered, false))

	vexContainer, err = a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	affectedAfter := 0
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Status == v1beta1.Status(vex.StatusAffected) {
			affectedAfter++
		}
		assert.Empty(t, stmt.ActionStatement, "not_affected statement %q must not carry an action_statement", stmt.Vulnerability.Name)
	}
	assert.Equal(t, 0, affectedAfter, "statements that are no longer relevant should be reset to not_affected")
}

// TestAPIServerStore_storeVEX_duplicateLocalStatementsBothUpdated guards against a regression
// where buildLocalVexStatementIndex's map[vexStatementKey]int kept only the last statement
// index for a (vulnerability, PURL) key, so mark-affected/mark-ignored only touched one of two
// duplicate local statements sharing that key. Such duplicates predate the ID/Name-swap
// normalization above and can still exist in already-persisted VEX documents.
func TestAPIServerStore_storeVEX_duplicateLocalStatementsBothUpdated(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")
	require.NotEmpty(t, cveManifestFiltered.Content.Matches)

	a := NewFakeAPIServerStorage("kubescape")
	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	require.NoError(t, a.StoreVEX(ctx, cveManifest, domain.CVEManifest{Name: cveManifest.Name}, false))

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.NotEmpty(t, vexContainer.Spec.Statements)

	// Simulate a pre-existing document with a duplicate local statement for the same
	// (vulnerability, PURL) key as the first statement.
	dup := *vexContainer.Spec.Statements[0].DeepCopy()
	vexContainer.Spec.Statements = append(vexContainer.Spec.Statements, dup)
	_, err = a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Update(context.Background(), vexContainer, metav1.UpdateOptions{})
	require.NoError(t, err)

	targetName := dup.Vulnerability.Name
	targetPURL := dup.Products[0].Subcomponents[0].ID

	filtered := domain.CVEManifest{
		Name: cveManifest.Name,
		Content: &v1beta1.GrypeDocument{
			Matches: []v1beta1.Match{},
		},
	}
	for _, m := range cveManifest.Content.Matches {
		if m.Vulnerability.ID == targetName && m.Artifact.PURL == targetPURL {
			filtered.Content.Matches = append(filtered.Content.Matches, m)
		}
	}
	require.NotEmpty(t, filtered.Content.Matches, "expected to find the duplicated match in the source manifest")

	require.NoError(t, a.StoreVEX(ctx, cveManifest, filtered, false))

	vexContainerAfterUpdate, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	affectedCount := 0
	for _, s := range vexContainerAfterUpdate.Spec.Statements {
		if s.Vulnerability.Name == targetName && statementHasPURL(s.Products, targetPURL) {
			if s.Status == v1beta1.Status(vex.StatusAffected) {
				affectedCount++
			}
		}
	}
	assert.Equal(t, 2, affectedCount, "both duplicate local statements sharing the key must be promoted to affected")
}

func TestAPIServerStore_storeVEX_noopUpdatePreservesMetadata(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")
	cveManifestFiltered2 := tools.FileToCVEManifest("testdata/nginx-cve-filtered-2.json")

	clientset := newFakeStorageClientset()
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	require.NoError(t, a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false))

	initial, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	initialVersion := initial.Spec.Version
	initialID := initial.Spec.ID
	initialLastUpdated := initial.Spec.LastUpdated

	updateCalls := 0
	clientset.PrependReactor("update", "openvulnerabilityexchangecontainers", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		return false, nil, nil
	})

	require.NoError(t, a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false))

	unchanged, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	assert.Equal(t, 0, updateCalls, "no-op rescans must not issue a storage update")
	assert.Equal(t, initialVersion, unchanged.Spec.Version, "no-op rescans must not bump the VEX version")
	assert.Equal(t, initialID, unchanged.Spec.ID, "no-op rescans must preserve the canonical VEX ID")
	assert.Equal(t, initialLastUpdated, unchanged.Spec.LastUpdated, "no-op rescans must preserve LastUpdated")

	require.NoError(t, a.StoreVEX(ctx, cveManifest, cveManifestFiltered2, false))

	changed, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	assert.Equal(t, initialVersion+1, changed.Spec.Version, "changed rescans must still bump the VEX version")
	assert.NotEqual(t, initialID, changed.Spec.ID, "changed rescans must still recalculate the canonical VEX ID")
}

// TestAPIServerStore_storeVEX_affectedStatementsHaveActionStatement guards against a regression
// where markRelevantVulnerabilitiesAsAffectedInVex set an "affected" status without also setting
// an ActionStatement, which the storage API type comments require for that status.
func TestAPIServerStore_storeVEX_affectedStatementsHaveActionStatement(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	require.NotEmpty(t, cveManifestFiltered.Content.Matches)

	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	assert.Equal(t, err, nil)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	assert.Equal(t, err, nil)

	foundAffected := false
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Status == v1beta1.Status(vex.StatusAffected) {
			foundAffected = true
			assert.NotEmpty(t, stmt.ActionStatement, "affected statement %q must carry an action_statement", stmt.Vulnerability.Name)
			assert.Empty(t, stmt.ImpactStatement, "affected statement %q must not carry an impact_statement", stmt.Vulnerability.Name)
		}
	}
	require.True(t, foundAffected, "expected at least one affected statement in test fixture")
}

// TestAPIServerStore_storeVEX_updatePreservesFieldMapping guards against a regression where
// updateVEX swapped Vulnerability.ID and Vulnerability.Name for statements appended during an
// update, while createVEX used the opposite (correct) mapping for the very same match data.
func TestAPIServerStore_storeVEX_updatePreservesFieldMapping(t *testing.T) {
	cveManifestFull := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	require.NotEmpty(t, cveManifestFull.Content.Matches)
	require.Greater(t, len(cveManifestFull.Content.Matches), 1)

	// First store only a subset of the matches, so the remaining match(es) are appended
	// later via the update path rather than the create path.
	cveManifestSubset := cveManifestFull
	subsetMatches := make([]v1beta1.Match, len(cveManifestFull.Content.Matches)-1)
	copy(subsetMatches, cveManifestFull.Content.Matches[:len(cveManifestFull.Content.Matches)-1])
	subsetContent := *cveManifestFull.Content
	subsetContent.Matches = subsetMatches
	cveManifestSubset.Content = &subsetContent

	lastMatch := cveManifestFull.Content.Matches[len(cveManifestFull.Content.Matches)-1]

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// Create with the subset of matches.
	require.NoError(t, a.StoreVEX(ctx, cveManifestSubset, cveManifestFiltered, false))

	vexContainerBeforeUpdate, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestSubset.Name, metav1.GetOptions{})
	require.NoError(t, err)
	statementCountBeforeUpdate := len(vexContainerBeforeUpdate.Spec.Statements)

	// Update with the full set of matches, causing updateVEX to append a new statement
	// for lastMatch via its "not found" branch.
	require.NoError(t, a.StoreVEX(ctx, cveManifestFull, cveManifestFiltered, false))

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestFull.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Greater(t, len(vexContainer.Spec.Statements), statementCountBeforeUpdate)

	var appended *v1beta1.Statement
	for i := range vexContainer.Spec.Statements {
		s := &vexContainer.Spec.Statements[i]
		if s.Vulnerability.Name == lastMatch.Vulnerability.ID && len(s.Products) > 0 && len(s.Products[0].Subcomponents) > 0 &&
			s.Products[0].Subcomponents[0].ID == lastMatch.Artifact.PURL {
			appended = s
			break
		}
	}
	require.NotNil(t, appended, "expected the statement appended during update to have Name == Vulnerability.ID and matching PURL, matching the create-path mapping")
	assert.Equal(t, lastMatch.Vulnerability.ID, appended.Vulnerability.Name)
	assert.Equal(t, lastMatch.Vulnerability.DataSource, appended.Vulnerability.ID)
}

// TestAPIServerStore_updateVEX_normalizesLegacyStatements guards against a regression where
// statements written with the pre-fix, swapped ID/Name mapping would no longer match the
// current Name-keyed dedup in updateVEX, causing every legacy statement to be duplicated
// (and left permanently un-promotable to "affected") on the next scan.
func TestAPIServerStore_updateVEX_normalizesLegacyStatements(t *testing.T) {
	cveManifestFull := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")
	require.NotEmpty(t, cveManifestFull.Content.Matches)

	a := NewFakeAPIServerStorage("kubescape")
	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	require.NoError(t, a.StoreVEX(ctx, cveManifestFull, cveManifestFiltered, false))

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestFull.Name, metav1.GetOptions{})
	require.NoError(t, err)
	statementCountAfterCreate := len(vexContainer.Spec.Statements)

	// Simulate a document written by the pre-fix update path: ID holds the CVE
	// identifier and Name holds the data source URL, the opposite of the current mapping.
	for i := range vexContainer.Spec.Statements {
		s := &vexContainer.Spec.Statements[i]
		s.Vulnerability.ID, s.Vulnerability.Name = s.Vulnerability.Name, s.Vulnerability.ID
	}
	_, err = a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Update(context.Background(), vexContainer, metav1.UpdateOptions{})
	require.NoError(t, err)

	// Re-running the same scan should normalize the legacy statements in place rather
	// than appending duplicates for each of them.
	require.NoError(t, a.StoreVEX(ctx, cveManifestFull, cveManifestFiltered, false))

	vexContainerAfterUpdate, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestFull.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, statementCountAfterCreate, len(vexContainerAfterUpdate.Spec.Statements))

	for _, s := range vexContainerAfterUpdate.Spec.Statements {
		assert.Contains(t, s.Vulnerability.ID, "://", "expected ID to hold the data source URL after normalization")
		assert.NotContains(t, s.Vulnerability.Name, "://", "expected Name to hold the CVE identifier after normalization")
	}
}

func TestAPIServerStore_updateVEX_doesNotNormalizeCorrectShapeWithNonURLDataSource(t *testing.T) {
	cveManifestFull := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")
	require.NotEmpty(t, cveManifestFull.Content.Matches)

	a := NewFakeAPIServerStorage("kubescape")
	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	require.NoError(t, a.StoreVEX(ctx, cveManifestFull, cveManifestFiltered, false))

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestFull.Name, metav1.GetOptions{})
	require.NoError(t, err)
	statementCountAfterCreate := len(vexContainer.Spec.Statements)

	// A correct-shape statement whose data source happens not to be a URL (ID holds
	// it verbatim) must not be mistaken for a legacy statement and swapped.
	for i := range vexContainer.Spec.Statements {
		vexContainer.Spec.Statements[i].Vulnerability.ID = "nvd"
	}
	_, err = a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Update(context.Background(), vexContainer, metav1.UpdateOptions{})
	require.NoError(t, err)

	require.NoError(t, a.StoreVEX(ctx, cveManifestFull, cveManifestFiltered, false))

	vexContainerAfterUpdate, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestFull.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, statementCountAfterCreate, len(vexContainerAfterUpdate.Spec.Statements))

	for _, s := range vexContainerAfterUpdate.Spec.Statements {
		assert.Equal(t, "nvd", s.Vulnerability.ID)
		assert.NotContains(t, s.Vulnerability.Name, "://")
	}
}

func TestAPIServerStore_updateVEX_mergesMetadataOnUpdate(t *testing.T) {
	cveManifestFull := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")
	require.NotEmpty(t, cveManifestFull.Content.Matches)

	a := NewFakeAPIServerStorage("kubescape")
	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// Create with initial annotations/labels preserving existing metadata
	if cveManifestFull.Annotations == nil {
		cveManifestFull.Annotations = make(map[string]string)
	}
	cveManifestFull.Annotations["keep-me"] = "init-val"
	cveManifestFull.Annotations["k1"] = "v1"

	if cveManifestFiltered.Annotations == nil {
		cveManifestFiltered.Annotations = make(map[string]string)
	}
	cveManifestFiltered.Annotations["keep-me"] = "init-val"
	cveManifestFiltered.Annotations["k1"] = "v1"

	if cveManifestFull.Labels == nil {
		cveManifestFull.Labels = make(map[string]string)
	}
	cveManifestFull.Labels["l1"] = "v2"

	if cveManifestFiltered.Labels == nil {
		cveManifestFiltered.Labels = make(map[string]string)
	}
	cveManifestFiltered.Labels["l1"] = "v2"

	require.NoError(t, a.StoreVEX(ctx, cveManifestFull, cveManifestFiltered, false))

	// Verify they are created correctly
	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestFull.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "v1", vexContainer.Annotations["k1"])
	assert.Equal(t, "v2", vexContainer.Labels["l1"])
	assert.Equal(t, "init-val", vexContainer.Annotations["keep-me"])

	// Update with new annotations/labels (omitting keep-me to verify merge retention)
	cveManifestFull.Annotations = map[string]string{"k1": "new-v1", "k2": "v2"}
	cveManifestFull.Labels = map[string]string{"l1": "new-v2", "l2": "v3"}
	cveManifestFiltered.Annotations = map[string]string{"k1": "new-v1", "k2": "v2"}
	cveManifestFiltered.Labels = map[string]string{"l1": "new-v2", "l2": "v3"}

	require.NoError(t, a.StoreVEX(ctx, cveManifestFull, cveManifestFiltered, false))

	// Verify they are merged on update
	vexContainerAfterUpdate, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifestFull.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "new-v1", vexContainerAfterUpdate.Annotations["k1"])
	assert.Equal(t, "v2", vexContainerAfterUpdate.Annotations["k2"])
	assert.Equal(t, "init-val", vexContainerAfterUpdate.Annotations["keep-me"])
	assert.Equal(t, "new-v2", vexContainerAfterUpdate.Labels["l1"])
	assert.Equal(t, "v3", vexContainerAfterUpdate.Labels["l2"])
}

func TestAPIServerStore_StoreCVESummaryStub(t *testing.T) {
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-kind/namespace-local-path-storage/deployment-local-path-provisioner",
		ContainerName: "local-path-provisioner",
	}
	stubCtx := func() context.Context {
		ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
		return context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	}

	t.Run("fresh create writes a zeroed summary with the status annotation", func(t *testing.T) {
		a := NewFakeAPIServerStorage("kubescape")
		ctx := stubCtx()

		require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.Incomplete))

		ns, err := GetCVESummaryK8sResourceNamespace(ctx)
		require.NoError(t, err)
		resourceName, err := GetCVESummaryK8sResourceName(ctx)
		require.NoError(t, err)

		got, err := a.StorageClient.VulnerabilityManifestSummaries(ns).Get(context.Background(), resourceName, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, helpersv1.Incomplete, got.Annotations[helpersv1.StatusMetadataKey])
		assert.Equal(t, workload.Wlid, got.Annotations[helpersv1.WlidMetadataKey])
		assert.Equal(t, "local-path-provisioner", got.Labels[helpersv1.RelatedNameMetadataKey])
		assert.Equal(t, helpersv1.ContextMetadataKeyNonFiltered, got.Labels[helpersv1.ContextMetadataKey])
		assert.False(t, summaryHasVulnerabilityData(got), "stub Spec should be empty")
	})

	t.Run("update over an existing stub refreshes the status, Spec stays empty", func(t *testing.T) {
		a := NewFakeAPIServerStorage("kubescape")
		ctx := stubCtx()

		require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.Incomplete))
		require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.TooLarge))

		ns, err := GetCVESummaryK8sResourceNamespace(ctx)
		require.NoError(t, err)
		resourceName, err := GetCVESummaryK8sResourceName(ctx)
		require.NoError(t, err)

		got, err := a.StorageClient.VulnerabilityManifestSummaries(ns).Get(context.Background(), resourceName, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, helpersv1.TooLarge, got.Annotations[helpersv1.StatusMetadataKey], "status should be refreshed")
		assert.False(t, summaryHasVulnerabilityData(got))
	})

	t.Run("update over a real summary preserves Spec and does not clobber its status", func(t *testing.T) {
		a := NewFakeAPIServerStorage("kubescape")
		ctx := stubCtx()

		ns, err := GetCVESummaryK8sResourceNamespace(ctx)
		require.NoError(t, err)
		resourceName, err := GetCVESummaryK8sResourceName(ctx)
		require.NoError(t, err)

		// Seed a real summary (non-zero severities) directly in storage
		real := &v1beta1.VulnerabilityManifestSummary{
			ObjectMeta: metav1.ObjectMeta{Name: resourceName},
			Spec: v1beta1.VulnerabilityManifestSummarySpec{
				Severities: v1beta1.SeveritySummary{
					High: v1beta1.VulnerabilityCounters{All: 3, Relevant: 1},
				},
			},
		}
		_, err = a.StorageClient.VulnerabilityManifestSummaries(ns).Create(context.Background(), real, metav1.CreateOptions{})
		require.NoError(t, err)

		require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.Incomplete))

		got, err := a.StorageClient.VulnerabilityManifestSummaries(ns).Get(context.Background(), resourceName, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, int64(3), got.Spec.Severities.High.All, "real Spec must be preserved")
		assert.NotEqual(t, helpersv1.Incomplete, got.Annotations[helpersv1.StatusMetadataKey], "real summary status must not be clobbered by the stub")
	})
}

// TestAPIServerStore_StoreCVESummaryStub_DoesNotUseMetadataGet guards the
// data-preservation guard in StoreCVESummaryStub: its retry-path Get must fetch
// the full object, not request ResourceVersion "metadata" (which kubescape/
// storage returns as an ObjectMeta-only object with a zeroed Spec). The fake
// clientset ignores GetOptions, so a behavioral test cannot reproduce the
// resulting data loss; only an assertion on the requested GetOptions can.
func TestAPIServerStore_StoreCVESummaryStub_DoesNotUseMetadataGet(t *testing.T) {
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-kind/namespace-local-path-storage/deployment-local-path-provisioner",
		ContainerName: "local-path-provisioner",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)

	ns, err := GetCVESummaryK8sResourceNamespace(ctx)
	require.NoError(t, err)
	resourceName, err := GetCVESummaryK8sResourceName(ctx)
	require.NoError(t, err)

	// Seed a real summary so the stub's Create returns AlreadyExists and the
	// retry-path Get executes.
	real := &v1beta1.VulnerabilityManifestSummary{
		ObjectMeta: metav1.ObjectMeta{Name: resourceName},
		Spec: v1beta1.VulnerabilityManifestSummarySpec{
			Severities: v1beta1.SeveritySummary{
				High: v1beta1.VulnerabilityCounters{All: 3, Relevant: 1},
			},
		},
	}
	_, err = wrapped.VulnerabilityManifestSummaries(ns).Create(context.Background(), real, metav1.CreateOptions{})
	require.NoError(t, err)

	require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.Incomplete))

	require.NotNil(t, wrapped.vulnSummaries[ns], "summary sub-client must have been exercised")
	require.Empty(t, wrapped.vulnSummaries[ns].getResourceVersion,
		"StoreCVESummaryStub must not request the metadata-only Get")
}

func TestAPIServerStore_enrichSummaryManifestObjectLabels(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		k8sResourceType      string
		k8sResourceGroup     string
		k8sResourceVersion   string
		k8sResourceName      string
		k8sResourceNamespace string
		labels               map[string]string
		workload             domain.ScanCommand
	}{
		{
			k8sResourceType:      "deployment",
			k8sResourceGroup:     "apps",
			k8sResourceVersion:   "v1",
			k8sResourceName:      "ccc",
			k8sResourceNamespace: "bbb",
			labels:               make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				InstanceID:    "",
				Wlid:          "wlid://cluster-aaa/namespace-bbb/deployment-ccc",
				ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
				ContainerName: "contName",
			},
		},
		{
			k8sResourceType:      "cronjob",
			k8sResourceGroup:     "batch",
			k8sResourceVersion:   "v1",
			k8sResourceName:      "123",
			k8sResourceNamespace: "456",
			labels:               make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				InstanceID:    "",
				Wlid:          "wlid://cluster-aaa/namespace-456/cronjob-123",
				ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
				ContainerName: "contNameCronJob",
			},
		},
		{
			k8sResourceType:      "job",
			k8sResourceGroup:     "batch",
			k8sResourceVersion:   "v1",
			k8sResourceName:      "anyJob",
			k8sResourceNamespace: "anyNamespaceJob",
			labels:               make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				InstanceID:    "",
				Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
				ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
				ContainerName: "anyJobContName",
			},
		},
		{
			k8sResourceType:      "rollout",
			k8sResourceGroup:     "",
			k8sResourceVersion:   "",
			k8sResourceName:      "frontend",
			k8sResourceNamespace: "prod",
			labels:               make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				InstanceID:    "",
				Wlid:          "wlid://cluster-aaa/namespace-prod/rollout-frontend",
				ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
				ContainerName: "contNameRollout",
			},
		},
		{
			k8sResourceType:      "",
			k8sResourceGroup:     "",
			k8sResourceVersion:   "",
			k8sResourceName:      "",
			k8sResourceNamespace: "",
			labels:               make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:          "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				ImageTag:           "registry.k8s.io/coredns/coredns:v1.10.1",
				ImageTagNormalized: "registry.k8s.io/coredns/coredns:v1.10.1",
				ImageSlug:          "registry-k8s-io-coredns-coredns-v1-10-1",
				Wlid:               "",
				ContainerName:      "contNameRegistryScan",
			},
		},
	}

	for i := range tests {
		ctx = context.WithValue(ctx, domain.WorkloadKey{}, tests[i].workload)
		enrichedLabels, err := enrichSummaryManifestObjectLabels(ctx, tests[i].labels, true)
		assert.NoError(t, err)

		if tests[i].workload.Wlid != "" {
			if tests[i].k8sResourceGroup != "" {
				val, exist := enrichedLabels[helpersv1.ApiGroupMetadataKey]
				assert.True(t, exist)
				assert.Equal(t, tests[i].k8sResourceGroup, val)
			} else {
				_, exist := enrichedLabels[helpersv1.ApiGroupMetadataKey]
				assert.False(t, exist)
			}

			if tests[i].k8sResourceVersion != "" {
				val, exist := enrichedLabels[helpersv1.ApiVersionMetadataKey]
				assert.True(t, exist)
				assert.Equal(t, tests[i].k8sResourceVersion, val)
			} else {
				_, exist := enrichedLabels[helpersv1.ApiVersionMetadataKey]
				assert.False(t, exist)
			}

			val, exist := enrichedLabels[helpersv1.RelatedKindMetadataKey]
			assert.True(t, exist)
			assert.Equal(t, tests[i].k8sResourceType, val)

			val, exist = enrichedLabels[helpersv1.RelatedNameMetadataKey]
			assert.True(t, exist)
			assert.Equal(t, tests[i].k8sResourceName, val)

			val, exist = enrichedLabels[helpersv1.RelatedNamespaceMetadataKey]
			assert.True(t, exist)
			assert.Equal(t, tests[i].k8sResourceNamespace, val)
		} else {
			_, exist := enrichedLabels[helpersv1.ApiGroupMetadataKey]
			assert.False(t, exist)
			_, exist = enrichedLabels[helpersv1.ApiVersionMetadataKey]
			assert.False(t, exist)
			_, exist = enrichedLabels[helpersv1.RelatedKindMetadataKey]
			assert.False(t, exist)
			_, exist = enrichedLabels[helpersv1.RelatedNameMetadataKey]
			assert.False(t, exist)
			_, exist = enrichedLabels[helpersv1.RelatedNamespaceMetadataKey]
			assert.False(t, exist)
		}

		val, exist := enrichedLabels[helpersv1.ContainerNameMetadataKey]
		assert.True(t, exist)
		assert.Equal(t, tests[i].workload.ContainerName, val)
	}

	// Test error when domain.WorkloadKey is missing from context
	_, err := enrichSummaryManifestObjectLabels(context.Background(), make(map[string]string), true)
	assert.Error(t, err)
}

func TestAPIServerStore_StoreCVESummary_EmptyWlid(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	workload := domain.ScanCommand{
		ImageTag:           "registry.k8s.io/coredns/coredns:v1.10.1",
		ImageTagNormalized: "registry.k8s.io/coredns/coredns:v1.10.1",
		ImageSlug:          "registry-k8s-io-coredns-coredns-v1-10-1",
		Wlid:               "",
		ContainerName:      "coredns",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	cve := domain.CVEManifest{
		Name: "registry-k8s-io-coredns-coredns-v1-10-1",
	}

	err := a.StoreCVESummary(ctx, cve, domain.CVEManifest{}, false)
	require.NoError(t, err)

	got, err := a.StorageClient.VulnerabilityManifestSummaries("kubescape").Get(context.Background(), cve.Name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, cve.Name, got.Name)
	assert.Equal(t, helpersv1.ContextMetadataKeyNonFiltered, got.Labels[helpersv1.ContextMetadataKey])
	assert.Equal(t, "coredns", got.Labels[helpersv1.ContainerNameMetadataKey])
	assert.NotContains(t, got.Labels, helpersv1.ApiGroupMetadataKey)
}

// A workload name can be 253 characters long, a label value only 63, and storage rejects the
// whole summary over an invalid label. The fake clientset does not validate, so the labels go
// through the check the API server runs.
func TestAPIServerStore_StoreCVESummary_LongWorkloadName(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-c/namespace-kube-system/pod-kube-controller-manager-ip-192-168-100-100.us-west-2.compute.internal",
		ContainerName: "kube-controller-manager",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	require.NoError(t, a.StoreCVESummary(ctx, domain.CVEManifest{Name: name}, domain.CVEManifest{}, false))

	got, err := a.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Empty(t, metav1validation.ValidateLabels(got.Labels, field.NewPath("metadata", "labels")))
	assert.NotContains(t, got.Labels, helpersv1.RelatedNameMetadataKey, "a shortened name would be another workload's")
	assert.Equal(t, "pod", got.Labels[helpersv1.RelatedKindMetadataKey])
	assert.Equal(t, workload.Wlid, got.Annotations[helpersv1.WlidMetadataKey])
}

// Pod x with container a-b and pod x-a with container b both join to pod-<x>-a-b. The second one
// has a name that is too long for a label, and must not overwrite the summary of the first.
func TestAPIServerStore_CVESummary_LongWorkloadNameKeepsOwnIdentity(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	x := strings.Repeat("a", 62)
	workloads := []domain.ScanCommand{
		{Wlid: "wlid://cluster-c/namespace-n/pod-" + x, ContainerName: "a-b"},
		{Wlid: "wlid://cluster-c/namespace-n/pod-" + x + "-a", ContainerName: "b"},
		{Wlid: "wlid://cluster-c/namespace-n/pod-" + x + "-a-b", ContainerName: "c"},
		{Wlid: "wlid://cluster-c/namespace-n/pod-" + x + "-a", ContainerName: "b-c"},
		// a container called like the hash of the second one
		{Wlid: "wlid://cluster-c/namespace-n/pod-" + x, ContainerName: "a-b-61d533ad9f23e34d"},
	}
	critical := v1beta1.Match{Vulnerability: v1beta1.Vulnerability{VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{Severity: domain.CriticalSeverity}}}
	names := map[string]bool{}

	for round, timestamp := range []int64{1734957372, 1734957373} {
		findings := func(i int) int { return 1 + i + round*len(workloads) }
		ctxs := make([]context.Context, len(workloads))
		for i, workload := range workloads {
			ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
			ctxs[i] = context.WithValue(ctx, domain.TimestampKey{}, timestamp)
			require.NoError(t, a.StoreCVESummaryStub(ctxs[i], helpersv1.Incomplete))
			cve := domain.CVEManifest{Name: fmt.Sprintf("image-%d", i), Content: &v1beta1.GrypeDocument{Matches: slices.Repeat([]v1beta1.Match{critical}, findings(i))}}
			require.NoError(t, a.StoreCVESummary(ctxs[i], cve, domain.CVEManifest{}, false))
		}
		for i, workload := range workloads {
			got, err := a.GetCVESummary(ctxs[i])
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, workload.Wlid, got.Annotations[helpersv1.WlidMetadataKey])
			assert.Equal(t, workload.ContainerName, got.Annotations[helpersv1.ContainerNameMetadataKey])
			assert.Equal(t, strconv.FormatInt(timestamp, 10), got.Annotations[timestampMetadataKey])
			assert.Equal(t, fmt.Sprintf("image-%d", i), got.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name)
			assert.Equal(t, int64(findings(i)), got.Spec.Severities.Critical.All)
			assert.Empty(t, validation.IsDNS1123Subdomain(got.Name))
			assert.Empty(t, metav1validation.ValidateLabels(got.Labels, field.NewPath("metadata", "labels")))
			names[got.Name] = true
		}
	}
	assert.Len(t, names, len(workloads))
	assert.Contains(t, names, "pod-"+x+"-a-b", "a summary that could be stored before must keep its name")
}

// Labels are copied from the scanned manifest and merged into the stored summary, so either can
// bring in the name of another workload.
func TestAPIServerStore_CVESummary_InheritedWorkloadNameLabel(t *testing.T) {
	const longWlid = "wlid://cluster-c/namespace-n/pod-kube-controller-manager-ip-192-168-100-100.us-west-2.compute.internal"
	inherited := map[string]string{helpersv1.RelatedNameMetadataKey: "other"}
	store := func(a *APIServerStore, ctx context.Context) error {
		return a.StoreCVESummary(ctx, domain.CVEManifest{Name: name}, domain.CVEManifest{}, false)
	}
	storeInherited := func(a *APIServerStore, ctx context.Context) error {
		return a.StoreCVESummary(ctx, domain.CVEManifest{Name: name, Labels: inherited}, domain.CVEManifest{}, false)
	}
	storeStub := func(a *APIServerStore, ctx context.Context) error {
		return a.StoreCVESummaryStub(ctx, helpersv1.Incomplete)
	}
	tests := []struct {
		name   string
		wlid   string
		stored bool
		store  func(*APIServerStore, context.Context) error
		want   string
	}{
		{name: "long name, create", wlid: longWlid, store: storeInherited},
		{name: "long name, update", wlid: longWlid, stored: true, store: store},
		{name: "long name, stub update", wlid: longWlid, stored: true, store: storeStub},
		{name: "short name, create", wlid: "wlid://cluster-c/namespace-n/pod-web", store: storeInherited, want: "web"},
		{name: "short name, update", wlid: "wlid://cluster-c/namespace-n/pod-web", stored: true, store: store, want: "web"},
		{name: "short name, stub update", wlid: "wlid://cluster-c/namespace-n/pod-web", stored: true, store: storeStub, want: "web"},
		{name: "no workload, create", store: storeInherited, want: "other"},
		{name: "no workload, update", stored: true, store: store, want: "other"},
		{name: "no workload, stub update", stored: true, store: storeStub, want: "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := NewFakeAPIServerStorage("kubescape")
			ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{Wlid: tt.wlid, ImageSlug: "slug", ContainerName: "app"})
			ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
			if tt.stored {
				require.NoError(t, storeStub(a, ctx))
				summary, err := a.GetCVESummary(ctx)
				require.NoError(t, err)
				summary.Labels[helpersv1.RelatedNameMetadataKey] = "other"
				_, err = a.StorageClient.VulnerabilityManifestSummaries(summary.Namespace).Update(ctx, summary, metav1.UpdateOptions{})
				require.NoError(t, err)
			}

			require.NoError(t, tt.store(a, ctx))

			got, err := a.GetCVESummary(ctx)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Empty(t, metav1validation.ValidateLabels(got.Labels, field.NewPath("metadata", "labels")))
			label, ok := got.Labels[helpersv1.RelatedNameMetadataKey]
			assert.Equal(t, tt.want != "", ok)
			assert.Equal(t, tt.want, label)
			assert.Equal(t, map[string]string{helpersv1.RelatedNameMetadataKey: "other"}, inherited, "the caller's labels must be untouched")
		})
	}
}

func TestAPIServerStore_GetCVESummary_EmptyWlid_RetrievalRoundTrip(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	workload := domain.ScanCommand{
		ImageTag:           "registry.k8s.io/coredns/coredns:v1.10.1",
		ImageTagNormalized: "registry.k8s.io/coredns/coredns:v1.10.1",
		ImageSlug:          "registry-k8s-io-coredns-coredns-v1-10-1",
		Wlid:               "",
		ContainerName:      "coredns",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	cve := domain.CVEManifest{
		Name: "different-cve-manifest-name",
	}

	err := a.StoreCVESummary(ctx, cve, domain.CVEManifest{}, false)
	require.NoError(t, err)

	// GetCVESummary must resolve the same resource name (ImageSlug) as StoreCVESummary for non-workload scans
	got, err := a.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "registry-k8s-io-coredns-coredns-v1-10-1", got.Name)
}

func TestAPIServerStore_StoreCVESummaryStub_EmptyWlid(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	workload := domain.ScanCommand{
		ImageTag:           "registry.k8s.io/coredns/coredns:v1.10.1",
		ImageTagNormalized: "registry.k8s.io/coredns/coredns:v1.10.1",
		ImageSlug:          "registry-k8s-io-coredns-coredns-v1-10-1",
		Wlid:               "",
		ContainerName:      "coredns",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	err := a.StoreCVESummaryStub(ctx, helpersv1.UnsupportedSchema)
	require.NoError(t, err)

	got, err := a.StorageClient.VulnerabilityManifestSummaries("kubescape").Get(context.Background(), "registry-k8s-io-coredns-coredns-v1-10-1", metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, helpersv1.UnsupportedSchema, got.Annotations[helpersv1.StatusMetadataKey])
	assert.Equal(t, "coredns", got.Labels[helpersv1.ContainerNameMetadataKey])
	assert.NotContains(t, got.Labels, helpersv1.ApiGroupMetadataKey)
}

func TestAPIServerStore_enrichSummaryManifestObjectAnnotations(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		annotations map[string]string
		workload    domain.ScanCommand
	}{
		{
			annotations: make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				InstanceID:    "",
				Wlid:          "wlid://cluster-aaa/namespace-bbb/deployment-ccc",
				ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
				ContainerName: "contName",
			},
		},
		{
			annotations: make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				InstanceID:    "",
				Wlid:          "wlid://cluster-aaa/namespace-456/cronjob-123",
				ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
				ContainerName: "contNameCronJob",
			},
		},
		{
			annotations: make(map[string]string),
			workload: domain.ScanCommand{
				ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
				InstanceID:    "",
				Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
				ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
				ContainerName: "anyJobContName",
			},
		},
	}

	for i := range tests {
		var timestamp int64 = 1734957372
		ctx = context.WithValue(ctx, domain.WorkloadKey{}, tests[i].workload)
		ctx = context.WithValue(ctx, domain.TimestampKey{}, timestamp)
		enrichedAnnotations, err := enrichSummaryManifestObjectAnnotations(ctx, tests[i].annotations)
		assert.Equal(t, err, nil)

		val, exist := enrichedAnnotations[helpersv1.WlidMetadataKey]
		assert.Equal(t, exist, true)
		assert.Equal(t, val, tests[i].workload.Wlid)

		val, exist = enrichedAnnotations[helpersv1.ContainerNameMetadataKey]
		assert.Equal(t, exist, true)
		assert.Equal(t, val, tests[i].workload.ContainerName)

		val, exist = enrichedAnnotations[timestampMetadataKey]
		assert.Equal(t, exist, true)
		assert.Equal(t, val, "1734957372")
	}

}

// The key is part of the shape of every summary manifest already in storage: changing it
// would strand the old annotation on those objects and silently stop anything reading it.
// Worth pinning explicitly, since the code and the test above both go through the constant
// now and would agree with each other whatever it said.
func TestTimestampMetadataKeyIsStable(t *testing.T) {
	assert.Equal(t, "kubescape.io/timestamp", timestampMetadataKey)
}

func TestAPIServerStore_getCVESummaryK8sResourceName(t *testing.T) {
	tests := []struct {
		expRes   string
		workload domain.ScanCommand
		cveName  string
	}{
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/deployment-default/deployment-nginx",
				ContainerName: "nginx",
			},
			expRes: "deployment-nginx-nginx",
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/deployment-default/deployment-nginx",
				ContainerName: "nginx",
			},
			expRes: "deployment-nginx-nginx",
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/deployment-kubescape/deployment-kubescape",
				ContainerName: "kubescape",
			},
			expRes: "deployment-kubescape-kubescape",
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-kubescape/deployment-kubevuln",
				ContainerName: "kubevuln",
			},
			expRes: "deployment-kubevuln-kubevuln",
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-kubescape/deployment-operator",
				ContainerName: "operator",
			},
			expRes: "deployment-operator-operator",
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-kube-system/pod-etcd-control-plane",
				ContainerName: "etcd-control-plane",
			},
			expRes: "pod-etcd-control-plane-etcd-control-plane",
		},
		{
			workload: domain.ScanCommand{},
			cveName:  "docker.io-rancher-system-upgrade-controller-sha256-7b334b59a48c",
			expRes:   "docker.io-rancher-system-upgrade-controller-sha256-7b334b59a48c",
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-kubescape/deployment-kubevuln",
				ContainerName: "",
			},
			expRes: sanitizeResourceName("deployment-kubevuln-"),
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-kubescape/deployment-web",
				ContainerName: "web_container",
			},
			expRes: sanitizeResourceName("deployment-web-web_container"),
		},
		{
			workload: domain.ScanCommand{},
			cveName:  "a..b",
			expRes:   sanitizeResourceName("a..b"),
		},
		{
			workload: domain.ScanCommand{
				ImageSlug: "valid-slug",
			},
			cveName: "---",
			expRes:  "valid-slug",
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-default/pod-" + strings.Repeat("a", 63),
				ContainerName: "app",
			},
			expRes: "pod-" + strings.Repeat("a", 63) + "-app",
		},
		// from here on the name is too long for a label
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-default/pod-" + strings.Repeat("a", 62) + "-a",
				ContainerName: "b",
			},
			expRes: "pod." + strings.Repeat("a", 62) + "-a-b-61d533ad9f23e34d",
		},
		{
			workload: domain.ScanCommand{
				Wlid: "wlid://cluster-aaa/namespace-host/host-ip-192-168-100-100." + strings.Repeat("a", 60) + ".internal",
			},
			expRes: sanitizeResourceName("host.ip-192-168-100-100." + strings.Repeat("a", 60) + ".internal/"),
		},
		{
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-default/pod-" + strings.Repeat("a", 253),
				ContainerName: "app",
			},
			expRes: sanitizeResourceName("pod." + strings.Repeat("a", 253) + "/app"),
		},
		{
			// no kind, so no name label that could have kept it from being stored
			workload: domain.ScanCommand{
				Wlid:          "wlid://cluster-aaa/namespace-default/-" + strings.Repeat("a", 64),
				ContainerName: "app",
			},
			expRes: sanitizeResourceName("-" + strings.Repeat("a", 64) + "-app"),
		},
	}

	testsErrorCases := []struct {
		notWorkload any
		err         error
	}{
		{
			notWorkload: nil,
			err:         domain.ErrCastingWorkload,
		},
		{
			notWorkload: domain.ScanCommand{},
			err:         fmt.Errorf("unable to generate valid Kubernetes resource name"),
		},
		{
			notWorkload: domain.ScanCommand{ContainerName: "---"},
			err:         fmt.Errorf("unable to generate valid Kubernetes resource name"),
		},
	}

	for i := range tests {
		ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, tests[i].workload)
		name, err := GetCVESummaryK8sResourceNameWithCVEName(ctx, tests[i].cveName)
		assert.Equal(t, err, nil)
		assert.Equal(t, tests[i].expRes, name)
		assert.Empty(t, validation.IsDNS1123Subdomain(name))
	}

	for i := range testsErrorCases {
		var ctx context.Context
		if testsErrorCases[i].notWorkload == nil {
			ctx = context.Background()
		} else {
			ctx = context.WithValue(context.Background(), domain.WorkloadKey{}, testsErrorCases[i].notWorkload)
		}
		name, err := GetCVESummaryK8sResourceName(ctx)
		assert.NotEqual(t, err, nil)
		assert.Equal(t, err, testsErrorCases[i].err)
		assert.Equal(t, name, "")
	}
}

func TestGetCVESummaryK8sResourceName_DistinctWorkloadContainerIdentities(t *testing.T) {
	ctx1 := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:          "wlid://cluster-aaa/namespace-default/deployment-web-app",
		ContainerName: "",
	})
	ctx2 := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:          "wlid://cluster-aaa/namespace-default/deployment-web",
		ContainerName: "app",
	})

	name1, err1 := GetCVESummaryK8sResourceName(ctx1)
	require.NoError(t, err1)
	name2, err2 := GetCVESummaryK8sResourceName(ctx2)
	require.NoError(t, err2)

	assert.NotEqual(t, name1, name2, "distinct workload/container identities must produce distinct resource names")
}

func TestMergeMaps(t *testing.T) {
	tests := []struct {
		name     string
		existing map[string]string
		new      map[string]string
		expected map[string]string
	}{
		{
			name:     "merge with no conflicts",
			existing: map[string]string{"key1": "value1"},
			new:      map[string]string{"key2": "value2"},
			expected: map[string]string{"key1": "value1", "key2": "value2"},
		},
		{
			name:     "merge with conflicts",
			existing: map[string]string{"key1": "value1"},
			new:      map[string]string{"key1": "newValue1", "key2": "value2"},
			expected: map[string]string{"key1": "newValue1", "key2": "value2"},
		},
		{
			name:     "merge with empty new map",
			existing: map[string]string{"key1": "value1"},
			new:      map[string]string{},
			expected: map[string]string{"key1": "value1"},
		},
		{
			name:     "merge with empty existing map",
			existing: map[string]string{},
			new:      map[string]string{"key1": "value1"},
			expected: map[string]string{"key1": "value1"},
		},
		{
			name:     "merge with both maps empty",
			existing: map[string]string{},
			new:      map[string]string{},
			expected: map[string]string{},
		},
		{
			name:     "merge with nil existing map",
			existing: nil,
			new:      map[string]string{"key1": "value1"},
			expected: map[string]string{"key1": "value1"},
		},
		{
			name:     "merge with nil existing and nil new maps",
			existing: nil,
			new:      nil,
			expected: map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mergeMaps(tt.existing, tt.new)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestAPIServerStore_StoreCVE_mergesMetadataOnUpdate(t *testing.T) {
	seeded := &v1beta1.VulnerabilityManifest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "kubescape",
		},
	}
	clientset := newFakeStorageClientset(seeded)
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())

	cve := domain.CVEManifest{
		Name:        name,
		Annotations: map[string]string{"k1": "v1"},
		Labels:      map[string]string{"l1": "v2"},
	}
	require.NoError(t, a.StoreCVE(context.TODO(), cve, false))

	got, err := a.StorageClient.VulnerabilityManifests("kubescape").Get(context.TODO(), name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "v1", got.Annotations["k1"])
	assert.Equal(t, "v2", got.Labels["l1"])
}

// #910: the fake storage clientset must reproduce kubescape/storage's handling of
// GetOptions{ResourceVersion: resourceVersionMetadata} -- an ObjectMeta-only object, Spec and
// Status at their zero value. The default ObjectReaction ignores GetOptions, so without this
// createOrUpdate's conflict-retry read-modify-write and updateVEX's deliberate avoidance of
// the option have no coverage (the exact gap that let #475 ship a summary-erasing bug).
func TestNewFakeStorageClientset_MetadataResourceVersionReturnsMetadataOnly(t *testing.T) {
	sbom := &v1beta1.SBOMSyft{
		TypeMeta: metav1.TypeMeta{Kind: "SBOMSyft", APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1"},
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "kubescape",
			Annotations: map[string]string{"a": "1"}, Labels: map[string]string{"l": "2"},
		},
		Spec: v1beta1.SBOMSyftSpec{Metadata: v1beta1.SPDXMeta{Tool: v1beta1.ToolMeta{Name: "syft", Version: "v1"}}},
	}
	vex := &v1beta1.OpenVulnerabilityExchangeContainer{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubescape"},
		Spec:       v1beta1.VEX{Statements: []v1beta1.Statement{{ID: "stmt-1"}}},
	}
	cs := newFakeStorageClientset(sbom, vex).SpdxV1beta1()
	metaOpt := metav1.GetOptions{ResourceVersion: resourceVersionMetadata}

	got, err := cs.SBOMSyfts("kubescape").Get(context.Background(), name, metaOpt)
	require.NoError(t, err)
	assert.Equal(t, name, got.Name, "metadata-only read keeps ObjectMeta")
	assert.Equal(t, "1", got.Annotations["a"])
	assert.Equal(t, "2", got.Labels["l"])
	assert.Equal(t, "SBOMSyft", got.Kind, "metadata-only read keeps TypeMeta")
	assert.Equal(t, sbom.APIVersion, got.APIVersion)
	assert.Zero(t, got.Spec, "metadata-only read drops Spec")
	// SBOMSyftStatus -- like every *Status type in this API -- is an empty struct today, so
	// there is no non-zero value to seed; stripToMetadata zeroes it via the same field loop
	// that zeroes Spec, and this assertion holds that line if the type ever gains fields.
	assert.Zero(t, got.Status, "metadata-only read drops Status")

	full, err := cs.SBOMSyfts("kubescape").Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "syft", full.Spec.Metadata.Tool.Name, "a normal Get is unaffected")

	// The OVEC case is why updateVEX must NOT use this option: it would read back a document
	// with no statements and then merge into it.
	gotVex, err := cs.OpenVulnerabilityExchangeContainers("kubescape").Get(context.Background(), name, metaOpt)
	require.NoError(t, err)
	assert.Empty(t, gotVex.Spec.Statements, "metadata-only read drops VEX statements")
}

// createOrUpdate's conflict-retry path reads the existing object metadata-only (zero Spec)
// then Updates. Each Store* is safe only because its merge overwrites Spec wholesale; this
// locks that in against the metadata-aware fake -- a merge that started reading existing.Spec
// would see zero here and silently lose data (#910, #475).
func TestAPIServerStore_createOrUpdate_conflictRetryStoresFullSpec(t *testing.T) {
	newCVE := tools.FileToCVEManifest("testdata/nginx-cve.json")
	newCVE.Name = name
	newCVE.CVEDBVersion = "new-db"
	newCVE.ReportCreatedAt = time.Date(2026, time.October, 16, 12, 0, 0, 0, time.UTC)
	require.Positive(t, len(newCVE.Content.Matches))

	t.Run("StoreCVE", func(t *testing.T) {
		seeded := &v1beta1.VulnerabilityManifest{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubescape"},
			Spec: v1beta1.VulnerabilityManifestSpec{
				Metadata: v1beta1.VulnerabilityManifestMeta{
					Tool: v1beta1.VulnerabilityManifestToolMeta{DatabaseVersion: "old-db"},
					Report: v1beta1.VulnerabilityManifestReportMeta{
						CreatedAt: metav1.NewTime(newCVE.ReportCreatedAt.Add(-time.Hour)),
					},
				},
				Payload: v1beta1.GrypeDocument{Matches: make([]v1beta1.Match, 999)},
			},
		}
		clientset := newFakeStorageClientset(seeded)
		a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
		var readOpts []string
		clientset.PrependReactor("get", "vulnerabilitymanifests", func(action k8stesting.Action) (bool, runtime.Object, error) {
			getAction, ok := action.(k8stesting.GetActionImpl)
			require.True(t, ok)
			readOpts = append(readOpts, getAction.GetOptions.ResourceVersion)
			return false, nil, nil
		})
		updateAttempts := 0
		clientset.PrependReactor("update", "vulnerabilitymanifests", func(action k8stesting.Action) (bool, runtime.Object, error) {
			updateAttempts++
			if updateAttempts == 1 {
				return true, nil, apierrors.NewConflict(action.GetResource().GroupResource(), name, nil)
			}
			return false, nil, nil
		})

		require.NoError(t, a.StoreCVE(context.Background(), newCVE, false))
		assert.Equal(t, 2, updateAttempts)
		assert.Equal(t, []string{resourceVersionMetadata, ""}, readOpts,
			"the first read is metadata-only; after a conflict the retry reads the full object")

		// Inspect the tracker directly so verification does not add an ordinary
		// full read to the update-read assertions above.
		obj, err := clientset.Tracker().Get(v1beta1.SchemeGroupVersion.WithResource("vulnerabilitymanifests"), "kubescape", name)
		require.NoError(t, err)
		got := obj.(*v1beta1.VulnerabilityManifest)
		assert.Len(t, got.Spec.Payload.Matches, len(newCVE.Content.Matches), "the conflict write must store the full new payload, not the stale seed")
		assert.Equal(t, *newCVE.Content, got.Spec.Payload)
		assert.Equal(t, "new-db", got.Spec.Metadata.Tool.DatabaseVersion, "and the full new metadata")
		assert.True(t, newCVE.ReportCreatedAt.Equal(got.Spec.Metadata.Report.CreatedAt.Time), "retry must retain the report generation time with its payload")
	})

	t.Run("StoreSBOM", func(t *testing.T) {
		seeded := &v1beta1.SBOMSyft{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubescape"},
			Spec:       v1beta1.SBOMSyftSpec{Syft: v1beta1.SyftDocument{Artifacts: make([]v1beta1.SyftPackage, 999)}},
		}
		a := newFakeAPIServerStore("kubescape", newFakeStorageClientset(seeded).SpdxV1beta1())

		sbom := domain.SBOM{Name: name, Content: &v1beta1.SyftDocument{Artifacts: make([]v1beta1.SyftPackage, 3)}}
		require.NoError(t, a.StoreSBOM(context.Background(), sbom, false))

		got, err := a.StorageClient.SBOMSyfts("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Len(t, got.Spec.Syft.Artifacts, 3, "the conflict write must store the full new SBOM payload, not the stale seed")
	})

	t.Run("StoreCVESummary", func(t *testing.T) {
		workload := domain.ScanCommand{ImageTag: "nginx:latest", ImageSlug: name, ContainerName: "nginx"}
		ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
		ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

		seeded := &v1beta1.VulnerabilityManifestSummary{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubescape"},
			Spec: v1beta1.VulnerabilityManifestSummarySpec{
				Severities: v1beta1.SeveritySummary{Critical: v1beta1.VulnerabilityCounters{All: 987654}},
			},
		}
		a := newFakeAPIServerStore("kubescape", newFakeStorageClientset(seeded).SpdxV1beta1())

		require.NoError(t, a.StoreCVESummary(ctx, newCVE, domain.CVEManifest{}, false))

		got, err := a.StorageClient.VulnerabilityManifestSummaries("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, parseSeverities(newCVE, domain.CVEManifest{}, false), got.Spec.Severities,
			"the conflict write must store the full recomputed summary, not merge onto the zeroed metadata read")
	})
}

func TestAPIServerStore_ClearVEXPending(t *testing.T) {
	for _, tc := range []struct {
		name        string
		readAt      string
		conflict    bool
		wantPending bool
	}{
		{name: "unchanged manifest", readAt: "1"},
		{name: "changed since it was read", readAt: "0", wantPending: true},
		{name: "changed during the update", readAt: "1", conflict: true, wantPending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientset := newFakeStorageClientset(&v1beta1.VulnerabilityManifest{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubescape", ResourceVersion: "1",
					Annotations: map[string]string{vexPendingMetadataKey: "true", "other": "kept"}},
				Spec: v1beta1.VulnerabilityManifestSpec{Payload: v1beta1.GrypeDocument{Matches: make([]v1beta1.Match, 2)}},
			})
			if tc.conflict {
				clientset.PrependReactor("update", "vulnerabilitymanifests", func(action k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewConflict(action.GetResource().GroupResource(), name, fmt.Errorf("the object has been modified"))
				})
			}
			a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())

			require.NoError(t, a.ClearVEXPending(context.Background(), domain.CVEManifest{Name: name, ResourceVersion: tc.readAt}))

			got, err := a.StorageClient.VulnerabilityManifests("kubescape").Get(context.Background(), name, metav1.GetOptions{})
			require.NoError(t, err)
			_, pending := got.Annotations[vexPendingMetadataKey]
			assert.Equal(t, tc.wantPending, pending)
			assert.Equal(t, "kept", got.Annotations["other"])
			assert.Len(t, got.Spec.Payload.Matches, 2)
		})
	}
}

// Storage before v0.0.306 could leave an object's metadata row at an older resourceVersion
// than its payload. A metadata-only read then always returns the stale version and every
// update against it conflicts, so retrying with metadata-only reads can never succeed.
// createOrUpdate must fall back to a full read after a conflict.
func TestAPIServerStore_createOrUpdate_recoversFromStaleMetadataResourceVersion(t *testing.T) {
	newCVE := tools.FileToCVEManifest("testdata/nginx-cve.json")
	newCVE.Name = name
	workload := domain.ScanCommand{ImageTag: "nginx:latest", ImageSlug: name, ContainerName: "nginx"}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	const payloadRV, staleMetadataRV = "42", "7"
	seeded := &v1beta1.VulnerabilityManifestSummary{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubescape", ResourceVersion: payloadRV},
	}
	clientset := newFakeStorageClientset(seeded)
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())

	var readOpts []string
	clientset.PrependReactor("get", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		opts := action.(k8stesting.GetActionImpl).GetOptions.ResourceVersion
		readOpts = append(readOpts, opts)
		if opts != resourceVersionMetadata {
			return false, nil, nil
		}
		// the drifted metadata row: right object, stale resourceVersion
		stale := seeded.DeepCopy()
		stale.ResourceVersion = staleMetadataRV
		return true, stale, nil
	})
	updates := 0
	clientset.PrependReactor("update", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		updates++
		obj := action.(k8stesting.UpdateAction).GetObject().(*v1beta1.VulnerabilityManifestSummary)
		if obj.ResourceVersion != payloadRV {
			return true, nil, apierrors.NewConflict(action.GetResource().GroupResource(), name, fmt.Errorf("the object has been modified"))
		}
		return false, nil, nil
	})

	require.NoError(t, a.StoreCVESummary(ctx, newCVE, domain.CVEManifest{}, false))
	assert.Equal(t, 2, updates, "one conflict on the stale metadata read, then success on the full read")
	assert.Equal(t, []string{resourceVersionMetadata, ""}, readOpts)

	obj, err := clientset.Tracker().Get(v1beta1.SchemeGroupVersion.WithResource("vulnerabilitymanifestsummaries"), "kubescape", name)
	require.NoError(t, err)
	assert.Equal(t, parseSeverities(newCVE, domain.CVEManifest{}, false), obj.(*v1beta1.VulnerabilityManifestSummary).Spec.Severities)
}

// StoreSBOM's merge closure historically overwrote Spec wholesale on every update,
// including when the incoming sbom.Content is nil (the TooLarge verdict, stored by
// scan.go as a status-only marker per its own comment). Against a name that already
// held a real, previously generated SBOM, that wholesale overwrite silently replaced
// the real document with an empty one, permanently losing it (#938).
func TestAPIServerStore_StoreSBOM_PreservesExistingDocumentWhenIncomingHasNone(t *testing.T) {
	t.Run("unfiltered", func(t *testing.T) {
		a := newFakeAPIServerStore("kubescape", newFakeStorageClientset().SpdxV1beta1())

		real := domain.SBOM{
			Name:    name,
			Content: &v1beta1.SyftDocument{Artifacts: make([]v1beta1.SyftPackage, 500)},
		}
		require.NoError(t, a.StoreSBOM(context.Background(), real, false))

		tooLarge := domain.SBOM{Name: name, Content: nil, Status: helpersv1.TooLarge}
		require.NoError(t, a.StoreSBOM(context.Background(), tooLarge, false))

		got, err := a.StorageClient.SBOMSyfts("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Len(t, got.Spec.Syft.Artifacts, 500, "a nil-Content store must not erase a previously stored real SBOM")
		assert.Equal(t, helpersv1.TooLarge, got.Annotations[helpersv1.StatusMetadataKey],
			"the TooLarge verdict must still be recorded so getSBOM's staleness re-check keeps working")
	})

	t.Run("filtered", func(t *testing.T) {
		a := newFakeAPIServerStore("kubescape", newFakeStorageClientset().SpdxV1beta1())

		real := domain.SBOM{
			Name:    name,
			Content: &v1beta1.SyftDocument{Artifacts: make([]v1beta1.SyftPackage, 500)},
		}
		require.NoError(t, a.StoreSBOM(context.Background(), real, true))

		tooLarge := domain.SBOM{Name: name, Content: nil, Status: helpersv1.TooLarge}
		require.NoError(t, a.StoreSBOM(context.Background(), tooLarge, true))

		got, err := a.StorageClient.SBOMSyftFiltereds("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Len(t, got.Spec.Syft.Artifacts, 500, "a nil-Content filtered store must not erase a previously stored real filtered SBOM")
	})

	// A real document can legitimately have zero artifacts (an image with no detected
	// packages). The fix must not use artifact count as a proxy for "is there something
	// real here" -- doing so would let a later TooLarge store zero out this document's
	// tool/report metadata too, which getSBOM's version check then reads back as a
	// mismatch. sbom.Content == nil must mean "leave Spec alone", full stop.
	t.Run("preserves a real document that legitimately has zero artifacts", func(t *testing.T) {
		a := newFakeAPIServerStore("kubescape", newFakeStorageClientset().SpdxV1beta1())

		real := domain.SBOM{
			Name:               name,
			SBOMCreatorVersion: "syft-1.2.3",
			Content:            &v1beta1.SyftDocument{Artifacts: []v1beta1.SyftPackage{}},
		}
		require.NoError(t, a.StoreSBOM(context.Background(), real, false))

		tooLarge := domain.SBOM{Name: name, Content: nil, Status: helpersv1.TooLarge}
		require.NoError(t, a.StoreSBOM(context.Background(), tooLarge, false))

		got, err := a.StorageClient.SBOMSyfts("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Equal(t, "syft-1.2.3", got.Spec.Metadata.Tool.Version,
			"a nil-Content store must not clear a real document's tool/report metadata, even when it has zero artifacts")
	})

	// A real SBOM replacing another real SBOM must still fully overwrite Spec, not merge
	// onto it -- this is the existing, already-covered behavior the fix must not regress.
	t.Run("real replacing real still overwrites in full", func(t *testing.T) {
		a := newFakeAPIServerStore("kubescape", newFakeStorageClientset().SpdxV1beta1())

		first := domain.SBOM{Name: name, Content: &v1beta1.SyftDocument{Artifacts: make([]v1beta1.SyftPackage, 999)}}
		require.NoError(t, a.StoreSBOM(context.Background(), first, false))

		second := domain.SBOM{Name: name, Content: &v1beta1.SyftDocument{Artifacts: make([]v1beta1.SyftPackage, 3)}}
		require.NoError(t, a.StoreSBOM(context.Background(), second, false))

		got, err := a.StorageClient.SBOMSyfts("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)
		assert.Len(t, got.Spec.Syft.Artifacts, 3, "a real SBOM must still fully replace a previous real SBOM")
	})
}

func TestAPIServerStore_GetCVE_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("get", "vulnerabilitymanifests", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	_, err := a.GetCVE(context.TODO(), name, "", "", "")
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_GetSBOM_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("get", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	_, err := a.GetSBOM(context.TODO(), name, "")
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreCVE_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "vulnerabilitymanifests", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreCVE(context.TODO(), domain.CVEManifest{Name: name}, false)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreSBOM_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreSBOM(context.TODO(), domain.SBOM{Name: name}, false)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreSBOMFiltered_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "sbomsyftfiltereds", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreSBOM(context.TODO(), domain.SBOM{Name: name}, true)
	require.ErrorIs(t, err, injectedErr)
}

// TestAPIServerStore_DeleteSBOM_joinsErrors verifies that DeleteSBOM returns both the
// unfiltered and filtered deletion errors when both operations fail. Previously the
// filtered error was silently dropped if the unfiltered deletion had already failed.
func TestAPIServerStore_DeleteSBOM_joinsErrors(t *testing.T) {
	clientset := newFakeStorageClientset()
	syftErr := apierrors.NewInternalError(fmt.Errorf("sbomsyfts delete failed"))
	filteredErr := apierrors.NewInternalError(fmt.Errorf("sbomsyftfiltereds delete failed"))
	clientset.PrependReactor("delete", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, syftErr
	})
	clientset.PrependReactor("delete", "sbomsyftfiltereds", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, filteredErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.DeleteSBOM(context.TODO(), name)
	require.Error(t, err)
	require.ErrorIs(t, err, syftErr, "unfiltered SBOM deletion error must be included")
	require.ErrorIs(t, err, filteredErr, "filtered SBOM deletion error must not be dropped")
}

func TestAPIServerStore_StoreCVESummary_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		InstanceID:    "",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	err := a.StoreCVESummary(ctx, cveManifest, domain.CVEManifest{}, false)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreCVE_updateGetFailure_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "vulnerabilitymanifests", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "vulnerabilitymanifests"}, name)
	})
	clientset.PrependReactor("get", "vulnerabilitymanifests", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreCVE(context.TODO(), domain.CVEManifest{Name: name}, false)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreSBOM_updateGetFailure_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "sbomsyfts"}, name)
	})
	clientset.PrependReactor("get", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreSBOM(context.TODO(), domain.SBOM{Name: name}, false)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreSBOMFiltered_updateGetFailure_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "sbomsyftfiltereds", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "sbomsyftfiltereds"}, name)
	})
	clientset.PrependReactor("get", "sbomsyftfiltereds", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreSBOM(context.TODO(), domain.SBOM{Name: name}, true)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreCVESummary_updateGetFailure_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "vulnerabilitymanifestsummaries"}, name)
	})
	clientset.PrependReactor("get", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		InstanceID:    "",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	err := a.StoreCVESummary(ctx, cveManifest, domain.CVEManifest{}, false)
	require.ErrorIs(t, err, injectedErr)
}

// NOTE: the missing Annotations/Labels seeds here are load-bearing — they drive the
// nil-map update path (the mergeMaps crash). See also the SBOM/summary/stub
// retryExhausted tests. Do NOT re-add empty map seeds; that silently deletes the
// regression coverage. The "merged and saved" half is covered by
// TestAPIServerStore_StoreCVE_mergesMetadataOnUpdate.
func TestAPIServerStore_StoreCVE_retryExhausted_transientError(t *testing.T) {
	seeded := &v1beta1.VulnerabilityManifest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "kubescape",
		},
	}
	clientset := newFakeStorageClientset(seeded)
	var updateCalls int
	clientset.PrependReactor("update", "vulnerabilitymanifests", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "vulnerabilitymanifests"}, name, fmt.Errorf("conflict"))
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreCVE(context.TODO(), domain.CVEManifest{Name: name}, false)
	require.True(t, apierrors.IsConflict(err))
	require.Equal(t, storageWriteAttempts, updateCalls)
}

func TestAPIServerStore_StoreSBOM_retryExhausted_transientError(t *testing.T) {
	seeded := &v1beta1.SBOMSyft{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "kubescape",
		},
	}
	clientset := newFakeStorageClientset(seeded)
	var updateCalls int
	clientset.PrependReactor("update", "sbomsyfts", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "sbomsyfts"}, name, fmt.Errorf("conflict"))
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreSBOM(context.TODO(), domain.SBOM{Name: name}, false)
	require.True(t, apierrors.IsConflict(err))
	require.Equal(t, storageWriteAttempts, updateCalls)
}

func TestAPIServerStore_StoreSBOMFiltered_retryExhausted_transientError(t *testing.T) {
	seeded := &v1beta1.SBOMSyftFiltered{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "kubescape",
		},
	}
	clientset := newFakeStorageClientset(seeded)
	var updateCalls int
	clientset.PrependReactor("update", "sbomsyftfiltereds", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "sbomsyftfiltereds"}, name, fmt.Errorf("conflict"))
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreSBOM(context.TODO(), domain.SBOM{Name: name}, true)
	require.True(t, apierrors.IsConflict(err))
	require.Equal(t, storageWriteAttempts, updateCalls)
}

func TestAPIServerStore_StoreCVESummary_retryExhausted_transientError(t *testing.T) {
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		InstanceID:    "",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")

	resourceName, err := GetCVESummaryK8sResourceNameWithCVEName(ctx, name)
	require.NoError(t, err)
	ns, err := GetCVESummaryK8sResourceNamespace(ctx)
	require.NoError(t, err)

	seeded := &v1beta1.VulnerabilityManifestSummary{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resourceName,
			Namespace: ns,
		},
	}
	clientset := newFakeStorageClientset(seeded)
	var updateCalls int
	clientset.PrependReactor("update", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "vulnerabilitymanifestsummaries"}, resourceName, fmt.Errorf("conflict"))
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err = a.StoreCVESummary(ctx, cveManifest, domain.CVEManifest{}, false)
	require.True(t, apierrors.IsConflict(err))
	require.Equal(t, storageWriteAttempts, updateCalls)
}

func TestAPIServerStore_StoreCVESummaryStub_transientError(t *testing.T) {
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err := a.StoreCVESummaryStub(ctx, helpersv1.UnsupportedSchema)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreCVESummaryStub_retryExhausted_transientError(t *testing.T) {
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	resourceName, err := GetCVESummaryK8sResourceName(ctx)
	require.NoError(t, err)
	ns, err := GetCVESummaryK8sResourceNamespace(ctx)
	require.NoError(t, err)

	seeded := &v1beta1.VulnerabilityManifestSummary{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resourceName,
			Namespace: ns,
		},
	}
	clientset := newFakeStorageClientset(seeded)
	var updateCalls int
	clientset.PrependReactor("update", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "vulnerabilitymanifestsummaries"}, resourceName, fmt.Errorf("conflict"))
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	err = a.StoreCVESummaryStub(ctx, helpersv1.UnsupportedSchema)
	require.True(t, apierrors.IsConflict(err))
	require.Equal(t, storageWriteAttempts, updateCalls)
}

func TestAPIServerStore_StoreCVESummaryStub_recreatesDeletedSummary(t *testing.T) {
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	resourceName, err := GetCVESummaryK8sResourceName(ctx)
	require.NoError(t, err)
	ns, err := GetCVESummaryK8sResourceNamespace(ctx)
	require.NoError(t, err)

	clientset := newFakeStorageClientset()
	var createCalls int
	clientset.PrependReactor("create", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		createCalls++
		if createCalls == 1 {
			// the summary that is in the way here is gone by the time of the read
			return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "vulnerabilitymanifestsummaries"}, resourceName)
		}
		return false, nil, nil
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.UnsupportedSchema))

	stored, err := a.StorageClient.VulnerabilityManifestSummaries(ns).Get(context.Background(), resourceName, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, helpersv1.UnsupportedSchema, stored.Annotations[helpersv1.StatusMetadataKey])
}

func TestAPIServerStore_StoreVEX_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "openvulnerabilityexchangecontainers", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	cve := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}
	err := a.StoreVEX(context.TODO(), cve, cve, false)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreVEX_updateGetFailure_transientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("create", "openvulnerabilityexchangecontainers", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "openvulnerabilityexchangecontainers"}, name)
	})
	var getCalls int
	clientset.PrependReactor("get", "openvulnerabilityexchangecontainers", func(k8stesting.Action) (bool, runtime.Object, error) {
		getCalls++
		if getCalls == 1 {
			// the initial existence check: let it fall through to the tracker, which
			// reports NotFound since nothing has been created yet
			return false, nil, nil
		}
		// the Get inside the retry-on-conflict loop, after createVEX raced to AlreadyExists
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	cve := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}
	err := a.StoreVEX(context.TODO(), cve, cve, false)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreVEX_retryExhausted_transientError(t *testing.T) {
	seeded := &v1beta1.OpenVulnerabilityExchangeContainer{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "kubescape",
			Annotations: map[string]string{},
			Labels:      map[string]string{},
		},
		Spec: v1beta1.VEX{
			Metadata: v1beta1.Metadata{Timestamp: time.Now().Format(time.RFC3339)},
		},
	}
	clientset := newFakeStorageClientset(seeded)
	var updateCalls int
	clientset.PrependReactor("update", "openvulnerabilityexchangecontainers", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "openvulnerabilityexchangecontainers"}, name, fmt.Errorf("conflict"))
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	cve := domain.CVEManifest{
		Name:        name,
		Annotations: map[string]string{"kubescape.io/test": "updated"},
		Content:     &v1beta1.GrypeDocument{},
	}
	err := a.StoreVEX(context.TODO(), cve, cve, false)
	require.True(t, apierrors.IsConflict(err))
	require.Equal(t, retry.DefaultRetry.Steps, updateCalls)
}

// TestAPIServerStore_StoreVEX_concurrentCreateRace guards against a regression where a
// caller whose Create lost the race (another writer created the container between this
// caller's own NotFound-returning Get and its Create call) received the raw AlreadyExists
// error instead of falling back to an update, unlike every other Store* method in this file.
func TestAPIServerStore_StoreVEX_concurrentCreateRace(t *testing.T) {
	clientset := newFakeStorageClientset()
	var createCalls int
	clientset.PrependReactor("create", "openvulnerabilityexchangecontainers", func(action k8stesting.Action) (bool, runtime.Object, error) {
		createCalls++
		// Simulate a concurrent writer's createVEX beating this caller's Create:
		// insert the object directly into the tracker (bypassing the Fake's own
		// action-invocation lock, which is already held while this reactor runs,
		// to avoid deadlocking on a reentrant call through the client) and report
		// AlreadyExists back to the caller, exactly as the real apiserver would.
		created := action.(k8stesting.CreateAction).GetObject().(*v1beta1.OpenVulnerabilityExchangeContainer).DeepCopy()
		require.NoError(t, clientset.Tracker().Create(action.GetResource(), created, action.GetNamespace()))
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "openvulnerabilityexchangecontainers"}, name)
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	cve := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}
	err := a.StoreVEX(context.TODO(), cve, cve, false)
	require.NoError(t, err)
	require.Equal(t, 1, createCalls)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, vexContainer)
	require.Equal(t, name, vexContainer.Name)
}

// TestAPIServerStore_StoreVEX_recoversFromTransientConflict guards against a regression
// where the retry loop stops actually retrying (e.g. a future refactor hoists the Get
// outside the closure and keeps retrying against a stale resourceVersion). It asserts the
// headline behaviour promised by RetryOnConflict: a single transient conflict is absorbed
// and the second attempt succeeds.
func TestAPIServerStore_StoreVEX_recoversFromTransientConflict(t *testing.T) {
	seeded := &v1beta1.OpenVulnerabilityExchangeContainer{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "kubescape",
			Annotations: map[string]string{},
			Labels:      map[string]string{},
		},
		Spec: v1beta1.VEX{
			Metadata: v1beta1.Metadata{Timestamp: time.Now().Format(time.RFC3339)},
		},
	}
	clientset := newFakeStorageClientset(seeded)
	var updateCalls int
	clientset.PrependReactor("update", "openvulnerabilityexchangecontainers", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateCalls++
		if updateCalls == 1 {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "openvulnerabilityexchangecontainers"}, name, fmt.Errorf("conflict"))
		}
		return false, nil, nil // fall through to the tracker's default update handling
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	cve := domain.CVEManifest{
		Name:        name,
		Annotations: map[string]string{"kubescape.io/test": "updated"},
		Content:     &v1beta1.GrypeDocument{},
	}
	require.NoError(t, a.StoreVEX(context.TODO(), cve, cve, false))
	require.Equal(t, 2, updateCalls)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	require.Greater(t, vexContainer.Spec.Metadata.Version, int64(0))
}

// The k8s fake clientset's generated typed clients (k8s.io/client-go/gentype) drop the
// caller's ctx before it ever reaches a PrependReactor, so a reactor cannot observe
// cancellation and can't be used to prove ctx propagation. These wrappers instead record
// the exact ctx.Context each call received, so tests can assert the caller's ctx (tagged
// with a canary value) is the one that actually reaches the storage client, rather than
// some context.Background()/context.TODO() substitute.
type ctxCapturingVulnerabilityManifests struct {
	spdxv1beta1.VulnerabilityManifestInterface
	getCtx, createCtx, updateCtx context.Context
}

func (w *ctxCapturingVulnerabilityManifests) Get(ctx context.Context, name string, opts metav1.GetOptions) (*v1beta1.VulnerabilityManifest, error) {
	w.getCtx = ctx
	return w.VulnerabilityManifestInterface.Get(ctx, name, opts)
}

func (w *ctxCapturingVulnerabilityManifests) Create(ctx context.Context, obj *v1beta1.VulnerabilityManifest, opts metav1.CreateOptions) (*v1beta1.VulnerabilityManifest, error) {
	w.createCtx = ctx
	return w.VulnerabilityManifestInterface.Create(ctx, obj, opts)
}

func (w *ctxCapturingVulnerabilityManifests) Update(ctx context.Context, obj *v1beta1.VulnerabilityManifest, opts metav1.UpdateOptions) (*v1beta1.VulnerabilityManifest, error) {
	w.updateCtx = ctx
	return w.VulnerabilityManifestInterface.Update(ctx, obj, opts)
}

type ctxCapturingSBOMSyfts struct {
	spdxv1beta1.SBOMSyftInterface
	getCtx, createCtx, updateCtx context.Context
}

func (w *ctxCapturingSBOMSyfts) Get(ctx context.Context, name string, opts metav1.GetOptions) (*v1beta1.SBOMSyft, error) {
	w.getCtx = ctx
	return w.SBOMSyftInterface.Get(ctx, name, opts)
}

func (w *ctxCapturingSBOMSyfts) Create(ctx context.Context, obj *v1beta1.SBOMSyft, opts metav1.CreateOptions) (*v1beta1.SBOMSyft, error) {
	w.createCtx = ctx
	return w.SBOMSyftInterface.Create(ctx, obj, opts)
}

func (w *ctxCapturingSBOMSyfts) Update(ctx context.Context, obj *v1beta1.SBOMSyft, opts metav1.UpdateOptions) (*v1beta1.SBOMSyft, error) {
	w.updateCtx = ctx
	return w.SBOMSyftInterface.Update(ctx, obj, opts)
}

type ctxCapturingOVECs struct {
	spdxv1beta1.OpenVulnerabilityExchangeContainerInterface
	getCtx, createCtx, updateCtx context.Context
}

func (w *ctxCapturingOVECs) Get(ctx context.Context, name string, opts metav1.GetOptions) (*v1beta1.OpenVulnerabilityExchangeContainer, error) {
	w.getCtx = ctx
	return w.OpenVulnerabilityExchangeContainerInterface.Get(ctx, name, opts)
}

func (w *ctxCapturingOVECs) Create(ctx context.Context, obj *v1beta1.OpenVulnerabilityExchangeContainer, opts metav1.CreateOptions) (*v1beta1.OpenVulnerabilityExchangeContainer, error) {
	w.createCtx = ctx
	return w.OpenVulnerabilityExchangeContainerInterface.Create(ctx, obj, opts)
}

func (w *ctxCapturingOVECs) Update(ctx context.Context, obj *v1beta1.OpenVulnerabilityExchangeContainer, opts metav1.UpdateOptions) (*v1beta1.OpenVulnerabilityExchangeContainer, error) {
	w.updateCtx = ctx
	return w.OpenVulnerabilityExchangeContainerInterface.Update(ctx, obj, opts)
}

type ctxCapturingVulnerabilityManifestSummaries struct {
	spdxv1beta1.VulnerabilityManifestSummaryInterface
	getCtx, createCtx, updateCtx context.Context
	getResourceVersion           string
}

func (w *ctxCapturingVulnerabilityManifestSummaries) Get(ctx context.Context, name string, opts metav1.GetOptions) (*v1beta1.VulnerabilityManifestSummary, error) {
	w.getCtx = ctx
	w.getResourceVersion = opts.ResourceVersion
	return w.VulnerabilityManifestSummaryInterface.Get(ctx, name, opts)
}

func (w *ctxCapturingVulnerabilityManifestSummaries) Create(ctx context.Context, obj *v1beta1.VulnerabilityManifestSummary, opts metav1.CreateOptions) (*v1beta1.VulnerabilityManifestSummary, error) {
	w.createCtx = ctx
	return w.VulnerabilityManifestSummaryInterface.Create(ctx, obj, opts)
}

func (w *ctxCapturingVulnerabilityManifestSummaries) Update(ctx context.Context, obj *v1beta1.VulnerabilityManifestSummary, opts metav1.UpdateOptions) (*v1beta1.VulnerabilityManifestSummary, error) {
	w.updateCtx = ctx
	return w.VulnerabilityManifestSummaryInterface.Update(ctx, obj, opts)
}

type ctxCapturingSBOMSyftFiltereds struct {
	spdxv1beta1.SBOMSyftFilteredInterface
	getCtx, createCtx, updateCtx context.Context
}

func (w *ctxCapturingSBOMSyftFiltereds) Get(ctx context.Context, name string, opts metav1.GetOptions) (*v1beta1.SBOMSyftFiltered, error) {
	w.getCtx = ctx
	return w.SBOMSyftFilteredInterface.Get(ctx, name, opts)
}

func (w *ctxCapturingSBOMSyftFiltereds) Create(ctx context.Context, obj *v1beta1.SBOMSyftFiltered, opts metav1.CreateOptions) (*v1beta1.SBOMSyftFiltered, error) {
	w.createCtx = ctx
	return w.SBOMSyftFilteredInterface.Create(ctx, obj, opts)
}

func (w *ctxCapturingSBOMSyftFiltereds) Update(ctx context.Context, obj *v1beta1.SBOMSyftFiltered, opts metav1.UpdateOptions) (*v1beta1.SBOMSyftFiltered, error) {
	w.updateCtx = ctx
	return w.SBOMSyftFilteredInterface.Update(ctx, obj, opts)
}

type ctxCapturingContainerProfiles struct {
	spdxv1beta1.ContainerProfileInterface
	getCtx, createCtx, updateCtx context.Context
}

func (w *ctxCapturingContainerProfiles) Get(ctx context.Context, name string, opts metav1.GetOptions) (*v1beta1.ContainerProfile, error) {
	w.getCtx = ctx
	return w.ContainerProfileInterface.Get(ctx, name, opts)
}

func (w *ctxCapturingContainerProfiles) Create(ctx context.Context, obj *v1beta1.ContainerProfile, opts metav1.CreateOptions) (*v1beta1.ContainerProfile, error) {
	w.createCtx = ctx
	return w.ContainerProfileInterface.Create(ctx, obj, opts)
}

func (w *ctxCapturingContainerProfiles) Update(ctx context.Context, obj *v1beta1.ContainerProfile, opts metav1.UpdateOptions) (*v1beta1.ContainerProfile, error) {
	w.updateCtx = ctx
	return w.ContainerProfileInterface.Update(ctx, obj, opts)
}

// ctxCapturingClient wraps a real (fake) SpdxV1beta1Interface, swapping in ctx-recording
// wrappers for the sub-clients exercised by the ctxPropagated tests below, while delegating
// everything else untouched.
type ctxCapturingClient struct {
	spdxv1beta1.SpdxV1beta1Interface
	vulnManifests     map[string]*ctxCapturingVulnerabilityManifests
	sbomSyfts         map[string]*ctxCapturingSBOMSyfts
	ovecs             map[string]*ctxCapturingOVECs
	vulnSummaries     map[string]*ctxCapturingVulnerabilityManifestSummaries
	sbomSyftFiltereds map[string]*ctxCapturingSBOMSyftFiltereds
	containerProfiles map[string]*ctxCapturingContainerProfiles
}

// The accessor methods below are called once per storage operation (e.g. StoreVEX calls
// OpenVulnerabilityExchangeContainers(ns) separately for its Get and then again for its
// Create/Update), so the wrapper must be memoized rather than replaced on every call, or
// later calls' captured ctx would clobber earlier ones.

func (c *ctxCapturingClient) VulnerabilityManifests(namespace string) spdxv1beta1.VulnerabilityManifestInterface {
	if c.vulnManifests == nil {
		c.vulnManifests = map[string]*ctxCapturingVulnerabilityManifests{}
	}
	if _, ok := c.vulnManifests[namespace]; !ok {
		c.vulnManifests[namespace] = &ctxCapturingVulnerabilityManifests{VulnerabilityManifestInterface: c.SpdxV1beta1Interface.VulnerabilityManifests(namespace)}
	}
	return c.vulnManifests[namespace]
}

func (c *ctxCapturingClient) SBOMSyfts(namespace string) spdxv1beta1.SBOMSyftInterface {
	if c.sbomSyfts == nil {
		c.sbomSyfts = map[string]*ctxCapturingSBOMSyfts{}
	}
	if _, ok := c.sbomSyfts[namespace]; !ok {
		c.sbomSyfts[namespace] = &ctxCapturingSBOMSyfts{SBOMSyftInterface: c.SpdxV1beta1Interface.SBOMSyfts(namespace)}
	}
	return c.sbomSyfts[namespace]
}

func (c *ctxCapturingClient) OpenVulnerabilityExchangeContainers(namespace string) spdxv1beta1.OpenVulnerabilityExchangeContainerInterface {
	if c.ovecs == nil {
		c.ovecs = map[string]*ctxCapturingOVECs{}
	}
	if _, ok := c.ovecs[namespace]; !ok {
		c.ovecs[namespace] = &ctxCapturingOVECs{OpenVulnerabilityExchangeContainerInterface: c.SpdxV1beta1Interface.OpenVulnerabilityExchangeContainers(namespace)}
	}
	return c.ovecs[namespace]
}

func (c *ctxCapturingClient) VulnerabilityManifestSummaries(namespace string) spdxv1beta1.VulnerabilityManifestSummaryInterface {
	if c.vulnSummaries == nil {
		c.vulnSummaries = map[string]*ctxCapturingVulnerabilityManifestSummaries{}
	}
	if _, ok := c.vulnSummaries[namespace]; !ok {
		c.vulnSummaries[namespace] = &ctxCapturingVulnerabilityManifestSummaries{VulnerabilityManifestSummaryInterface: c.SpdxV1beta1Interface.VulnerabilityManifestSummaries(namespace)}
	}
	return c.vulnSummaries[namespace]
}

func (c *ctxCapturingClient) SBOMSyftFiltereds(namespace string) spdxv1beta1.SBOMSyftFilteredInterface {
	if c.sbomSyftFiltereds == nil {
		c.sbomSyftFiltereds = map[string]*ctxCapturingSBOMSyftFiltereds{}
	}
	if _, ok := c.sbomSyftFiltereds[namespace]; !ok {
		c.sbomSyftFiltereds[namespace] = &ctxCapturingSBOMSyftFiltereds{SBOMSyftFilteredInterface: c.SpdxV1beta1Interface.SBOMSyftFiltereds(namespace)}
	}
	return c.sbomSyftFiltereds[namespace]
}

func (c *ctxCapturingClient) ContainerProfiles(namespace string) spdxv1beta1.ContainerProfileInterface {
	if c.containerProfiles == nil {
		c.containerProfiles = map[string]*ctxCapturingContainerProfiles{}
	}
	if _, ok := c.containerProfiles[namespace]; !ok {
		c.containerProfiles[namespace] = &ctxCapturingContainerProfiles{ContainerProfileInterface: c.SpdxV1beta1Interface.ContainerProfiles(namespace)}
	}
	return c.containerProfiles[namespace]
}

type ctxCanaryKey struct{}

// canaryCtx returns a context carrying a unique, per-call marker value so tests can assert
// on referential identity (via the canary) rather than just "a context was passed" - a nil
// or unrelated context.Context would not carry this value.
func canaryCtx() context.Context {
	return context.WithValue(context.Background(), ctxCanaryKey{}, "canary")
}

func requireCanaryCtx(t *testing.T, got context.Context) {
	t.Helper()
	require.NotNil(t, got)
	require.Equal(t, "canary", got.Value(ctxCanaryKey{}))
}

func TestAPIServerStore_GetCVE_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	_, _ = a.GetCVE(canaryCtx(), name, "", "", "")
	require.Contains(t, wrapped.vulnManifests, a.Namespace)
	requireCanaryCtx(t, wrapped.vulnManifests[a.Namespace].getCtx)
}

func TestAPIServerStore_GetSBOM_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	_, _ = a.GetSBOM(canaryCtx(), name, "")
	require.Contains(t, wrapped.sbomSyfts, a.Namespace)
	requireCanaryCtx(t, wrapped.sbomSyfts[a.Namespace].getCtx)
}

func TestAPIServerStore_GetCVESummary_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(canaryCtx(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	_, _ = a.GetCVESummary(ctx)
	require.Contains(t, wrapped.vulnSummaries, "anyNamespaceJob")
	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].getCtx)
}

func TestAPIServerStore_GetCVESummary_WorkloadNamespace(t *testing.T) {
	clientset := newFakeStorageClientset()
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	workload := domain.ScanCommand{
		Wlid: "wlid://cluster-aaa/namespace-custom-workload-ns/deployment-my-deployment",
		Args: map[string]interface{}{
			domain.ArgsName:      "my-deployment",
			domain.ArgsNamespace: "custom-workload-ns",
		},
		ContainerName: "main",
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		ImageTag:      "nginx:latest",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	require.NoError(t, a.StoreCVESummaryStub(ctx, "Success"))

	summary, err := a.GetCVESummary(ctx)
	require.NoError(t, err)
	require.NotNil(t, summary)
	require.Equal(t, "deployment-my-deployment-main", summary.Name)

	storedInNs, err := clientset.SpdxV1beta1().VulnerabilityManifestSummaries("custom-workload-ns").Get(ctx, "deployment-my-deployment-main", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, storedInNs)

	_, err = clientset.SpdxV1beta1().VulnerabilityManifestSummaries("kubescape").Get(ctx, "deployment-my-deployment-main", metav1.GetOptions{})
	require.Error(t, err)
	require.True(t, apierrors.IsNotFound(err))
}

func TestAPIServerStore_GetCVESummary_FallbackNamespace(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)

	workload := domain.ScanCommand{
		ImageSlug: "nginx-latest",
		ImageHash: "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		ImageTag:  "nginx:latest",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	res, err := a.GetCVESummary(ctx)
	require.NoError(t, err)
	require.Nil(t, res)

	require.Contains(t, wrapped.vulnSummaries, "kubescape")
}

func TestAPIServerStore_GetCVESummary_returnsTransientError(t *testing.T) {
	clientset := newFakeStorageClientset()
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	clientset.PrependReactor("get", "vulnerabilitymanifestsummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, injectedErr
	})
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.TODO(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	_, err := a.GetCVESummary(ctx)
	require.ErrorIs(t, err, injectedErr)
}

func TestAPIServerStore_StoreCVE_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	require.NoError(t, a.StoreCVE(canaryCtx(), domain.CVEManifest{Name: name}, false))
	require.Contains(t, wrapped.vulnManifests, a.Namespace)
	requireCanaryCtx(t, wrapped.vulnManifests[a.Namespace].createCtx)
}

func TestAPIServerStore_StoreSBOM_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	require.NoError(t, a.StoreSBOM(canaryCtx(), domain.SBOM{Name: name}, false))
	require.Contains(t, wrapped.sbomSyfts, a.Namespace)
	requireCanaryCtx(t, wrapped.sbomSyfts[a.Namespace].createCtx)
}

func TestAPIServerStore_StoreVEX_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	cve := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}
	require.NoError(t, a.StoreVEX(canaryCtx(), cve, cve, false))
	require.Contains(t, wrapped.ovecs, a.Namespace)
	requireCanaryCtx(t, wrapped.ovecs[a.Namespace].getCtx)
	requireCanaryCtx(t, wrapped.ovecs[a.Namespace].createCtx)
}

// TestAPIServerStore_GetSecurityExceptions_PropagatesListErrors is a regression test for
// #477: GetSecurityExceptions used to only log a List() failure and always return a nil
// error, which silently defeated the cacheable=false guard in
// BackendAdapter.GetCVEExceptions (that guard only fires when this method's error is
// non-nil). A List() failure on either the namespaced or cluster-scoped resource must now
// surface as a non-nil returned error.
func TestAPIServerStore_GetSecurityExceptions_PropagatesListErrors(t *testing.T) {
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))

	tests := []struct {
		name         string
		namespace    string
		failResource string
	}{
		{name: "namespaced list fails", namespace: "kubescape", failResource: "securityexceptions"},
		{name: "cluster-scoped list fails", namespace: "kubescape", failResource: "clustersecurityexceptions"},
		{name: "cluster-scoped list fails, no namespace given", namespace: "", failResource: "clustersecurityexceptions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
				securityExceptionGVR:        "SecurityExceptionList",
				clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
			})
			dynClient.PrependReactor("list", tt.failResource, func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, injectedErr
			})
			a := &APIServerStore{DynamicClient: dynClient, Namespace: "kubescape"}

			_, _, err := a.GetSecurityExceptions(context.TODO(), tt.namespace)
			require.Error(t, err, "a List() failure must surface as a non-nil error, not just a log line")
			assert.True(t, stderrors.Is(err, injectedErr))
		})
	}
}

// TestAPIServerStore_GetSecurityExceptions_NoErrorOnSuccess guards against a regression in
// the other direction: joining a nil error slice must still return nil, not a non-nil
// "empty" error, so a successful call keeps behaving exactly as before.
func TestAPIServerStore_GetSecurityExceptions_NoErrorOnSuccess(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	se, cse, err := a.GetSecurityExceptions(context.TODO(), "kubescape")
	require.NoError(t, err)
	assert.Empty(t, se)
	assert.Empty(t, cse)
}

// TestAPIServerStore_GetSecurityExceptions_CachesAcrossWorkloads is a regression test for
// #510: GetSecurityExceptions used to issue a fresh List() call for both CRD types on every
// invocation, even though the raw list is identical for every workload sharing the same
// namespace (SecurityException) or the same cluster (ClusterSecurityException). List() call
// counters prove the cache collapses repeated calls within the TTL into a single List(), and
// that a genuinely new namespace still gets its own namespaced list while reusing the
// already-cached cluster-scoped one.
func TestAPIServerStore_GetSecurityExceptions_CachesAcrossWorkloads(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})

	var seListCalls, cseListCalls int32
	dynClient.PrependReactor("list", "securityexceptions", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&seListCalls, 1)
		return false, nil, nil
	})
	dynClient.PrependReactor("list", "clustersecurityexceptions", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&cseListCalls, 1)
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient:              dynClient,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}

	// Two calls for the same namespace, simulating two distinct workloads/images scanned in it.
	_, _, err := a.GetSecurityExceptions(context.TODO(), "ns-a")
	require.NoError(t, err)
	_, _, err = a.GetSecurityExceptions(context.TODO(), "ns-a")
	require.NoError(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(&seListCalls), "second call for the same namespace should be served from cache")
	assert.Equal(t, int32(1), atomic.LoadInt32(&cseListCalls), "second call should also reuse the cached cluster-scoped list")

	// A different namespace needs its own namespaced list, but the cluster-scoped list is
	// shared across every namespace and must still come from cache.
	_, _, err = a.GetSecurityExceptions(context.TODO(), "ns-b")
	require.NoError(t, err)
	assert.Equal(t, int32(2), atomic.LoadInt32(&seListCalls), "a new namespace is a cache miss for the namespaced list")
	assert.Equal(t, int32(1), atomic.LoadInt32(&cseListCalls), "ClusterSecurityExceptions are cluster-wide and must not be re-listed per namespace")
}

// TestAPIServerStore_GetSecurityExceptions_DoesNotCacheListFailures guards the self-healing
// property #477 relies on: a List() failure must never populate the cache, or a transient
// apiserver hiccup would be pinned as "no exceptions" for the full cache TTL instead of being
// retried on the next call.
func TestAPIServerStore_GetSecurityExceptions_DoesNotCacheListFailures(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})

	var calls int32
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	dynClient.PrependReactor("list", "clustersecurityexceptions", func(k8stesting.Action) (bool, runtime.Object, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return true, nil, injectedErr
		}
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient:              dynClient,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}

	_, _, err := a.GetSecurityExceptions(context.TODO(), "")
	require.Error(t, err)

	_, _, err = a.GetSecurityExceptions(context.TODO(), "")
	require.NoError(t, err, "a failed List() must not be cached, so the next call retries instead of replaying the failure")
	assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
}

// TestAPIServerStore_ListSecurityExceptions_CoalescesConcurrentMisses is the regression test
// for #916: concurrent callers racing the same namespaced cache-miss key must share a single
// List() call instead of every one of them independently repeating it. #510's cache alone only
// collapses List() calls spread out over time (repeated calls within the TTL); it does nothing
// for N callers that all miss the same key at once, which scanConcurrency > 1 makes routine --
// every securityExceptionListCacheTTL (30s) window, and on every real SecurityException CRD
// change, since invalidation forces every in-flight scan into the same miss window together.
//
// This calls listSecurityExceptions directly (rather than through GetSecurityExceptions, which
// also calls listClusterSecurityExceptions afterward) so securityExceptionCacheMissHook's
// barrier -- every one of the n callers blocks in it until all n have arrived -- only has to
// count one hook hit per caller: GetSecurityExceptions' two calls are sequential within one
// goroutine, so a hook that blocks synchronously would only ever see the first of each
// goroutine's two hits before that goroutine stalls, and could never reach a threshold sized
// for both.
func TestAPIServerStore_ListSecurityExceptions_CoalescesConcurrentMisses(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR: "SecurityExceptionList",
	})

	const n = 20
	var joined int32
	allJoined := make(chan struct{})
	var listCalls int32
	// The reactor only ever runs inside the one goroutine singleflight picks as leader for
	// cacheKey, so blocking it here -- until every one of the n callers has passed the
	// (non-blocking) miss hook below -- is what actually forces genuine contention: the leader
	// cannot finish and release the singleflight call until every other caller has had the
	// chance to reach DoChan and join it. A hook that blocked callers itself, before any of
	// them could reach DoChan, would only prove they all *arrived*, not that they *overlapped*
	// -- the scheduler is free to run each one to completion before waking the next, especially
	// on a CPU-constrained CI runner, which is exactly what let all n become their own leader
	// despite such a hook faithfully unblocking at n. Mirrors registryauth's
	// credentialCache.onMiss + fetch split, used the same way in #569's own test.
	dynClient.PrependReactor("list", "securityexceptions", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&listCalls, 1)
		<-allJoined
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient:              dynClient,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}
	a.securityExceptionCacheMissHook = func() {
		if atomic.AddInt32(&joined, 1) == n {
			close(allJoined)
		}
	}

	var wg sync.WaitGroup
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			_, errs[i] = a.listSecurityExceptions(context.Background(), "ns-a")
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		require.NoError(t, err, "call %d", i)
	}
	assert.Equal(t, int32(1), atomic.LoadInt32(&listCalls),
		"N concurrent misses for the same namespace must share a single List() call")
}

// TestAPIServerStore_ListClusterSecurityExceptions_CoalescesConcurrentMisses is the
// cluster-scoped counterpart of the test above. It matters more in practice than the
// namespaced case: clusterSecurityExceptionListCacheKey is a single key shared by every
// namespace's scans in the process, so a miss window here is contended by the whole process'
// concurrent scan volume, not just one namespace's.
func TestAPIServerStore_ListClusterSecurityExceptions_CoalescesConcurrentMisses(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})

	const n = 20
	var joined int32
	allJoined := make(chan struct{})
	var listCalls int32
	// See TestAPIServerStore_ListSecurityExceptions_CoalescesConcurrentMisses for why the
	// blocking lives in the reactor (which only the singleflight leader ever reaches), not in
	// the miss hook (which every caller reaches, and must not block, or none of them can ever
	// race each other into DoChan).
	dynClient.PrependReactor("list", "clustersecurityexceptions", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&listCalls, 1)
		<-allJoined
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient:              dynClient,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}
	a.securityExceptionCacheMissHook = func() {
		if atomic.AddInt32(&joined, 1) == n {
			close(allJoined)
		}
	}

	var wg sync.WaitGroup
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			_, errs[i] = a.listClusterSecurityExceptions(context.Background())
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		require.NoError(t, err, "call %d", i)
	}
	assert.Equal(t, int32(1), atomic.LoadInt32(&listCalls),
		"N concurrent misses for the cluster-wide list must share a single List() call")
}

// TestAPIServerStore_GetSecurityExceptions_CallerCancellationDoesNotAbortSharedFetch is a
// regression test for #916: GetSecurityExceptions' underlying List() calls are now shared
// across every concurrent caller racing the same cache-miss key (see
// coalescedSecurityExceptionList), so one caller's ctx canceling must not cancel the List()
// call out from under every other caller sharing it -- only that one caller's own wait ends
// early, with its own ctx error. Before #916 this asserted the opposite (that cancellation did
// propagate to the List() call): with only one caller ever running "the" call, that was
// correct; sharing a call across callers means it can no longer belong to any single one of
// them.
func TestAPIServerStore_GetSecurityExceptions_CallerCancellationDoesNotAbortSharedFetch(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})
	wrapped := &ctxCapturingDynamicClient{Interface: dynClient}

	listInFlight := make(chan struct{})
	releaseList := make(chan struct{})
	var listCtx context.Context
	wrapped.resources = map[schema.GroupVersionResource]*ctxCapturingResource{
		clusterSecurityExceptionGVR: {
			ResourceInterface: dynClient.Resource(clusterSecurityExceptionGVR),
			hook: func(ctx context.Context) {
				listCtx = ctx
				close(listInFlight)
				<-releaseList
			},
		},
	}

	a := &APIServerStore{DynamicClient: wrapped, Namespace: "kubescape"}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := a.GetSecurityExceptions(ctx, "kubescape")
		done <- err
	}()

	select {
	case <-listInFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("List() never reached the point where it should be in flight")
	}

	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled, "a caller whose own ctx is canceled must return promptly with its own ctx error")
	case <-time.After(5 * time.Second):
		t.Fatal("GetSecurityExceptions never returned after its own ctx was canceled")
	}

	select {
	case <-listCtx.Done():
		t.Error("the shared List() call must not be canceled by one caller's ctx cancellation")
	default:
	}

	close(releaseList) // let the still-running fetch finish so it doesn't leak past the test
}

// TestAPIServerStore_ListSecurityExceptions_DoesNotRepopulateAfterRacingInvalidation is a
// regression test for #733: enableSecurityExceptionCacheInvalidation evicts a cache key as soon
// as its CRD changes, but a List() already in flight for that key when the change lands used to
// still write its now-stale result back to the cache once it returned, silently undoing the
// invalidation. The hook blocks the fake client's List() call exactly where the real one would
// be in flight against a real apiserver, letting the test fire the informer's invalidation
// handler while List() hasn't returned yet - the same interleaving the issue describes.
func TestAPIServerStore_ListSecurityExceptions_DoesNotRepopulateAfterRacingInvalidation(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})
	wrapped := &ctxCapturingDynamicClient{Interface: dynClient}

	listInFlight := make(chan struct{})
	releaseList := make(chan struct{})
	wrapped.resources = map[schema.GroupVersionResource]*ctxCapturingResource{
		securityExceptionGVR: {
			ResourceInterface: dynClient.Resource(securityExceptionGVR),
			hook: func(context.Context) {
				close(listInFlight)
				<-releaseList
			},
		},
	}

	a := &APIServerStore{
		DynamicClient:              wrapped,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}

	done := make(chan struct{})
	var listErr error
	go func() {
		defer close(done)
		_, _, listErr = a.GetSecurityExceptions(context.Background(), "ns-a")
	}()

	select {
	case <-listInFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("List() never reached the point where it should be in flight")
	}

	// Simulate a SecurityException change in ns-a landing while the List() above is still in
	// flight, the same way the informer's event handler would invoke this on a real change.
	a.invalidateSecurityExceptionCacheForObject(&unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": map[string]interface{}{"namespace": "ns-a"},
	}})

	close(releaseList)
	select {
	case <-done:
		assert.NoError(t, listErr)
	case <-time.After(5 * time.Second):
		t.Fatal("GetSecurityExceptions never returned")
	}

	_, ok := a.securityExceptionListCache.Get("se/ns-a")
	assert.False(t, ok, "a List() that raced an invalidation must not repopulate the cache with its now-stale result")
}

// TestAPIServerStore_ListClusterSecurityExceptions_DoesNotRepopulateAfterRacingInvalidation is
// the cluster-scoped counterpart of the test above, for invalidateClusterSecurityExceptionCache.
func TestAPIServerStore_ListClusterSecurityExceptions_DoesNotRepopulateAfterRacingInvalidation(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})
	wrapped := &ctxCapturingDynamicClient{Interface: dynClient}

	listInFlight := make(chan struct{})
	releaseList := make(chan struct{})
	wrapped.resources = map[schema.GroupVersionResource]*ctxCapturingResource{
		clusterSecurityExceptionGVR: {
			ResourceInterface: dynClient.Resource(clusterSecurityExceptionGVR),
			hook: func(context.Context) {
				close(listInFlight)
				<-releaseList
			},
		},
	}

	a := &APIServerStore{
		DynamicClient:              wrapped,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}

	done := make(chan struct{})
	var listErr error
	go func() {
		defer close(done)
		_, _, listErr = a.GetSecurityExceptions(context.Background(), "")
	}()

	select {
	case <-listInFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("List() never reached the point where it should be in flight")
	}

	a.invalidateClusterSecurityExceptionCache()

	close(releaseList)
	select {
	case <-done:
		assert.NoError(t, listErr)
	case <-time.After(5 * time.Second):
		t.Fatal("GetSecurityExceptions never returned")
	}

	_, ok := a.securityExceptionListCache.Get(clusterSecurityExceptionListCacheKey)
	assert.False(t, ok, "a List() that raced an invalidation must not repopulate the cache with its now-stale result")
}

// TestAPIServerStore_TrySetSecurityExceptionCache_GenerationMismatchSkipsWrite unit-tests the
// compare-and-swap primitive directly, without goroutines: the write must be skipped whenever an
// invalidation bumped the generation after the snapshot the caller took before its List() call.
func TestAPIServerStore_TrySetSecurityExceptionCache_GenerationMismatchSkipsWrite(t *testing.T) {
	a := &APIServerStore{securityExceptionListCache: cache.New(time.Minute)}

	seenGeneration := a.beginSecurityExceptionCacheRefresh("se/ns-a")
	a.invalidateSecurityExceptionCacheKey("se/ns-a") // simulates a CRD change landing mid-List()
	a.trySetSecurityExceptionCache("se/ns-a", seenGeneration, []sev1beta1.SecurityException{{}})

	_, ok := a.securityExceptionListCache.Get("se/ns-a")
	assert.False(t, ok, "a stale generation must prevent the write")
}

// TestAPIServerStore_TrySetSecurityExceptionCache_GenerationMatchWrites is the non-racing
// counterpart: with no invalidation in between, the write must still succeed exactly as before
// this fix, so #733's fix does not change GetSecurityExceptions' behavior on the common path.
func TestAPIServerStore_TrySetSecurityExceptionCache_GenerationMatchWrites(t *testing.T) {
	a := &APIServerStore{securityExceptionListCache: cache.New(time.Minute)}

	seenGeneration := a.beginSecurityExceptionCacheRefresh("se/ns-a")
	a.trySetSecurityExceptionCache("se/ns-a", seenGeneration, []sev1beta1.SecurityException{{}})

	cached, ok := a.securityExceptionListCache.Get("se/ns-a")
	require.True(t, ok, "an unraced write must still populate the cache")
	assert.Len(t, cached.([]sev1beta1.SecurityException), 1)
}

// TestAPIServerStore_InvalidateAllSecurityExceptionCaches_CoversInFlightKey is a regression test
// for the "unrecognized object" fallback path in invalidateSecurityExceptionCacheForObject: it
// must invalidate a namespace whose List() is in flight (and so has no value in
// securityExceptionListCache yet, only an entry in securityExceptionCacheEntries), not just
// namespaces that already have a cached value to range over.
func TestAPIServerStore_InvalidateAllSecurityExceptionCaches_CoversInFlightKey(t *testing.T) {
	a := &APIServerStore{securityExceptionListCache: cache.New(time.Minute)}

	seenGeneration := a.beginSecurityExceptionCacheRefresh("se/ns-a") // List() "in flight", no Set() yet

	a.invalidateSecurityExceptionCacheForObject(&unstructured.Unstructured{}) // unresolvable -> invalidate all

	a.trySetSecurityExceptionCache("se/ns-a", seenGeneration, []sev1beta1.SecurityException{{}})

	_, ok := a.securityExceptionListCache.Get("se/ns-a")
	assert.False(t, ok, "an in-flight key must be covered by the invalidate-all fallback, not just already-cached keys")
}

func TestAPIServerStore_InvalidateSecurityExceptionCacheForObject(t *testing.T) {
	a := &APIServerStore{securityExceptionListCache: cache.New(time.Minute)}
	a.securityExceptionListCache.Set("se/ns-a", []sev1beta1.SecurityException{{}}, time.Minute)
	a.securityExceptionListCache.Set("se/ns-b", []sev1beta1.SecurityException{{}}, time.Minute)
	a.securityExceptionListCache.Set(clusterSecurityExceptionListCacheKey, []sev1beta1.ClusterSecurityException{{}}, time.Minute)

	a.invalidateSecurityExceptionCacheForObject(&unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": map[string]interface{}{
			"namespace": "ns-a",
		},
	}})

	_, ok := a.securityExceptionListCache.Get("se/ns-a")
	assert.False(t, ok, "the changed namespace must be evicted immediately")
	_, ok = a.securityExceptionListCache.Get("se/ns-b")
	assert.True(t, ok, "other namespaces must stay cached")
	_, ok = a.securityExceptionListCache.Get(clusterSecurityExceptionListCacheKey)
	assert.True(t, ok, "cluster-scoped exceptions must not be evicted by a namespaced change")
}

func TestAPIServerStore_InvalidateClusterSecurityExceptionCache(t *testing.T) {
	a := &APIServerStore{securityExceptionListCache: cache.New(time.Minute)}
	a.securityExceptionListCache.Set("se/ns-a", []sev1beta1.SecurityException{{}}, time.Minute)
	a.securityExceptionListCache.Set(clusterSecurityExceptionListCacheKey, []sev1beta1.ClusterSecurityException{{}}, time.Minute)

	a.invalidateClusterSecurityExceptionCache()

	_, ok := a.securityExceptionListCache.Get(clusterSecurityExceptionListCacheKey)
	assert.False(t, ok, "cluster-scoped cache must be evicted immediately")
	_, ok = a.securityExceptionListCache.Get("se/ns-a")
	assert.True(t, ok, "namespaced exceptions must stay cached")
}

// ctxCapturingResource wraps a dynamic.ResourceInterface, invoking a hook synchronously with
// the ctx passed into List/Get, before delegating to the real call. The hook lets a test cancel
// the caller's ctx *while the K8s API call is in flight* and assert the effect on the ctx the
// call actually received - the only way to distinguish a derived ctx (context.WithTimeout(ctx,
// ...), which is canceled immediately) from a context.WithoutCancel-detached one (which is not),
// since by the time the surrounding APIServerStore method returns, its own `defer cancel()`
// has already canceled the derived ctx either way.
type ctxCapturingResource struct {
	dynamic.ResourceInterface
	hook func(ctx context.Context)
}

func (r *ctxCapturingResource) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	if r.hook != nil {
		r.hook(ctx)
	}
	return r.ResourceInterface.List(ctx, opts)
}

func (r *ctxCapturingResource) Get(ctx context.Context, name string, opts metav1.GetOptions, subresources ...string) (*unstructured.Unstructured, error) {
	if r.hook != nil {
		r.hook(ctx)
	}
	return r.ResourceInterface.Get(ctx, name, opts, subresources...)
}

// Namespace mutates the receiver in place (rather than returning a fresh wrapper) so that a
// subsequent List/Get on the namespaced handle still runs through the same hook.
func (r *ctxCapturingResource) Namespace(ns string) dynamic.ResourceInterface {
	r.ResourceInterface = r.ResourceInterface.(dynamic.NamespaceableResourceInterface).Namespace(ns)
	return r
}

// ctxCapturingDynamicClient wraps a dynamic.Interface, returning the pre-registered
// ctxCapturingResource for a GVR (see resources) so a test's hook is preserved, or a
// pass-through one otherwise.
type ctxCapturingDynamicClient struct {
	dynamic.Interface
	resources map[schema.GroupVersionResource]*ctxCapturingResource
}

func (c *ctxCapturingDynamicClient) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	if c.resources == nil {
		c.resources = map[schema.GroupVersionResource]*ctxCapturingResource{}
	}
	if _, ok := c.resources[gvr]; !ok {
		c.resources[gvr] = &ctxCapturingResource{ResourceInterface: c.Interface.Resource(gvr)}
	}
	return c.resources[gvr]
}

// requireHookObservesCancellation builds a hook for ctxCapturingResource that, the first time
// it runs, cancels the caller's ctx and asserts the ctx received by the K8s API call is
// canceled too - proving it derives from the caller's ctx instead of detaching from it via
// context.WithoutCancel.
func requireHookObservesCancellation(t *testing.T, cancel func()) (hook func(ctx context.Context), called *bool) {
	t.Helper()
	calledFlag := false
	return func(ctx context.Context) {
		calledFlag = true
		select {
		case <-ctx.Done():
			t.Error("ctx passed to the K8s API call must not already be canceled before the caller's ctx is canceled")
		default:
		}
		cancel()
		assert.ErrorIs(t, ctx.Err(), context.Canceled, "canceling the caller's ctx must cancel the ctx passed to the K8s API call")
	}, &calledFlag
}

func TestAPIServerStore_GetWorkloadLabels_HonorsCallerCancellation(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{})
	wrapped := &ctxCapturingDynamicClient{Interface: dynClient}
	a := &APIServerStore{DynamicClient: wrapped, Namespace: "kubescape"}

	podGVR, err := k8sinterface.GetGroupVersionResource("Pod")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hook, called := requireHookObservesCancellation(t, cancel)
	wrapped.resources = map[schema.GroupVersionResource]*ctxCapturingResource{
		podGVR: {ResourceInterface: dynClient.Resource(podGVR), hook: hook},
	}

	_, _ = a.GetWorkloadLabels(ctx, "kubescape", "Pod", "mypod")
	require.True(t, *called, "the Get call the hook was attached to must have run")
}

func TestAPIServerStore_GetNamespaceLabels_HonorsCallerCancellation(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{})
	wrapped := &ctxCapturingDynamicClient{Interface: dynClient}
	a := &APIServerStore{DynamicClient: wrapped, Namespace: "kubescape"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hook, called := requireHookObservesCancellation(t, cancel)
	wrapped.resources = map[schema.GroupVersionResource]*ctxCapturingResource{
		namespaceGVR: {ResourceInterface: dynClient.Resource(namespaceGVR), hook: hook},
	}

	_, _ = a.GetNamespaceLabels(ctx, "myns")
	require.True(t, *called, "the Get call the hook was attached to must have run")
}

// TestAPIServerStore_GetWorkloadLabels_Caches is a regression test for #919:
// GetWorkloadLabels used to issue a fresh Get() call on every invocation, even though the
// labels are identical for every container of the same workload -- BuildExceptionTarget
// resolves them on every BackendAdapter.exceptionsCache miss, and that cache is keyed per
// container, so a single ScanCP call for an N-container workload used to fan this out into N
// Get()s for one object. A Get() call counter proves the cache collapses repeated calls for
// the same workload into a single Get(), and that a genuinely different workload still gets
// its own fresh lookup.
func TestAPIServerStore_GetWorkloadLabels_Caches(t *testing.T) {
	pod := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]interface{}{
			"name":      "mypod",
			"namespace": "kubescape",
			"labels":    map[string]interface{}{"app": "nginx"},
		},
	}}
	dynClient := fakedynamic.NewSimpleDynamicClient(runtime.NewScheme(), pod)

	var getCalls int32
	dynClient.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&getCalls, 1)
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient: dynClient,
		Namespace:     "kubescape",
		labelsCache:   cache.New(time.Minute),
	}

	labels1, err := a.GetWorkloadLabels(context.TODO(), "kubescape", "Pod", "mypod")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"app": "nginx"}, labels1)
	assert.Equal(t, int32(1), atomic.LoadInt32(&getCalls))

	labels2, err := a.GetWorkloadLabels(context.TODO(), "kubescape", "Pod", "mypod")
	require.NoError(t, err)
	assert.Equal(t, labels1, labels2)
	assert.Equal(t, int32(1), atomic.LoadInt32(&getCalls),
		"a second call for the same workload should be served from cache")

	_, err = a.GetWorkloadLabels(context.TODO(), "kubescape", "Pod", "other-pod")
	require.Error(t, err, "a different, nonexistent workload is a genuine cache miss and must still be looked up")
	assert.Equal(t, int32(2), atomic.LoadInt32(&getCalls))
}

// TestAPIServerStore_GetWorkloadLabels_DoesNotCacheFailures guards the self-healing property
// GetSecurityExceptions' own List() cache already relies on: a failed lookup must never
// populate the cache, or a transient apiserver hiccup (or a workload not existing yet) would
// be pinned as "unresolved" -- and therefore fail-closed, not applied -- for the full TTL
// instead of self-healing on the next scan.
func TestAPIServerStore_GetWorkloadLabels_DoesNotCacheFailures(t *testing.T) {
	pod := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]interface{}{
			"name":      "mypod",
			"namespace": "kubescape",
			"labels":    map[string]interface{}{"app": "nginx"},
		},
	}}
	dynClient := fakedynamic.NewSimpleDynamicClient(runtime.NewScheme(), pod)

	var calls int32
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	dynClient.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return true, nil, injectedErr
		}
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient: dynClient,
		Namespace:     "kubescape",
		labelsCache:   cache.New(time.Minute),
	}

	_, err := a.GetWorkloadLabels(context.TODO(), "kubescape", "Pod", "mypod")
	require.Error(t, err)

	labels, err := a.GetWorkloadLabels(context.TODO(), "kubescape", "Pod", "mypod")
	require.NoError(t, err, "a failed lookup must not be cached, so the next call retries instead of replaying the failure")
	assert.Equal(t, map[string]string{"app": "nginx"}, labels)
	assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
}

// TestAPIServerStore_GetNamespaceLabels_Caches is the namespace-scoped counterpart of
// TestAPIServerStore_GetWorkloadLabels_Caches -- see #919.
func TestAPIServerStore_GetNamespaceLabels_Caches(t *testing.T) {
	ns := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]interface{}{
			"name":   "myns",
			"labels": map[string]interface{}{"team": "platform"},
		},
	}}
	dynClient := fakedynamic.NewSimpleDynamicClient(runtime.NewScheme(), ns)

	var getCalls int32
	dynClient.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&getCalls, 1)
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient: dynClient,
		Namespace:     "kubescape",
		labelsCache:   cache.New(time.Minute),
	}

	labels1, err := a.GetNamespaceLabels(context.TODO(), "myns")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"team": "platform"}, labels1)
	assert.Equal(t, int32(1), atomic.LoadInt32(&getCalls))

	labels2, err := a.GetNamespaceLabels(context.TODO(), "myns")
	require.NoError(t, err)
	assert.Equal(t, labels1, labels2)
	assert.Equal(t, int32(1), atomic.LoadInt32(&getCalls),
		"a second call for the same namespace should be served from cache")

	_, err = a.GetNamespaceLabels(context.TODO(), "other-ns")
	require.Error(t, err, "a different, nonexistent namespace is a genuine cache miss and must still be looked up")
	assert.Equal(t, int32(2), atomic.LoadInt32(&getCalls))
}

// TestAPIServerStore_GetNamespaceLabels_DoesNotCacheFailures is the namespace-scoped
// counterpart of TestAPIServerStore_GetWorkloadLabels_DoesNotCacheFailures.
func TestAPIServerStore_GetNamespaceLabels_DoesNotCacheFailures(t *testing.T) {
	ns := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]interface{}{
			"name":   "myns",
			"labels": map[string]interface{}{"team": "platform"},
		},
	}}
	dynClient := fakedynamic.NewSimpleDynamicClient(runtime.NewScheme(), ns)

	var calls int32
	injectedErr := apierrors.NewInternalError(fmt.Errorf("etcd timeout"))
	dynClient.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return true, nil, injectedErr
		}
		return false, nil, nil
	})

	a := &APIServerStore{
		DynamicClient: dynClient,
		Namespace:     "kubescape",
		labelsCache:   cache.New(time.Minute),
	}

	_, err := a.GetNamespaceLabels(context.TODO(), "myns")
	require.Error(t, err)

	labels, err := a.GetNamespaceLabels(context.TODO(), "myns")
	require.NoError(t, err, "a failed lookup must not be cached, so the next call retries instead of replaying the failure")
	assert.Equal(t, map[string]string{"team": "platform"}, labels)
	assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
}

func TestAPIServerStore_InvalidateLabelsCache(t *testing.T) {
	dep := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":      "deploy-x",
			"namespace": "ns-y",
			"labels":    map[string]interface{}{"env": "prod"},
		},
	}}
	rc := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "ReplicationController",
		"metadata": map[string]interface{}{
			"name":      "rc-x",
			"namespace": "ns-y",
			"labels":    map[string]interface{}{"tier": "frontend"},
		},
	}}
	ns := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]interface{}{
			"name":   "ns-y",
			"labels": map[string]interface{}{"team": "sec"},
		},
	}}
	dynClient := fakedynamic.NewSimpleDynamicClient(runtime.NewScheme(), dep, rc, ns)

	a := &APIServerStore{
		DynamicClient: dynClient,
		Namespace:     "kubescape",
		labelsCache:   cache.New(time.Minute),
	}

	// Initial fetch - populates cache
	labels, err := a.GetWorkloadLabels(context.TODO(), "ns-y", "Deployment", "deploy-x")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"env": "prod"}, labels)

	rcLabels, err := a.GetWorkloadLabels(context.TODO(), "ns-y", "ReplicationController", "rc-x")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"tier": "frontend"}, rcLabels)

	nsLabels, err := a.GetNamespaceLabels(context.TODO(), "ns-y")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"team": "sec"}, nsLabels)

	// Update underlying objects in K8s dynamic client
	depUpdated := dep.DeepCopy()
	depUpdated.SetLabels(map[string]string{"env": "staging"})
	_, err = dynClient.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}).Namespace("ns-y").Update(context.TODO(), depUpdated, metav1.UpdateOptions{})
	require.NoError(t, err)

	rcUpdated := rc.DeepCopy()
	rcUpdated.SetLabels(map[string]string{"tier": "backend"})
	_, err = dynClient.Resource(schema.GroupVersionResource{Group: "", Version: "v1", Resource: "replicationcontrollers"}).Namespace("ns-y").Update(context.TODO(), rcUpdated, metav1.UpdateOptions{})
	require.NoError(t, err)

	nsUpdated := ns.DeepCopy()
	nsUpdated.SetLabels(map[string]string{"team": "dev"})
	_, err = dynClient.Resource(schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}).Update(context.TODO(), nsUpdated, metav1.UpdateOptions{})
	require.NoError(t, err)

	// Cache still serves stale labels before invalidation
	labelsStale, err := a.GetWorkloadLabels(context.TODO(), "ns-y", "Deployment", "deploy-x")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"env": "prod"}, labelsStale)

	rcLabelsStale, err := a.GetWorkloadLabels(context.TODO(), "ns-y", "ReplicationController", "rc-x")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"tier": "frontend"}, rcLabelsStale)

	nsLabelsStale, err := a.GetNamespaceLabels(context.TODO(), "ns-y")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"team": "sec"}, nsLabelsStale)

	// Invalidate cache
	a.InvalidateWorkloadLabelsCache("ns-y", "Deployment", "deploy-x")
	a.InvalidateWorkloadLabelsCache("ns-y", "ReplicationController", "rc-x")
	a.InvalidateNamespaceLabelsCache("ns-y")

	// Re-fetch returns refreshed labels
	labelsRefreshed, err := a.GetWorkloadLabels(context.TODO(), "ns-y", "Deployment", "deploy-x")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"env": "staging"}, labelsRefreshed)

	rcLabelsRefreshed, err := a.GetWorkloadLabels(context.TODO(), "ns-y", "ReplicationController", "rc-x")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"tier": "backend"}, rcLabelsRefreshed)

	nsLabelsRefreshed, err := a.GetNamespaceLabels(context.TODO(), "ns-y")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"team": "dev"}, nsLabelsRefreshed)
}

func TestAPIServerStore_InvalidateLabelsCache_InFlightReadDoesNotOverwriteInvalidation(t *testing.T) {
	a := &APIServerStore{labelsCache: cache.New(time.Minute)}

	// 1. Workload labels: snapshot generation as if Get() started
	workloadKey := workloadLabelsCacheKeyPrefix + "ns-a/Deployment/deploy-a"
	seenGenWorkload := a.beginLabelsCacheRefresh(workloadKey)

	// Informer invalidates before Get() completes
	a.InvalidateWorkloadLabelsCache("ns-a", "Deployment", "deploy-a")

	// Get() completes with stale labels and tries to set cache
	a.trySetLabelsCache(workloadKey, seenGenWorkload, map[string]string{"env": "old"})

	// Stale write should be rejected because generation changed
	_, ok := a.labelsCache.Get(workloadKey)
	assert.False(t, ok, "an in-flight workload GET must not restore stale labels after invalidation")

	// Entry must be deleted from labelsEntries when refreshes reach 0
	a.labelsEntriesMu.Lock()
	_, exists := a.labelsEntries[workloadKey]
	a.labelsEntriesMu.Unlock()
	assert.False(t, exists, "labelsEntries must be cleaned up when no in-flight refreshes remain")

	// 2. Namespace labels: snapshot generation as if Get() started
	nsKey := namespaceLabelsCacheKeyPrefix + "ns-a"
	seenGenNS := a.beginLabelsCacheRefresh(nsKey)

	// Informer invalidates before Get() completes
	a.InvalidateNamespaceLabelsCache("ns-a")

	// Get() completes with stale labels and tries to set cache
	a.trySetLabelsCache(nsKey, seenGenNS, map[string]string{"team": "old"})

	// Stale write should be rejected because generation changed
	_, ok = a.labelsCache.Get(nsKey)
	assert.False(t, ok, "an in-flight namespace GET must not restore stale labels after invalidation")

	// Entry must be deleted from labelsEntries when refreshes reach 0
	a.labelsEntriesMu.Lock()
	_, exists = a.labelsEntries[nsKey]
	a.labelsEntriesMu.Unlock()
	assert.False(t, exists, "labelsEntries must be cleaned up when no in-flight refreshes remain")
}

func TestAPIServerStore_LabelsCache_LifecycleAndCleanup(t *testing.T) {
	a := &APIServerStore{labelsCache: cache.New(time.Minute)}
	key := workloadLabelsCacheKeyPrefix + "default/Pod/test-pod"

	// 1. Successful refresh: caches value and cleans up entry from map
	gen := a.beginLabelsCacheRefresh(key)
	a.trySetLabelsCache(key, gen, map[string]string{"app": "v1"})

	cached, ok := a.labelsCache.Get(key)
	require.True(t, ok)
	assert.Equal(t, map[string]string{"app": "v1"}, cached)

	a.labelsEntriesMu.Lock()
	_, exists := a.labelsEntries[key]
	a.labelsEntriesMu.Unlock()
	assert.False(t, exists, "labelsEntries entry must be removed after successful refresh completes")

	// 2. Error/nil refresh: does not cache and cleans up entry
	genErr := a.beginLabelsCacheRefresh(key)
	a.trySetLabelsCache(key, genErr, nil)

	a.labelsEntriesMu.Lock()
	_, exists = a.labelsEntries[key]
	a.labelsEntriesMu.Unlock()
	assert.False(t, exists, "labelsEntries entry must be removed when refresh encounters error (nil value)")

	// 3. Multi-reader with invalidation interleaving:
	// Reader 1 begins before invalidation
	gen1 := a.beginLabelsCacheRefresh(key)

	// Invalidation occurs
	a.invalidateLabelsCacheKey(key)

	// Reader 2 begins after invalidation
	gen2 := a.beginLabelsCacheRefresh(key)

	// Reader 1 completes with stale labels -> rejected, entry still kept for Reader 2
	a.trySetLabelsCache(key, gen1, map[string]string{"app": "stale"})
	_, ok = a.labelsCache.Get(key)
	assert.False(t, ok, "stale read from Reader 1 must be rejected")

	a.labelsEntriesMu.Lock()
	entry, exists := a.labelsEntries[key]
	a.labelsEntriesMu.Unlock()
	require.True(t, exists, "labelsEntries entry must remain while Reader 2 is in-flight")
	assert.Equal(t, uint32(1), entry.refreshes)

	// Reader 2 completes with fresh labels -> accepted and entry cleaned up
	a.trySetLabelsCache(key, gen2, map[string]string{"app": "fresh"})
	cached, ok = a.labelsCache.Get(key)
	require.True(t, ok)
	assert.Equal(t, map[string]string{"app": "fresh"}, cached)

	a.labelsEntriesMu.Lock()
	_, exists = a.labelsEntries[key]
	a.labelsEntriesMu.Unlock()
	assert.False(t, exists, "labelsEntries entry must be deleted after all in-flight refreshes finish")
}

func TestAPIServerStore_LabelsCache_InvalidationAtomicWithPublication(t *testing.T) {
	lblCache := cache.New(time.Minute)
	t.Cleanup(lblCache.Close)

	// 1. Deterministic barrier-controlled publication test.
	// We set labelsCacheBeforeSetHook to run right after generation validation while holding labelsEntriesMu.
	// A concurrent invalidation is triggered while at this hook.
	// Because cache publication and generation validation are atomic under labelsEntriesMu,
	// the invalidator cannot run in a gap between validation and Set; it must serialize after trySetLabelsCache,
	// properly evicting the newly written stale cache entry.
	{
		a := &APIServerStore{labelsCache: lblCache}
		key := workloadLabelsCacheKeyPrefix + "default/Deployment/deploy-atomic"

		gen := a.beginLabelsCacheRefresh(key)

		hookEntered := make(chan struct{})
		invalidationDone := make(chan struct{})

		a.labelsCacheBeforeSetHook = func() {
			if a.labelsEntriesMu.TryLock() {
				a.labelsEntriesMu.Unlock()
				assert.Fail(t, "labelsEntriesMu must be held during publication")
			}
			close(hookEntered)
		}

		go func() {
			<-hookEntered
			a.InvalidateWorkloadLabelsCache("default", "Deployment", "deploy-atomic")
			close(invalidationDone)
		}()

		a.trySetLabelsCache(key, gen, map[string]string{"env": "stale"})
		<-invalidationDone

		// After invalidation has completed, the cache MUST NOT contain stale labels
		_, ok := a.labelsCache.Get(key)
		assert.False(t, ok, "stale labels must never remain in cache after invalidation")

		a.labelsEntriesMu.Lock()
		_, exists := a.labelsEntries[key]
		a.labelsEntriesMu.Unlock()
		assert.False(t, exists, "labelsEntries must be cleanly reclaimed")
	}

	// 2. Invalidation when no in-flight calls are active (zero in-flight refreshes)
	{
		a := &APIServerStore{labelsCache: lblCache}
		key := workloadLabelsCacheKeyPrefix + "default/Deployment/idle-deploy"

		// Prime cache with an existing entry
		a.labelsCache.Set(key, map[string]string{"env": "prod"}, time.Minute)

		// Invalidate with no active in-flight refreshes in labelsEntries
		a.InvalidateWorkloadLabelsCache("default", "Deployment", "idle-deploy")

		// Cached entry must be evicted
		_, ok := a.labelsCache.Get(key)
		assert.False(t, ok, "cached labels must be evicted even when no in-flight refreshes exist")

		a.labelsEntriesMu.Lock()
		_, exists := a.labelsEntries[key]
		a.labelsEntriesMu.Unlock()
		assert.False(t, exists, "labelsEntries must remain empty when invalidating with no in-flight refreshes")
	}
}

func TestAPIServerStore_GetContainerProfile_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	_, _ = a.GetContainerProfile(canaryCtx(), "my-namespace", name)
	require.Contains(t, wrapped.containerProfiles, "my-namespace")
	requireCanaryCtx(t, wrapped.containerProfiles["my-namespace"].getCtx)
}

func TestAPIServerStore_StoreSBOMFiltered_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	require.NoError(t, a.StoreSBOM(canaryCtx(), domain.SBOM{Name: name}, true))
	require.Contains(t, wrapped.sbomSyftFiltereds, a.Namespace)
	requireCanaryCtx(t, wrapped.sbomSyftFiltereds[a.Namespace].createCtx)
}

func TestAPIServerStore_StoreCVESummary_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(canaryCtx(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	cveManifest := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}
	require.NoError(t, a.StoreCVESummary(ctx, cveManifest, cveManifest, false))
	require.Contains(t, wrapped.vulnSummaries, "anyNamespaceJob")
	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].createCtx)
}

func TestAPIServerStore_StoreCVESummaryStub_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(canaryCtx(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.Incomplete))
	require.Contains(t, wrapped.vulnSummaries, "anyNamespaceJob")
	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].createCtx)
}

func TestAPIServerStore_StoreVEX_RetryConflict_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-kubescape/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	cve := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}

	// First store (creates the object)
	require.NoError(t, a.StoreVEX(ctx, cve, cve, false))

	// Reset captured contexts
	require.Contains(t, wrapped.ovecs, a.Namespace)
	wrapped.ovecs[a.Namespace].getCtx = nil
	wrapped.ovecs[a.Namespace].createCtx = nil
	wrapped.ovecs[a.Namespace].updateCtx = nil

	conflicts := 0
	clientset.PrependReactor("update", "openvulnerabilityexchangecontainers", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts < 1 {
			conflicts++
			return true, nil, apierrors.NewConflict(
				schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "openvulnerabilityexchangecontainers"}, name, nil)
		}
		return false, nil, nil
	})

	// Second store with canary context (triggers conflict retry)
	canary := context.WithValue(canaryCtx(), domain.WorkloadKey{}, workload)
	updated := cve
	updated.Annotations = map[string]string{"kubescape.io/test": "updated"}
	require.NoError(t, a.StoreVEX(canary, updated, updated, false))

	requireCanaryCtx(t, wrapped.ovecs[a.Namespace].getCtx)
	requireCanaryCtx(t, wrapped.ovecs[a.Namespace].updateCtx)
	require.Equal(t, 1, conflicts)
}

func TestAPIServerStore_StoreCVE_RetryConflict_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)

	// First store
	require.NoError(t, a.StoreCVE(context.Background(), domain.CVEManifest{Name: name}, false))

	// Reset
	require.Contains(t, wrapped.vulnManifests, a.Namespace)
	wrapped.vulnManifests[a.Namespace].getCtx = nil
	wrapped.vulnManifests[a.Namespace].createCtx = nil
	wrapped.vulnManifests[a.Namespace].updateCtx = nil

	conflicts := 0
	clientset.PrependReactor("update", "vulnerabilitymanifests", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts < 1 {
			conflicts++
			return true, nil, apierrors.NewConflict(
				schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "vulnerabilitymanifests"}, name, nil)
		}
		return false, nil, nil
	})

	// Second store
	require.NoError(t, a.StoreCVE(canaryCtx(), domain.CVEManifest{Name: name}, false))

	requireCanaryCtx(t, wrapped.vulnManifests[a.Namespace].getCtx)
	requireCanaryCtx(t, wrapped.vulnManifests[a.Namespace].createCtx)
	requireCanaryCtx(t, wrapped.vulnManifests[a.Namespace].updateCtx)
	require.Equal(t, 1, conflicts)
}

func TestAPIServerStore_StoreSBOM_RetryConflict_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)

	// First store
	require.NoError(t, a.StoreSBOM(context.Background(), domain.SBOM{Name: name}, false))

	// Reset
	require.Contains(t, wrapped.sbomSyfts, a.Namespace)
	wrapped.sbomSyfts[a.Namespace].getCtx = nil
	wrapped.sbomSyfts[a.Namespace].createCtx = nil
	wrapped.sbomSyfts[a.Namespace].updateCtx = nil

	conflicts := 0
	clientset.PrependReactor("update", "sbomsyfts", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts < 1 {
			conflicts++
			return true, nil, apierrors.NewConflict(
				schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "sbomsyfts"}, name, nil)
		}
		return false, nil, nil
	})

	// Second store
	require.NoError(t, a.StoreSBOM(canaryCtx(), domain.SBOM{Name: name}, false))

	requireCanaryCtx(t, wrapped.sbomSyfts[a.Namespace].getCtx)
	requireCanaryCtx(t, wrapped.sbomSyfts[a.Namespace].createCtx)
	requireCanaryCtx(t, wrapped.sbomSyfts[a.Namespace].updateCtx)
	require.Equal(t, 1, conflicts)
}

func TestAPIServerStore_StoreSBOMFiltered_RetryConflict_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)

	// First store
	require.NoError(t, a.StoreSBOM(context.Background(), domain.SBOM{Name: name}, true))

	// Reset
	require.Contains(t, wrapped.sbomSyftFiltereds, a.Namespace)
	wrapped.sbomSyftFiltereds[a.Namespace].getCtx = nil
	wrapped.sbomSyftFiltereds[a.Namespace].createCtx = nil
	wrapped.sbomSyftFiltereds[a.Namespace].updateCtx = nil

	conflicts := 0
	clientset.PrependReactor("update", "sbomsyftfiltereds", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts < 1 {
			conflicts++
			return true, nil, apierrors.NewConflict(
				schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "sbomsyftfiltereds"}, name, nil)
		}
		return false, nil, nil
	})

	// Second store
	require.NoError(t, a.StoreSBOM(canaryCtx(), domain.SBOM{Name: name}, true))

	requireCanaryCtx(t, wrapped.sbomSyftFiltereds[a.Namespace].getCtx)
	requireCanaryCtx(t, wrapped.sbomSyftFiltereds[a.Namespace].createCtx)
	requireCanaryCtx(t, wrapped.sbomSyftFiltereds[a.Namespace].updateCtx)
	require.Equal(t, 1, conflicts)
}

func TestAPIServerStore_StoreCVESummary_RetryConflict_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))
	cveManifest := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}

	// First store
	require.NoError(t, a.StoreCVESummary(ctx, cveManifest, cveManifest, false))

	// Reset
	require.Contains(t, wrapped.vulnSummaries, "anyNamespaceJob")
	wrapped.vulnSummaries["anyNamespaceJob"].getCtx = nil
	wrapped.vulnSummaries["anyNamespaceJob"].createCtx = nil
	wrapped.vulnSummaries["anyNamespaceJob"].updateCtx = nil

	conflicts := 0
	clientset.PrependReactor("update", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts < 1 {
			conflicts++
			return true, nil, apierrors.NewConflict(
				schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "vulnerabilitymanifestsummaries"}, name, nil)
		}
		return false, nil, nil
	})

	// Second store
	canary := context.WithValue(canaryCtx(), domain.WorkloadKey{}, workload)
	canary = context.WithValue(canary, domain.TimestampKey{}, int64(1734957372))
	require.NoError(t, a.StoreCVESummary(canary, cveManifest, cveManifest, false))

	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].getCtx)
	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].createCtx)
	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].updateCtx)
	require.Equal(t, 1, conflicts)
}

func TestAPIServerStore_StoreCVESummaryStub_RetryConflict_ctxPropagated(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}
	a := newFakeAPIServerStore("kubescape", wrapped)
	workload := domain.ScanCommand{
		ImageHash:     "sha256:ead0a4a53df89fd173874b46093b6e62d8c72967bbf606d672c9e8c9b601a4fc",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	// First store
	require.NoError(t, a.StoreCVESummaryStub(ctx, helpersv1.Incomplete))

	// Reset
	require.Contains(t, wrapped.vulnSummaries, "anyNamespaceJob")
	wrapped.vulnSummaries["anyNamespaceJob"].getCtx = nil
	wrapped.vulnSummaries["anyNamespaceJob"].createCtx = nil
	wrapped.vulnSummaries["anyNamespaceJob"].updateCtx = nil

	conflicts := 0
	clientset.PrependReactor("update", "vulnerabilitymanifestsummaries", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts < 1 {
			conflicts++
			return true, nil, apierrors.NewConflict(
				schema.GroupResource{Group: "spdx.softwarecomposition.kubescape.io", Resource: "vulnerabilitymanifestsummaries"}, name, nil)
		}
		return false, nil, nil
	})

	// Second store
	canary := context.WithValue(canaryCtx(), domain.WorkloadKey{}, workload)
	canary = context.WithValue(canary, domain.TimestampKey{}, int64(1734957372))
	require.NoError(t, a.StoreCVESummaryStub(canary, helpersv1.Incomplete))

	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].getCtx)
	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].createCtx)
	requireCanaryCtx(t, wrapped.vulnSummaries["anyNamespaceJob"].updateCtx)
	require.Equal(t, 1, conflicts)
}

func TestCtxCapturingClient_wrappersKeyedByNamespace(t *testing.T) {
	clientset := newFakeStorageClientset()
	wrapped := &ctxCapturingClient{SpdxV1beta1Interface: clientset.SpdxV1beta1()}

	// VulnerabilityManifests: different namespaces must return different wrappers,
	// repeated access to one namespace must return the same wrapper.
	vm1 := wrapped.VulnerabilityManifests("ns-a")
	vm2 := wrapped.VulnerabilityManifests("ns-b")
	vm1Again := wrapped.VulnerabilityManifests("ns-a")
	require.NotSame(t, vm1, vm2, "different namespaces must return different wrappers")
	require.Same(t, vm1, vm1Again, "same namespace must return the memoized wrapper")

	// SBOMSyfts
	ss1 := wrapped.SBOMSyfts("ns-a")
	ss2 := wrapped.SBOMSyfts("ns-b")
	ss1Again := wrapped.SBOMSyfts("ns-a")
	require.NotSame(t, ss1, ss2)
	require.Same(t, ss1, ss1Again)

	// OpenVulnerabilityExchangeContainers
	ov1 := wrapped.OpenVulnerabilityExchangeContainers("ns-a")
	ov2 := wrapped.OpenVulnerabilityExchangeContainers("ns-b")
	ov1Again := wrapped.OpenVulnerabilityExchangeContainers("ns-a")
	require.NotSame(t, ov1, ov2)
	require.Same(t, ov1, ov1Again)

	// SBOMSyftFiltereds
	sf1 := wrapped.SBOMSyftFiltereds("ns-a")
	sf2 := wrapped.SBOMSyftFiltereds("ns-b")
	sf1Again := wrapped.SBOMSyftFiltereds("ns-a")
	require.NotSame(t, sf1, sf2)
	require.Same(t, sf1, sf1Again)

	// ContainerProfiles
	cp1 := wrapped.ContainerProfiles("ns-a")
	cp2 := wrapped.ContainerProfiles("ns-b")
	cp1Again := wrapped.ContainerProfiles("ns-a")
	require.NotSame(t, cp1, cp2)
	require.Same(t, cp1, cp1Again)
}

func TestAPIServerStore_storeVEX_ignoredMatches(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	testMatch := v1beta1.Match{
		Vulnerability: v1beta1.Vulnerability{
			VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
				ID:         "CVE-TRANSITION-TEST",
				DataSource: "GHSA-TRANSITION-TEST",
			},
			Fix: v1beta1.Fix{
				State:    "fixed",
				Versions: []string{"2.0"},
			},
		},
		Artifact: v1beta1.GrypePackage{
			Name:    "transition-package",
			Version: "1.0",
			PURL:    "pkg:deb/debian/transition-package@1.0",
		},
	}

	// Initially, testMatch is in Matches for both cveManifest and cveManifestFiltered (so it starts as affected)
	cveManifest.Content.Matches = append(cveManifest.Content.Matches, testMatch)
	cveManifestFiltered.Content.Matches = append(cveManifestFiltered.Content.Matches, testMatch)

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// First StoreVEX call: testMatch should be created with StatusAffected
	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, vexContainer)

	var foundInitial bool
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Vulnerability.Name == "CVE-TRANSITION-TEST" {
			foundInitial = true
			assert.Equal(t, v1beta1.Status(vex.StatusAffected), stmt.Status)
			assert.NotEmpty(t, stmt.ActionStatement)
		}
	}
	assert.True(t, foundInitial, "Initial match should be recorded as affected in VEX document")

	// Now move testMatch from Matches to IgnoredMatches (simulating a SecurityException rule applied)
	var filteredMatches []v1beta1.Match
	for _, m := range cveManifestFiltered.Content.Matches {
		if m.Vulnerability.ID != "CVE-TRANSITION-TEST" {
			filteredMatches = append(filteredMatches, m)
		}
	}
	cveManifestFiltered.Content.Matches = filteredMatches
	cveManifestFiltered.Content.IgnoredMatches = append(cveManifestFiltered.Content.IgnoredMatches, v1beta1.IgnoredMatch{Match: testMatch})
	cveManifest.Content.IgnoredMatches = append(cveManifest.Content.IgnoredMatches, v1beta1.IgnoredMatch{Match: testMatch})

	// Second StoreVEX call: testMatch should transition from affected to not_affected
	err = a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)

	vexContainerUpdated, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	var foundTransitioned bool
	for _, stmt := range vexContainerUpdated.Spec.Statements {
		if stmt.Vulnerability.Name == "CVE-TRANSITION-TEST" {
			foundTransitioned = true
			assert.Equal(t, v1beta1.Status(vex.StatusNotAffected), stmt.Status)
			assert.Equal(t, v1beta1.Justification(vex.VulnerableCodeNotPresent), stmt.Justification)
			assert.Equal(t, "Vulnerability was ignored by an external VEX document or scanner configuration", stmt.ImpactStatement)
			assert.Empty(t, stmt.ActionStatement, "ActionStatement should be cleared on transition to not_affected")
		}
	}
	assert.True(t, foundTransitioned, "Transitioned match should be updated to not_affected with SecurityException impact statement")
}

// TestStatementHasPURL_MatchesAcrossMultipleProducts is a regression test for #665:
// the dedup/ignore matching in createVEX/updateVEX used to only check
// Products[0].Subcomponents[0], silently missing a match if the target package
// was listed under any other product. Local statements never trigger this today
// (createProductStructForImageAndPackage always builds exactly one product/
// subcomponent), but external VEX statements (Red Hat CSAF, Chainguard OpenVEX)
// can legitimately list several. This constructs a statement with the target
// package as the second subcomponent of the second product, proving the match
// is found regardless of position.
func TestStatementHasPURL_MatchesAcrossMultipleProducts(t *testing.T) {
	products := []v1beta1.Product{
		{
			Component: v1beta1.Component{ID: "pkg:oci/image-one"},
			Subcomponents: []v1beta1.Subcomponent{
				{Component: v1beta1.Component{ID: "pkg:deb/debian/openssl@1.0"}},
			},
		},
		{
			Component: v1beta1.Component{ID: "pkg:oci/image-two"},
			Subcomponents: []v1beta1.Subcomponent{
				{Component: v1beta1.Component{ID: "pkg:deb/debian/nginx@1.0"}},
				{Component: v1beta1.Component{ID: "pkg:deb/debian/curl@7.68"}},
			},
		},
	}

	assert.True(t, statementHasPURL(products, "pkg:deb/debian/curl@7.68"),
		"should find a package even when it is not the first subcomponent of the first product")
	assert.True(t, statementHasPURL(products, "pkg:deb/debian/openssl@1.0"),
		"should still find the first product package")
	assert.False(t, statementHasPURL(products, "pkg:deb/debian/not-present@1.0"),
		"should not match a package that is not present anywhere")
	assert.False(t, statementHasPURL(nil, "pkg:deb/debian/curl@7.68"),
		"should not panic or match on nil products")
}

// TestAPIServerStore_storeVEX_ignoredMatches_multiProductStatement is a regression
// test for #665: the ignored-vulnerability lookup in updateVEX used to only check
// Products[0].Subcomponents[0], so a statement whose target package sits under a
// later product/subcomponent would never be recognized as ignored. This manually
// expands an existing statement to carry an extra leading product before the real
// one, then runs it through the real StoreVEX/updateVEX path (not just the isolated
// helper) and asserts the ignore transition still happens correctly.
func TestAPIServerStore_storeVEX_ignoredMatches_multiProductStatement(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	testMatch := v1beta1.Match{
		Vulnerability: v1beta1.Vulnerability{
			VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
				ID:         "CVE-MULTI-PRODUCT-TEST",
				DataSource: "GHSA-MULTI-PRODUCT-TEST",
			},
			Fix: v1beta1.Fix{
				State:    "fixed",
				Versions: []string{"2.0"},
			},
		},
		Artifact: v1beta1.GrypePackage{
			Name:    "multi-product-package",
			Version: "1.0",
			PURL:    "pkg:deb/debian/multi-product-package@1.0",
		},
	}

	cveManifest.Content.Matches = append(cveManifest.Content.Matches, testMatch)
	cveManifestFiltered.Content.Matches = append(cveManifestFiltered.Content.Matches, testMatch)

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// First StoreVEX call creates the statement as affected, single-product
	// (this is how production code always creates it today).
	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	// Manually expand the statement to carry an extra leading product before the
	// real one, simulating what a multi-product external-style statement looks like.
	// This proves the fix works through the real storage round-trip, not just
	// against a hand-built struct in memory.
	for i := range vexContainer.Spec.Statements {
		if vexContainer.Spec.Statements[i].Vulnerability.Name == "CVE-MULTI-PRODUCT-TEST" {
			realProduct := vexContainer.Spec.Statements[i].Products[0]
			decoyProduct := v1beta1.Product{
				Component: v1beta1.Component{ID: "pkg:oci/decoy-image"},
				Subcomponents: []v1beta1.Subcomponent{
					{Component: v1beta1.Component{ID: "pkg:deb/debian/decoy-package@1.0"}},
				},
			}
			vexContainer.Spec.Statements[i].Products = []v1beta1.Product{decoyProduct, realProduct}
		}
	}
	_, err = a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Update(context.Background(), vexContainer, metav1.UpdateOptions{})
	require.NoError(t, err)

	// Now move testMatch to IgnoredMatches, simulating a SecurityException rule applied.
	var filteredMatches []v1beta1.Match
	for _, m := range cveManifestFiltered.Content.Matches {
		if m.Vulnerability.ID != "CVE-MULTI-PRODUCT-TEST" {
			filteredMatches = append(filteredMatches, m)
		}
	}
	cveManifestFiltered.Content.Matches = filteredMatches
	cveManifestFiltered.Content.IgnoredMatches = append(cveManifestFiltered.Content.IgnoredMatches, v1beta1.IgnoredMatch{Match: testMatch})
	cveManifest.Content.IgnoredMatches = append(cveManifest.Content.IgnoredMatches, v1beta1.IgnoredMatch{Match: testMatch})

	// Second StoreVEX call: the real updateVEX ignored-lookup must find the real
	// product even though it now sits second, not first.
	err = a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)

	vexContainerUpdated, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	var foundTransitioned bool
	for _, stmt := range vexContainerUpdated.Spec.Statements {
		if stmt.Vulnerability.Name == "CVE-MULTI-PRODUCT-TEST" {
			foundTransitioned = true
			assert.Equal(t, v1beta1.Status(vex.StatusNotAffected), stmt.Status,
				"statement should transition to not_affected even though its real product is second, not first")
			assert.Equal(t, "Vulnerability was ignored by an external VEX document or scanner configuration", stmt.ImpactStatement,
				"ignore lookup should find the package regardless of product position")
		}
	}
	assert.True(t, foundTransitioned, "multi-product statement should still be found and transitioned")
}

// TestAPIServerStore_storeVEX_dedup_multiProductStatement is a regression test for
// #665: the dedup check in updateVEX (deciding whether a vulnerability is already
// recorded) used to only check Products[0].Subcomponents[0]. This manually expands
// an existing statement to carry an extra leading product before the real one, then
// runs the same match through StoreVEX again and asserts no duplicate statement is
// appended - proving the dedup check finds the existing entry through the real
// updateVEX path, not just the isolated helper.
func TestAPIServerStore_storeVEX_dedup_multiProductStatement(t *testing.T) {
	cveManifest := tools.FileToCVEManifest("testdata/nginx-cve.json")
	cveManifestFiltered := tools.FileToCVEManifest("testdata/nginx-cve-filtered.json")

	testMatch := v1beta1.Match{
		Vulnerability: v1beta1.Vulnerability{
			VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
				ID:         "CVE-DEDUP-MULTI-PRODUCT-TEST",
				DataSource: "GHSA-DEDUP-MULTI-PRODUCT-TEST",
			},
			Fix: v1beta1.Fix{
				State:    "fixed",
				Versions: []string{"2.0"},
			},
		},
		Artifact: v1beta1.GrypePackage{
			Name:    "dedup-multi-product-package",
			Version: "1.0",
			PURL:    "pkg:deb/debian/dedup-multi-product-package@1.0",
		},
	}

	cveManifest.Content.Matches = append(cveManifest.Content.Matches, testMatch)
	cveManifestFiltered.Content.Matches = append(cveManifestFiltered.Content.Matches, testMatch)

	a := NewFakeAPIServerStorage("kubescape")

	ctx := context.TODO()
	workload := domain.ScanCommand{
		ImageHash:     "sha256:32fdf92b4e986e109e4db0865758020cb0c3b70d6ba80d02fe87bad5cc3dc228",
		InstanceID:    "apiVersion-apps/v1/namespace-kubescape/kind-ReplicaSet/name-kubevuln-65bfbfdcdd/containerName-kubevuln",
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ImageTag:      "registry.k8s.io/coredns/coredns:v1.10.1",
		ContainerName: "anyJobContName",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)

	// First StoreVEX call creates the statement, single-product (as production code
	// always does today).
	err := a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	// Manually expand the statement to carry an extra leading decoy product before
	// the real one, simulating a genuine multi-product external-style statement.
	for i := range vexContainer.Spec.Statements {
		if vexContainer.Spec.Statements[i].Vulnerability.Name == "CVE-DEDUP-MULTI-PRODUCT-TEST" {
			realProduct := vexContainer.Spec.Statements[i].Products[0]
			decoyProduct := v1beta1.Product{
				Component: v1beta1.Component{ID: "pkg:oci/dedup-decoy-image"},
				Subcomponents: []v1beta1.Subcomponent{
					{Component: v1beta1.Component{ID: "pkg:deb/debian/dedup-decoy-package@1.0"}},
				},
			}
			vexContainer.Spec.Statements[i].Products = []v1beta1.Product{decoyProduct, realProduct}
		}
	}
	_, err = a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Update(context.Background(), vexContainer, metav1.UpdateOptions{})
	require.NoError(t, err)

	countBefore := 0
	for _, s := range vexContainer.Spec.Statements {
		if s.Vulnerability.Name == "CVE-DEDUP-MULTI-PRODUCT-TEST" {
			countBefore++
		}
	}
	require.Equal(t, 1, countBefore, "sanity check: exactly one statement before the second StoreVEX call")

	// Second StoreVEX call: same match, still present (not ignored). The dedup check
	// must recognize the real product even though it now sits second, not first, and
	// must NOT append a duplicate statement.
	err = a.StoreVEX(ctx, cveManifest, cveManifestFiltered, false)
	require.NoError(t, err)

	vexContainerUpdated, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(context.Background(), cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	countAfter := 0
	for _, s := range vexContainerUpdated.Spec.Statements {
		if s.Vulnerability.Name == "CVE-DEDUP-MULTI-PRODUCT-TEST" {
			countAfter++
		}
	}
	assert.Equal(t, 1, countAfter, "dedup check should recognize the existing multi-product statement and not append a duplicate")
}

// TestAPIServerStore_StoreVEX_NilContentDoesNotPanic is a regression test for #518:
// createVEX, updateVEX, and markRelevantVulnerabilitiesAsAffectedInVex used to guard
// CVEManifest.Content inconsistently - some reads were nil-checked, others weren't, within
// the very same function. None of the current callers ever pass a nil Content, but the
// functions themselves had no defense of their own. This exercises both the create path
// (first call, container doesn't exist yet) and the update path (second call, container
// already exists) with a completely empty CVEManifest{} - Content is nil - for both cve and
// cvep, and asserts neither call panics or errors.
func TestAPIServerStore_StoreVEX_NilContentDoesNotPanic(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	ctx := context.TODO()

	empty := domain.CVEManifest{Name: name}

	require.NotPanics(t, func() {
		err := a.StoreVEX(ctx, empty, empty, false)
		assert.NoError(t, err, "createVEX must handle a nil CVEManifest.Content without erroring")
	})

	vexContainer, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(ctx, name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Empty(t, vexContainer.Spec.Statements, "no matches were ever provided, so no statements should be generated")

	// Second call with the same (still nil-Content) manifests exercises updateVEX.
	require.NotPanics(t, func() {
		err := a.StoreVEX(ctx, empty, empty, false)
		assert.NoError(t, err, "updateVEX must handle a nil CVEManifest.Content without erroring")
	})

	vexContainerUpdated, err := a.StorageClient.OpenVulnerabilityExchangeContainers(a.Namespace).Get(ctx, name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Empty(t, vexContainerUpdated.Spec.Statements, "updateVEX must not fabricate statements out of a nil CVEManifest.Content")
}

// TestAPIServerStore_StoreCVESummary_NilContentDoesNotPanic is a regression test for #524:
// parseSeverities dereferenced cve.Content.Matches unguarded, and cvep.Content.Matches guarded
// only by the caller-supplied withRelevancy bool rather than an actual nil check on
// cvep.Content. StoreCVESummary is part of the public ports.CVERepository interface, so
// nothing enforced that precondition on it. This calls StoreCVESummary directly (not just
// indirectly through scan.go) with a CVEManifest{} - Content is nil - for both cve and cvep,
// in both withRelevancy states, and asserts none of the four combinations panic or error.
func TestAPIServerStore_StoreCVESummary_NilContentDoesNotPanic(t *testing.T) {
	for _, withRelevancy := range []bool{false, true} {
		t.Run(fmt.Sprintf("withRelevancy=%v", withRelevancy), func(t *testing.T) {
			a := NewFakeAPIServerStorage("kubescape")
			ctx := context.TODO()
			workload := domain.ScanCommand{
				Wlid:          "wlid://cluster-x/namespace-y/deployment-z",
				ContainerName: "container",
			}
			ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)
			ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(123456))

			empty := domain.CVEManifest{Name: name}

			require.NotPanics(t, func() {
				err := a.StoreCVESummary(ctx, empty, empty, withRelevancy)
				assert.NoError(t, err, "StoreCVESummary must handle a nil CVEManifest.Content without erroring")
			})

			// Second call with the same (still nil-Content) manifests exercises the
			// RetryOnConflict update path, not just the initial Create.
			require.NotPanics(t, func() {
				err := a.StoreCVESummary(ctx, empty, empty, withRelevancy)
				assert.NoError(t, err, "the update path must also handle a nil CVEManifest.Content without erroring")
			})
		})
	}
}

// TestAPIServerStore_StoreCVESummary_MixedNilContentDoesNotPanic is a regression test for
// CodeRabbit's review on #525: the "both nil" cases above never actually reach the second
// (cvep) loop in parseSeverities when withRelevancy is true and cve.Content is non-nil, which
// is the exact combination that used to panic. This gives cve real match data and leaves
// cvep.Content nil with withRelevancy=true, then reads the stored summary back and asserts
// the real manifest's counts are recorded while the relevant counts stay zero.
func TestAPIServerStore_StoreCVESummary_MixedNilContentDoesNotPanic(t *testing.T) {
	a := NewFakeAPIServerStorage("kubescape")
	ctx := context.TODO()
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-x/namespace-y/deployment-z",
		ContainerName: "container",
	}
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(123456))

	cve := domain.CVEManifest{
		Name: name,
		Content: &v1beta1.GrypeDocument{
			Matches: []v1beta1.Match{
				{
					Vulnerability: v1beta1.Vulnerability{
						VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
							ID:       "CVE-MIXED-TEST",
							Severity: domain.CriticalSeverity,
						},
					},
				},
			},
		},
	}
	cvep := domain.CVEManifest{Name: name} // Content is nil

	require.NotPanics(t, func() {
		err := a.StoreCVESummary(ctx, cve, cvep, true)
		assert.NoError(t, err, "StoreCVESummary must handle a non-nil cve.Content with a nil cvep.Content under withRelevancy=true")
	})

	resourceName, err := GetCVESummaryK8sResourceNameWithCVEName(ctx, cve.Name)
	require.NoError(t, err)
	namespace, err := GetCVESummaryK8sResourceNamespace(ctx)
	require.NoError(t, err)

	summary, err := a.StorageClient.VulnerabilityManifestSummaries(namespace).Get(ctx, resourceName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, int64(1), summary.Spec.Severities.Critical.All, "the real cve manifest's match must still be counted")
	assert.Equal(t, int64(0), summary.Spec.Severities.Critical.Relevant, "cvep.Content is nil, so no relevant count should be recorded")
}

// buildLargeCVEManifest synthesizes a CVEManifest with numMatches distinct vulnerability/package
// pairs, used to benchmark updateVEX/createVEX at a scale comparable to a large real-world image.
func buildLargeCVEManifest(numMatches int) domain.CVEManifest {
	matches := make([]v1beta1.Match, 0, numMatches)
	for i := 0; i < numMatches; i++ {
		matches = append(matches, v1beta1.Match{
			Vulnerability: v1beta1.Vulnerability{
				VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
					ID:         fmt.Sprintf("CVE-BENCH-%d", i),
					DataSource: fmt.Sprintf("GHSA-BENCH-%d", i),
				},
			},
			Artifact: v1beta1.GrypePackage{
				Name:    fmt.Sprintf("package-%d", i),
				Version: "1.0",
				PURL:    fmt.Sprintf("pkg:golang/package-%d@1.0", i),
			},
		})
	}
	return domain.CVEManifest{
		Name: name,
		Content: &v1beta1.GrypeDocument{
			Matches: matches,
		},
	}
}

// BenchmarkAPIServerStore_StoreVEX_LargeManifest measures StoreVEX cost on a large manifest
// across the create path (first call) and the update path (second call, which rescans
// existing statements for dedup, reset-to-baseline, and mark-affected/mark-ignored). Run with:
//
//	go test ./repositories/... -run '^$' -bench BenchmarkAPIServerStore_StoreVEX_LargeManifest -benchmem
func BenchmarkAPIServerStore_StoreVEX_LargeManifest(b *testing.B) {
	const numMatches = 5000
	cveManifest := buildLargeCVEManifest(numMatches)
	// Filter to half the matches as "relevant", exercising markRelevantVulnerabilitiesAsAffectedInVex.
	filtered := cveManifest
	filteredContent := *cveManifest.Content
	filteredContent.Matches = append([]v1beta1.Match(nil), cveManifest.Content.Matches[:numMatches/2]...)
	filtered.Content = &filteredContent

	ctx := context.TODO()

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		a := NewFakeAPIServerStorage("kubescape")
		if err := a.StoreVEX(ctx, cveManifest, filtered, false); err != nil {
			b.Fatal(err)
		}
		// Second call exercises updateVEX against the already-populated statement set.
		if err := a.StoreVEX(ctx, cveManifest, filtered, false); err != nil {
			b.Fatal(err)
		}
	}
}

func TestStoreVEX_ExternalVEXMasking(t *testing.T) {
	ctx := context.Background()
	namespace := "default"
	store := NewFakeAPIServerStorage(namespace)

	// Simulate a CVE manifest with two ignored matches:
	// 1. Suppressed by a backend-delivered exception policy. Those never go through
	//    buildPolicy, so they carry no sourceKind and the rule buildIgnoreRule writes for
	//    them holds the vulnerability id and nothing else. It is not a Grype-native ignore:
	//    Grype states those against a package, which buildIgnoreRule never sets.
	// 2. Suppressed by a genuine SecurityException
	cveManifest := domain.CVEManifest{
		Name: "deployment-my-app",
		Content: &v1beta1.GrypeDocument{
			IgnoredMatches: []v1beta1.IgnoredMatch{
				{
					Match: v1beta1.Match{
						Vulnerability: v1beta1.Vulnerability{
							VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-2023-1234"},
						},
						Artifact: v1beta1.GrypePackage{PURL: "pkg:apk/alpine/curl@8.1.2-r0"},
					},
					AppliedIgnoreRules: []v1beta1.IgnoreRule{{Vulnerability: "CVE-2023-1234"}},
				},
				{
					Match: v1beta1.Match{
						Vulnerability: v1beta1.Vulnerability{
							VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-2023-5678"},
						},
						Artifact: v1beta1.GrypePackage{PURL: "pkg:apk/alpine/wget@1.2.3"},
					},
					AppliedIgnoreRules: []v1beta1.IgnoreRule{{
						Vulnerability: "CVE-2023-5678",
						SourceKind:    "SecurityException",
					}},
				},
			},
		},
		Annotations: map[string]string{"kubescape.io/image-id": "docker://alpine@sha256:abcd"},
	}

	err := store.StoreVEX(ctx, cveManifest, cveManifest, false)
	require.NoError(t, err)

	vexContainer, err := store.StorageClient.OpenVulnerabilityExchangeContainers(namespace).Get(ctx, cveManifest.Name, metav1.GetOptions{})
	require.NoError(t, err)

	var foundPolicy, foundCRD bool
	for _, stmt := range vexContainer.Spec.Statements {
		if stmt.Vulnerability.Name == "CVE-2023-1234" {
			foundPolicy = true
			// Still the point of this test: a suppression with no CRD provenance must not
			// be attributed to a SecurityException. It is attributed to the policy that
			// actually made it rather than to an external document.
			assert.Equal(t, cloudExceptionImpactStatement, stmt.ImpactStatement)
			assert.NotEqual(t, securityExceptionImpactStatement, stmt.ImpactStatement)
		} else if stmt.Vulnerability.Name == "CVE-2023-5678" {
			foundCRD = true
			assert.Equal(t, securityExceptionImpactStatement, stmt.ImpactStatement)
		}
	}
	assert.True(t, foundPolicy, "Should have found the exception-policy statement")
	assert.True(t, foundCRD, "Should have found CRD SecurityException statement")
}

func TestCreateProductStructForImageAndPackage(t *testing.T) {
	tests := []struct {
		name          string
		imagePullable string
		packagePURL   string
		wantProductID string
	}{
		{
			name:          "multi-segment image reference with repository",
			imagePullable: "gcr.io/google-samples/microservices-demo/adservice@sha256:45fb8ed886902c0c49e044b1f8870fad61c1022fa23c4943098302a8f1c5b75f",
			packagePURL:   "pkg:golang/github.com/foo/bar@v1.0.0",
			wantProductID: "pkg:oci/adservice@sha256:45fb8ed886902c0c49e044b1f8870fad61c1022fa23c4943098302a8f1c5b75f?repository_url=gcr.io%2Fgoogle-samples%2Fmicroservices-demo%2Fadservice",
		},
		{
			name:          "docker:// prefix with repository",
			imagePullable: "docker://docker.io/library/nginx:latest",
			packagePURL:   "pkg:deb/debian/nginx@1.18.0",
			wantProductID: "pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=latest",
		},
		{
			name:          "single-component image reference without repository",
			imagePullable: "alpine:latest",
			packagePURL:   "pkg:apk/alpine/musl@1.2.2",
			wantProductID: "pkg:oci/alpine?repository_url=docker.io%2Flibrary%2Falpine&tag=latest",
		},
		{
			name:          "docker hub short name with the library namespace",
			imagePullable: "library/nginx:latest",
			packagePURL:   "pkg:deb/debian/nginx@1.18.0",
			wantProductID: "pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=latest",
		},
		{
			name:          "docker hub legacy index domain is spelled docker.io",
			imagePullable: "index.docker.io/nginx@sha256:45fb8ed886902c0c49e044b1f8870fad61c1022fa23c4943098302a8f1c5b75f",
			packagePURL:   "pkg:deb/debian/nginx@1.18.0",
			wantProductID: "pkg:oci/nginx@sha256:45fb8ed886902c0c49e044b1f8870fad61c1022fa23c4943098302a8f1c5b75f?repository_url=docker.io%2Flibrary%2Fnginx",
		},
		{
			// a user repository keeps its own namespace, with no library/ inserted
			name:          "docker hub user repository",
			imagePullable: "bitnami/redis:7.2",
			packagePURL:   "pkg:generic/redis@7.2.0",
			wantProductID: "pkg:oci/redis?repository_url=docker.io%2Fbitnami%2Fredis&tag=7.2",
		},
		{
			// the digest identifies the image; Grype offers no tag next to a digest
			name:          "tag and digest keep the digest only",
			imagePullable: "registry.example.com:5000/team/app:1.0@sha256:45fb8ed886902c0c49e044b1f8870fad61c1022fa23c4943098302a8f1c5b75f",
			packagePURL:   "pkg:golang/github.com/foo/bar@v1.0.0",
			wantProductID: "pkg:oci/app@sha256:45fb8ed886902c0c49e044b1f8870fad61c1022fa23c4943098302a8f1c5b75f?repository_url=registry.example.com:5000%2Fteam%2Fapp",
		},
		{
			name:          "single-component bare name without tag",
			imagePullable: "redis",
			packagePURL:   "pkg:generic/redis@7.0.0",
			wantProductID: "pkg:oci/redis?repository_url=docker.io%2Flibrary%2Fredis",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			product, err := createProductStructForImageAndPackage(tt.imagePullable, tt.packagePURL)
			require.NoError(t, err)
			require.NotNil(t, product)
			assert.Equal(t, tt.wantProductID, product.Component.ID)
			require.Len(t, product.Subcomponents, 1)
			assert.Equal(t, tt.packagePURL, product.Subcomponents[0].Component.ID)
		})
	}
}

// StoreCVESummary writes a VulnerabilityManifestSummary named for the workload, not for the
// CVE manifest it was built from, so cve.Name and the stored object's name are two different
// strings on any real scan. Three of that function's four log lines used to report cve.Name,
// which named nothing that exists in storage; only the success line reported the object.
// Passing the name once to createOrUpdate is what keeps those from disagreeing.
func TestAPIServerStore_StoreCVESummary_reportsTheSummaryName(t *testing.T) {
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-kind/namespace-local-path-storage/deployment-local-path-provisioner",
		ContainerName: "local-path-provisioner",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1734957372))

	cve := domain.CVEManifest{Name: "some-image-slug-cve-manifest"}

	summaryName, err := GetCVESummaryK8sResourceNameWithCVEName(ctx, cve.Name)
	require.NoError(t, err)
	// the premise: the two names are not the same string
	require.NotEqual(t, cve.Name, summaryName)

	a := NewFakeAPIServerStorage("kubescape")
	require.NoError(t, a.StoreCVESummary(ctx, cve, domain.CVEManifest{}, false))

	ns, err := GetCVESummaryK8sResourceNamespace(ctx)
	require.NoError(t, err)

	// the object exists under the summary name
	stored, err := a.StorageClient.VulnerabilityManifestSummaries(ns).Get(ctx, summaryName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, summaryName, stored.Name)

	// and nothing was written under the CVE manifest's name
	_, err = a.StorageClient.VulnerabilityManifestSummaries(ns).Get(ctx, cve.Name, metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "expected no summary stored under the CVE manifest name, got %v", err)
}

// calculateVexCanonicalHash becomes the document's Metadata.ID, so the same content has to
// render the same hash every time. cstringFromComponent walked Component.Hashes and
// Identifiers with a bare range, and Go randomizes map iteration, so a component carrying
// more than one of either hashed differently between runs and the document changed identity
// for no reason. Statements kubevuln writes itself carry only an ID, so both maps are empty
// today and it never showed; an ingested OpenVEX component routinely carries several.
func TestCalculateVexCanonicalHash_StableAcrossMapOrder(t *testing.T) {
	docFor := func(c v1beta1.Component) v1beta1.VEX {
		return v1beta1.VEX{
			Metadata: v1beta1.Metadata{Timestamp: "2026-08-19T10:00:00Z", Version: 1, Author: "kubescape"},
			Statements: []v1beta1.Statement{{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2021-44228"},
				Status:        "not_affected",
				Products:      []v1beta1.Product{{Component: c}},
			}},
		}
	}
	distinctHashes := func(t *testing.T, c v1beta1.Component) int {
		t.Helper()
		seen := map[string]struct{}{}
		// enough iterations that a randomized order shows up: an unsorted three-entry map
		// produced nine distinct hashes over this many runs
		for i := 0; i < 200; i++ {
			h, err := calculateVexCanonicalHash(docFor(c))
			require.NoError(t, err)
			seen[h] = struct{}{}
		}
		return len(seen)
	}

	t.Run("component with several identifiers and hashes", func(t *testing.T) {
		c := v1beta1.Component{
			ID: "pkg:oci/nginx",
			Identifiers: map[v1beta1.IdentifierType]string{
				"purl":  "pkg:oci/nginx",
				"cpe22": "cpe:/a:nginx:nginx",
				"cpe23": "cpe:2.3:a:nginx:nginx",
			},
			Hashes: map[v1beta1.Algorithm]v1beta1.Hash{
				"sha256": "aaa",
				"sha512": "bbb",
				"md5":    "ccc",
			},
		}
		assert.Equal(t, 1, distinctHashes(t, c), "the same component must canonicalize to one hash")
	})

	t.Run("component carrying only an ID, as kubevuln writes today", func(t *testing.T) {
		assert.Equal(t, 1, distinctHashes(t, v1beta1.Component{ID: "pkg:oci/nginx"}),
			"the shape already in use must hash exactly as it did before")
	})
}

// The enrich helpers take the caller's own manifest maps. They used to alias them and write
// through, so a CVE manifest came back from StoreCVESummary carrying summary annotations and
// labels it never had: eight labels where it passed one. applyExceptionsToManifest already
// clones for this reason; these did not.
func TestEnrichSummaryManifestObject_DoesNotMutateCaller(t *testing.T) {
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid:          "wlid://cluster-a/namespace-b/deployment-c",
		ContainerName: "app",
	})
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1))

	annotations := map[string]string{"mine": "keep"}
	labels := map[string]string{"mine": "keep"}

	gotAnnotations, err := enrichSummaryManifestObjectAnnotations(ctx, annotations)
	require.NoError(t, err)
	gotLabels, err := enrichSummaryManifestObjectLabels(ctx, labels, true)
	require.NoError(t, err)

	assert.Equal(t, map[string]string{"mine": "keep"}, annotations, "caller's annotations must be untouched")
	assert.Equal(t, map[string]string{"mine": "keep"}, labels, "caller's labels must be untouched")

	// and the returned maps still carry both the caller's entries and the added ones
	assert.Equal(t, "keep", gotAnnotations["mine"])
	assert.Equal(t, "keep", gotLabels["mine"])
	assert.Equal(t, helpersv1.ContextMetadataKeyFiltered, gotLabels[helpersv1.ContextMetadataKey])
	assert.Equal(t, "deployment", gotLabels[helpersv1.RelatedKindMetadataKey])
	assert.NotEmpty(t, gotAnnotations[helpersv1.WlidMetadataKey])
}

// A nil map in still gives a usable map out, which is what the nil checks used to provide.
func TestEnrichSummaryManifestObject_HandlesNilMaps(t *testing.T) {
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
		Wlid: "wlid://cluster-a/namespace-b/deployment-c",
	})
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(1))

	gotAnnotations, err := enrichSummaryManifestObjectAnnotations(ctx, nil)
	require.NoError(t, err)
	assert.NotNil(t, gotAnnotations)

	gotLabels, err := enrichSummaryManifestObjectLabels(ctx, nil, false)
	require.NoError(t, err)
	assert.NotNil(t, gotLabels)
	assert.Equal(t, helpersv1.ContextMetadataKeyNonFiltered, gotLabels[helpersv1.ContextMetadataKey])
}

func TestCalculateVexCanonicalHash_DeterministicWithMultipleHashesAndIdentifiers(t *testing.T) {
	doc := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{ID: "https://nvd.nist.gov", Name: "CVE-2023-1234"},
				Status:        v1beta1.Status("not_affected"),
				Products: []v1beta1.Product{
					{
						Component: v1beta1.Component{
							ID: "pkg:deb/debian/libssl3@3.0.11",
							Hashes: map[v1beta1.Algorithm]v1beta1.Hash{
								"sha256": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
								"sha1":   "1234567890abcdef1234567890abcdef12345678",
								"md5":    "0123456789abcdef0123456789abcdef",
							},
							Identifiers: map[v1beta1.IdentifierType]string{
								"purl":  "pkg:deb/debian/libssl3@3.0.11",
								"cpe23": "cpe:2.3:a:openssl:openssl:3.0.11:*:*:*:*:*:*:*",
								"cpe22": "cpe:/a:openssl:openssl:3.0.11",
							},
						},
					},
				},
			},
		},
	}

	firstHash, err := calculateVexCanonicalHash(doc)
	require.NoError(t, err)
	require.NotEmpty(t, firstHash)

	for i := 0; i < 50; i++ {
		h, err := calculateVexCanonicalHash(doc)
		require.NoError(t, err)
		assert.Equal(t, firstHash, h, "run %d gave different hash", i)
	}
}

func TestCalculateVexCanonicalHash_AliasCollision(t *testing.T) {
	docWithAlias := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{
					ID:      "https://nvd.nist.gov",
					Name:    "CVE-2023-1",
					Aliases: []string{"000"},
				},
				Status: v1beta1.Status("not_affected"),
			},
		},
	}

	docWithoutAlias := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{
					ID:   "https://nvd.nist.gov",
					Name: "CVE-2023-1000",
				},
				Status: v1beta1.Status("not_affected"),
			},
		},
	}

	hashWithAlias, err := calculateVexCanonicalHash(docWithAlias)
	require.NoError(t, err)
	hashWithoutAlias, err := calculateVexCanonicalHash(docWithoutAlias)
	require.NoError(t, err)

	assert.NotEqual(t, hashWithAlias, hashWithoutAlias, "CVE-2023-1 with alias 000 should not collide with CVE-2023-1000")

	// Colon-containing alias should not collide with multiple split aliases
	docWithColonAlias := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{
					ID:      "https://nvd.nist.gov",
					Name:    "CVE-2023-1234",
					Aliases: []string{"A:B"},
				},
				Status: v1beta1.Status("not_affected"),
			},
		},
	}

	docWithSplitAliases := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{
					ID:      "https://nvd.nist.gov",
					Name:    "CVE-2023-1234",
					Aliases: []string{"A", "B"},
				},
				Status: v1beta1.Status("not_affected"),
			},
		},
	}

	hashWithColonAlias, err := calculateVexCanonicalHash(docWithColonAlias)
	require.NoError(t, err)
	hashWithSplitAliases, err := calculateVexCanonicalHash(docWithSplitAliases)
	require.NoError(t, err)

	assert.NotEqual(t, hashWithColonAlias, hashWithSplitAliases, "alias 'A:B' should not collide with aliases 'A' and 'B'")
}

func TestCalculateVexCanonicalHash_ComponentFieldCollision(t *testing.T) {
	docWithIDIncludingSuffix := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
			Author:    "kubescape.io",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Status:        v1beta1.Status("not_affected"),
				Products: []v1beta1.Product{
					{
						Component: v1beta1.Component{
							ID: "pkg:oci/nginx:h:6:sha256:4:1234",
						},
					},
				},
			},
		},
	}

	docWithHashes := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
			Author:    "kubescape.io",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Status:        v1beta1.Status("not_affected"),
				Products: []v1beta1.Product{
					{
						Component: v1beta1.Component{
							ID: "pkg:oci/nginx",
							Hashes: map[v1beta1.Algorithm]v1beta1.Hash{
								"sha256": "1234",
							},
						},
					},
				},
			},
		},
	}

	docWithIdentifiers := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
			Author:    "kubescape.io",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Status:        v1beta1.Status("not_affected"),
				Products: []v1beta1.Product{
					{
						Component: v1beta1.Component{
							ID: "pkg:oci/nginx",
							Identifiers: map[v1beta1.IdentifierType]string{
								"sha256": "1234",
							},
						},
					},
				},
			},
		},
	}

	hID, err := calculateVexCanonicalHash(docWithIDIncludingSuffix)
	require.NoError(t, err)
	hHashes, err := calculateVexCanonicalHash(docWithHashes)
	require.NoError(t, err)
	hIdentifiers, err := calculateVexCanonicalHash(docWithIdentifiers)
	require.NoError(t, err)

	assert.NotEqual(t, hID, hHashes, "component ID containing hash-like suffix should not collide with component carrying Hashes")
	assert.NotEqual(t, hHashes, hIdentifiers, "component carrying Hashes should not collide with component carrying Identifiers with same key/value")
}

func TestCalculateVexCanonicalHash_AliasOrderIndependent(t *testing.T) {
	doc1 := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{
					ID:      "https://nvd.nist.gov",
					Name:    "CVE-2023-1234",
					Aliases: []string{"GHSA-1111", "RHSA-2222"},
				},
				Status: v1beta1.Status("not_affected"),
			},
		},
	}

	doc2 := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{
					ID:      "https://nvd.nist.gov",
					Name:    "CVE-2023-1234",
					Aliases: []string{"RHSA-2222", "GHSA-1111"},
				},
				Status: v1beta1.Status("not_affected"),
			},
		},
	}

	hash1, err := calculateVexCanonicalHash(doc1)
	require.NoError(t, err)
	hash2, err := calculateVexCanonicalHash(doc2)
	require.NoError(t, err)

	assert.Equal(t, hash1, hash2, "different alias order should produce the same hash")
}

func TestCalculateVexCanonicalHash_StatementOrderIndependence(t *testing.T) {
	stmtA := v1beta1.Statement{
		ID:            "https://kubescape.io/vex/statement/CVE-2023-1234/pkg%3Adeb%2Fdebian%2Flibssl3%403.0.11",
		Vulnerability: v1beta1.VexVulnerability{ID: "https://nvd.nist.gov", Name: "CVE-2023-1234"},
		Status:        v1beta1.Status("not_affected"),
		Justification: v1beta1.Justification("vulnerable_code_not_present"),
		Products: []v1beta1.Product{
			{
				Component: v1beta1.Component{ID: "pkg:oci/test-image"},
				Subcomponents: []v1beta1.Subcomponent{
					{Component: v1beta1.Component{ID: "pkg:deb/debian/libssl3@3.0.11"}},
				},
			},
		},
	}

	stmtB := v1beta1.Statement{
		ID:            "https://kubescape.io/vex/statement/CVE-2023-1234/pkg%3Adeb%2Fdebian%2Fopenssl%403.0.11",
		Vulnerability: v1beta1.VexVulnerability{ID: "https://nvd.nist.gov", Name: "CVE-2023-1234"},
		Status:        v1beta1.Status("not_affected"),
		Justification: v1beta1.Justification("vulnerable_code_not_present"),
		Products: []v1beta1.Product{
			{
				Component: v1beta1.Component{ID: "pkg:oci/test-image"},
				Subcomponents: []v1beta1.Subcomponent{
					{Component: v1beta1.Component{ID: "pkg:deb/debian/openssl@3.0.11"}},
				},
			},
		},
	}

	stmtC := v1beta1.Statement{
		ID:            "https://kubescape.io/vex/statement/CVE-2023-9999/pkg%3Adeb%2Fdebian%2Fcurl%407.88.1",
		Vulnerability: v1beta1.VexVulnerability{ID: "https://nvd.nist.gov", Name: "CVE-2023-9999"},
		Status:        v1beta1.Status("affected"),
		Products: []v1beta1.Product{
			{
				Component: v1beta1.Component{ID: "pkg:oci/test-image"},
				Subcomponents: []v1beta1.Subcomponent{
					{Component: v1beta1.Component{ID: "pkg:deb/debian/curl@7.88.1"}},
				},
			},
		},
	}

	docOrder1 := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{stmtA, stmtB, stmtC},
	}

	docOrder2 := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{stmtC, stmtB, stmtA},
	}

	docOrder3 := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Context:   "https://openvex.dev/ns/v0.2.0",
			Author:    "kubescape.io",
			Timestamp: "2026-01-01T00:00:00Z",
			Version:   1,
		},
		Statements: []v1beta1.Statement{stmtB, stmtA, stmtC},
	}

	h1, err := calculateVexCanonicalHash(docOrder1)
	require.NoError(t, err)
	h2, err := calculateVexCanonicalHash(docOrder2)
	require.NoError(t, err)
	h3, err := calculateVexCanonicalHash(docOrder3)
	require.NoError(t, err)

	assert.Equal(t, h1, h2, "statement order should not affect canonical hash (order 1 vs order 2)")
	assert.Equal(t, h1, h3, "statement order should not affect canonical hash (order 1 vs order 3)")
}

func TestCalculateVexCanonicalHash_DoesNotMutateCallerSlice(t *testing.T) {
	stmtZ := v1beta1.Statement{
		Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-9999"},
		ID:            "stmt-z",
	}
	stmtA := v1beta1.Statement{
		Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-0001"},
		ID:            "stmt-a",
	}

	statements := []v1beta1.Statement{stmtZ, stmtA}
	doc := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
		},
		Statements: statements,
	}

	_, err := calculateVexCanonicalHash(doc)
	require.NoError(t, err)

	assert.Equal(t, "stmt-z", doc.Statements[0].ID, "calculateVexCanonicalHash must not mutate caller's slice order")
	assert.Equal(t, "stmt-a", doc.Statements[1].ID, "calculateVexCanonicalHash must not mutate caller's slice order")
}

func TestCstringFromComponent_SortedKeys(t *testing.T) {
	c := v1beta1.Component{
		ID: "pkg:deb/debian/libssl3@3.0.11",
		Hashes: map[v1beta1.Algorithm]v1beta1.Hash{
			"sha256": "hash256",
			"sha1":   "hash1",
			"md5":    "hashmd5",
		},
		Identifiers: map[v1beta1.IdentifierType]string{
			"purl":  "pkg:deb/debian/libssl3@3.0.11",
			"cpe23": "cpe23value",
			"cpe22": "cpe22value",
		},
	}

	expected := ":29:pkg:deb/debian/libssl3@3.0.11:h:3:md5:7:hashmd5:h:4:sha1:5:hash1:h:6:sha256:7:hash256:i:5:cpe22:10:cpe22value:i:5:cpe23:10:cpe23value:i:4:purl:29:pkg:deb/debian/libssl3@3.0.11"
	for i := 0; i < 20; i++ {
		got := cstringFromComponent(c)
		assert.Equal(t, expected, got)
	}
}

func TestCstringFromComponent_FieldCollision(t *testing.T) {
	c1 := v1beta1.Component{
		ID: "pkg:oci/nginx:h:6:sha256:4:1234",
	}
	c2 := v1beta1.Component{
		ID: "pkg:oci/nginx",
		Hashes: map[v1beta1.Algorithm]v1beta1.Hash{
			"sha256": "1234",
		},
	}
	c3 := v1beta1.Component{
		ID: "pkg:oci/nginx",
		Identifiers: map[v1beta1.IdentifierType]string{
			"sha256": "1234",
		},
	}

	assert.NotEqual(t, cstringFromComponent(c1), cstringFromComponent(c2), "ID with serialized suffix must not collide with Hashes")
	assert.NotEqual(t, cstringFromComponent(c2), cstringFromComponent(c3), "Hashes must not collide with Identifiers having same key/value")
}

func TestCstringFromVulnerability(t *testing.T) {
	tests := []struct {
		name     string
		vuln     v1beta1.VexVulnerability
		expected string
	}{
		{
			name: "no aliases",
			vuln: v1beta1.VexVulnerability{
				ID:   "https://nvd.nist.gov",
				Name: "CVE-2023-1234",
			},
			expected: ":20:https://nvd.nist.gov:13:CVE-2023-1234",
		},
		{
			name: "single alias",
			vuln: v1beta1.VexVulnerability{
				ID:      "https://nvd.nist.gov",
				Name:    "CVE-2023-1",
				Aliases: []string{"000"},
			},
			expected: ":20:https://nvd.nist.gov:10:CVE-2023-1:3:000",
		},
		{
			name: "multiple aliases sorted",
			vuln: v1beta1.VexVulnerability{
				ID:      "https://nvd.nist.gov",
				Name:    "CVE-2023-1234",
				Aliases: []string{"RHSA-2", "GHSA-1", "ALAS-3"},
			},
			expected: ":20:https://nvd.nist.gov:13:CVE-2023-1234:6:ALAS-3:6:GHSA-1:6:RHSA-2",
		},
		{
			name: "colon-containing alias",
			vuln: v1beta1.VexVulnerability{
				ID:      "https://nvd.nist.gov",
				Name:    "CVE-2023-1234",
				Aliases: []string{"A:B"},
			},
			expected: ":20:https://nvd.nist.gov:13:CVE-2023-1234:3:A:B",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cstringFromVulnerability(tt.vuln)
			assert.Equal(t, tt.expected, got)
		})
	}

	// Distinct alias list test
	vSplit := v1beta1.VexVulnerability{
		ID:      "https://nvd.nist.gov",
		Name:    "CVE-2023-1234",
		Aliases: []string{"A", "B"},
	}
	vColon := v1beta1.VexVulnerability{
		ID:      "https://nvd.nist.gov",
		Name:    "CVE-2023-1234",
		Aliases: []string{"A:B"},
	}
	assert.NotEqual(t, cstringFromVulnerability(vSplit), cstringFromVulnerability(vColon))
}

func TestSortVexStatements_TieBreakers(t *testing.T) {
	docTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	t.Run("tie breaker on status", func(t *testing.T) {
		stmtAffected := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("affected"),
			ID:            "stmt-1",
		}
		stmtNotAffected := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("not_affected"),
			ID:            "stmt-2",
		}

		stmts := []v1beta1.Statement{stmtNotAffected, stmtAffected}
		sortVexStatements(stmts, docTime)

		assert.Equal(t, "affected", string(stmts[0].Status))
		assert.Equal(t, "not_affected", string(stmts[1].Status))
	})

	t.Run("tie breaker on justification", func(t *testing.T) {
		stmtA := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("not_affected"),
			Justification: v1beta1.Justification("component_not_present"),
			ID:            "stmt-1",
		}
		stmtB := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("not_affected"),
			Justification: v1beta1.Justification("vulnerable_code_not_present"),
			ID:            "stmt-2",
		}

		stmts := []v1beta1.Statement{stmtB, stmtA}
		sortVexStatements(stmts, docTime)

		assert.Equal(t, "component_not_present", string(stmts[0].Justification))
		assert.Equal(t, "vulnerable_code_not_present", string(stmts[1].Justification))
	})

	t.Run("tie breaker on products", func(t *testing.T) {
		stmtA := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("not_affected"),
			Products: []v1beta1.Product{
				{Component: v1beta1.Component{ID: "pkg:oci/image-alpha"}},
			},
		}
		stmtB := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("not_affected"),
			Products: []v1beta1.Product{
				{Component: v1beta1.Component{ID: "pkg:oci/image-bravo"}},
			},
		}

		stmts := []v1beta1.Statement{stmtB, stmtA}
		sortVexStatements(stmts, docTime)

		assert.Equal(t, "pkg:oci/image-alpha", stmts[0].Products[0].Component.ID)
		assert.Equal(t, "pkg:oci/image-bravo", stmts[1].Products[0].Component.ID)
	})

	t.Run("tie breaker on statement ID", func(t *testing.T) {
		stmtA := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("not_affected"),
			ID:            "https://kubescape.io/vex/statement/aaa",
		}
		stmtB := v1beta1.Statement{
			Vulnerability: v1beta1.VexVulnerability{ID: "src", Name: "CVE-2023-1000"},
			Status:        v1beta1.Status("not_affected"),
			ID:            "https://kubescape.io/vex/statement/bbb",
		}

		stmts := []v1beta1.Statement{stmtB, stmtA}
		sortVexStatements(stmts, docTime)

		assert.Equal(t, "https://kubescape.io/vex/statement/aaa", stmts[0].ID)
		assert.Equal(t, "https://kubescape.io/vex/statement/bbb", stmts[1].ID)
	})
}

func TestCalculateVexCanonicalHash_SubcomponentOrderIndependent(t *testing.T) {
	doc1 := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Products: []v1beta1.Product{
					{
						Component: v1beta1.Component{ID: "pkg:oci/image"},
						Subcomponents: []v1beta1.Subcomponent{
							{Component: v1beta1.Component{ID: "pkg:deb/debian/libssl3@3.0.11"}},
							{Component: v1beta1.Component{ID: "pkg:deb/debian/curl@7.88.1"}},
						},
					},
				},
			},
		},
	}

	doc2 := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Products: []v1beta1.Product{
					{
						Component: v1beta1.Component{ID: "pkg:oci/image"},
						Subcomponents: []v1beta1.Subcomponent{
							{Component: v1beta1.Component{ID: "pkg:deb/debian/curl@7.88.1"}},
							{Component: v1beta1.Component{ID: "pkg:deb/debian/libssl3@3.0.11"}},
						},
					},
				},
			},
		},
	}

	h1, err := calculateVexCanonicalHash(doc1)
	require.NoError(t, err)
	h2, err := calculateVexCanonicalHash(doc2)
	require.NoError(t, err)

	assert.Equal(t, h1, h2, "subcomponent order within a product should not affect the canonical hash")
}

func TestCalculateVexCanonicalHash_ZeroRFC3339StatementTimestamp(t *testing.T) {
	docWithZeroStmtTime := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Timestamp:     "0001-01-01T00:00:00Z",
			},
		},
	}

	docWithDocStmtTime := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Timestamp:     "2026-01-01T00:00:00Z",
			},
		},
	}

	docWithEmptyStmtTime := v1beta1.VEX{
		Metadata: v1beta1.Metadata{
			Timestamp: "2026-01-01T00:00:00Z",
		},
		Statements: []v1beta1.Statement{
			{
				Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
				Timestamp:     "",
			},
		},
	}

	hZero, err := calculateVexCanonicalHash(docWithZeroStmtTime)
	require.NoError(t, err)

	hDocTime, err := calculateVexCanonicalHash(docWithDocStmtTime)
	require.NoError(t, err)

	hEmpty, err := calculateVexCanonicalHash(docWithEmptyStmtTime)
	require.NoError(t, err)

	assert.NotEqual(t, hDocTime, hZero, "zero RFC3339 timestamp should be preserved and not overwritten by document timestamp")
	assert.Equal(t, hDocTime, hEmpty, "empty statement timestamp should fall back to document timestamp")
}

func TestSortVexStatements_ZeroRFC3339Timestamp(t *testing.T) {
	docTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	stmtZero := v1beta1.Statement{
		Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1000"},
		Timestamp:     "0001-01-01T00:00:00Z",
		ID:            "stmt-zero",
	}

	stmtLater := v1beta1.Statement{
		Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1000"},
		Timestamp:     "2026-01-01T00:00:00Z",
		ID:            "stmt-later",
	}

	stmts := []v1beta1.Statement{stmtLater, stmtZero}
	sortVexStatements(stmts, docTime)

	assert.Equal(t, "stmt-zero", stmts[0].ID, "zero RFC3339 timestamp should sort before 2026 timestamp")
	assert.Equal(t, "stmt-later", stmts[1].ID)
}

func TestCalculateVexCanonicalHash_FractionalTimestamp(t *testing.T) {
	t.Run("differing fractional document timestamps produce distinct hashes", func(t *testing.T) {
		doc1 := v1beta1.VEX{
			Metadata: v1beta1.Metadata{
				Timestamp: "2026-01-01T00:00:00.100Z",
			},
			Statements: []v1beta1.Statement{
				{Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"}},
			},
		}
		doc2 := v1beta1.VEX{
			Metadata: v1beta1.Metadata{
				Timestamp: "2026-01-01T00:00:00.200Z",
			},
			Statements: []v1beta1.Statement{
				{Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"}},
			},
		}

		h1, err := calculateVexCanonicalHash(doc1)
		require.NoError(t, err)
		h2, err := calculateVexCanonicalHash(doc2)
		require.NoError(t, err)

		assert.NotEqual(t, h1, h2, "distinct fractional document timestamps must produce distinct canonical hashes")
	})

	t.Run("differing fractional statement timestamps produce distinct hashes", func(t *testing.T) {
		doc1 := v1beta1.VEX{
			Metadata: v1beta1.Metadata{
				Timestamp: "2026-01-01T00:00:00Z",
			},
			Statements: []v1beta1.Statement{
				{
					Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
					Timestamp:     "2026-01-01T00:00:00.123456Z",
				},
			},
		}
		doc2 := v1beta1.VEX{
			Metadata: v1beta1.Metadata{
				Timestamp: "2026-01-01T00:00:00Z",
			},
			Statements: []v1beta1.Statement{
				{
					Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
					Timestamp:     "2026-01-01T00:00:00.654321Z",
				},
			},
		}

		h1, err := calculateVexCanonicalHash(doc1)
		require.NoError(t, err)
		h2, err := calculateVexCanonicalHash(doc2)
		require.NoError(t, err)

		assert.NotEqual(t, h1, h2, "distinct fractional statement timestamps must produce distinct canonical hashes")
	})

	t.Run("equivalent UTC timestamps with different timezone offsets produce same hash", func(t *testing.T) {
		doc1 := v1beta1.VEX{
			Metadata: v1beta1.Metadata{
				Timestamp: "2026-01-01T01:00:00+01:00",
			},
			Statements: []v1beta1.Statement{
				{
					Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
					Timestamp:     "2026-01-01T02:30:00+02:30",
				},
			},
		}
		doc2 := v1beta1.VEX{
			Metadata: v1beta1.Metadata{
				Timestamp: "2026-01-01T00:00:00Z",
			},
			Statements: []v1beta1.Statement{
				{
					Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1234"},
					Timestamp:     "2026-01-01T00:00:00Z",
				},
			},
		}

		h1, err := calculateVexCanonicalHash(doc1)
		require.NoError(t, err)
		h2, err := calculateVexCanonicalHash(doc2)
		require.NoError(t, err)

		assert.Equal(t, h1, h2, "equivalent timestamps with different timezone offsets must produce the same canonical hash")
	})
}

func TestSortVexStatements_FractionalTimestamp(t *testing.T) {
	docTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	stmtEarlier := v1beta1.Statement{
		Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1000"},
		Timestamp:     "2026-01-01T00:00:00.100Z",
		ID:            "stmt-earlier",
	}

	stmtLater := v1beta1.Statement{
		Vulnerability: v1beta1.VexVulnerability{Name: "CVE-2023-1000"},
		Timestamp:     "2026-01-01T00:00:00.200Z",
		ID:            "stmt-later",
	}

	stmts := []v1beta1.Statement{stmtLater, stmtEarlier}
	sortVexStatements(stmts, docTime)

	assert.Equal(t, "stmt-earlier", stmts[0].ID, "earlier fractional timestamp should sort first")
	assert.Equal(t, "stmt-later", stmts[1].ID)
}

// A SecurityException that fails to convert is dropped from the list. That leaves the set
// incomplete in exactly the way a failed List() does, and the caller decides whether a
// suppression that is missing means "deleted" from that flag alone: with the set reported
// complete, reconcileCachedCVE persists the removals and republishes VEX from a set quietly
// short an entry. Caching it would pin that for the TTL, against GetSecurityExceptions' own
// documented property that a failure is never cached.
func TestAPIServerStore_GetSecurityExceptions_ConversionFailureDegrades(t *testing.T) {
	good := map[string]interface{}{
		"apiVersion": "kubescape.io/v1beta1",
		"kind":       "SecurityException",
		"metadata":   map[string]interface{}{"name": "good", "namespace": "kubescape"},
		"spec":       map[string]interface{}{"vulnerabilities": []interface{}{}},
	}
	// spec.vulnerabilities is a list on the typed struct, so a string here fails conversion
	bad := map[string]interface{}{
		"apiVersion": "kubescape.io/v1beta1",
		"kind":       "SecurityException",
		"metadata":   map[string]interface{}{"name": "bad", "namespace": "kubescape"},
		"spec":       map[string]interface{}{"vulnerabilities": "not-a-list"},
	}

	var listCalls int32
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})
	dynClient.PrependReactor("list", "securityexceptions", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&listCalls, 1)
		return true, &unstructured.UnstructuredList{
			Object: map[string]interface{}{"apiVersion": "kubescape.io/v1beta1", "kind": "SecurityExceptionList"},
			Items:  []unstructured.Unstructured{{Object: good}, {Object: bad}},
		}, nil
	})
	a := &APIServerStore{
		DynamicClient:              dynClient,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(securityExceptionListCacheCleaningInterval),
	}

	got, _, err := a.GetSecurityExceptions(context.TODO(), "kubescape")
	require.Error(t, err, "a dropped exception leaves the set incomplete and must be reported")

	// the ones that did convert are still applied, the same as a partial result from a
	// failed List(): losing them too would drop working suppressions as well
	require.Len(t, got, 1)
	assert.Equal(t, "good", got[0].Name)

	// and nothing was cached, so the next call re-lists rather than serving the short set
	_, _, err = a.GetSecurityExceptions(context.TODO(), "kubescape")
	require.Error(t, err)
	assert.Equal(t, int32(2), atomic.LoadInt32(&listCalls),
		"an incomplete list must not be cached; the second call has to go back to the apiserver")
}

// asOpenVEXStatement round-trips a generated statement through JSON into go-vex's own
// Statement type, so it can be checked with the library's rules rather than a local
// restatement of them.
func asOpenVEXStatement(t *testing.T, s v1beta1.Statement) vex.Statement {
	t.Helper()
	b, err := json.Marshal(s)
	require.NoError(t, err)
	var out vex.Statement
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}

func ignoredMatchWithRule(rule v1beta1.IgnoreRule) v1beta1.IgnoredMatch {
	return v1beta1.IgnoredMatch{
		Match: v1beta1.Match{
			Vulnerability: v1beta1.Vulnerability{
				VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{ID: "CVE-2024-0001"},
			},
			Artifact: v1beta1.GrypePackage{Name: "pkg", Version: "1.0.0", PURL: "pkg:deb/pkg@1.0.0"},
		},
		AppliedIgnoreRules: []v1beta1.IgnoreRule{rule},
	}
}

// TestGeneratedStatementsAreValidOpenVEX checks every statement shape kubevuln publishes
// against go-vex's own Statement.Validate.
//
// internal/vexvalidate applies exactly these rules to documents kubevuln fetches (#878),
// but nothing applied them to the documents it writes. The rules are easy to break from
// here without noticing: they are mutual-exclusion rules, so adding an impact statement to
// a fixed assessment, or an action statement to a not_affected one, produces a document
// that decodes fine and that a strict consumer rejects.
func TestGeneratedStatementsAreValidOpenVEX(t *testing.T) {
	match := v1beta1.Match{
		Vulnerability: v1beta1.Vulnerability{
			VulnerabilityMetadata: v1beta1.VulnerabilityMetadata{
				ID:         "CVE-2024-0001",
				DataSource: "https://example.test/CVE-2024-0001",
			},
			Fix: v1beta1.Fix{State: "fixed", Versions: []string{"2.0.0"}},
		},
		Artifact: v1beta1.GrypePackage{Name: "pkg", Version: "1.0.0", PURL: "pkg:deb/pkg@1.0.0"},
	}
	const imagePullable = "docker://docker.io/library/nginx@sha256:abc"

	baseline := func(t *testing.T) v1beta1.Statement {
		t.Helper()
		s, err := newLocalStatement(match, imagePullable)
		require.NoError(t, err)
		return s
	}

	tests := []struct {
		name  string
		build func(t *testing.T) v1beta1.Statement
	}{
		{
			name:  "baseline not_affected",
			build: baseline,
		},
		{
			name: "relevant finding promoted to affected",
			build: func(t *testing.T) v1beta1.Statement {
				s := baseline(t)
				idx := buildLocalVexStatementIndex([]v1beta1.Statement{s})
				doc := v1beta1.VEX{Statements: []v1beta1.Statement{s}}
				cvep := domain.CVEManifest{Content: &v1beta1.GrypeDocument{Matches: []v1beta1.Match{match}}}
				require.NoError(t, markRelevantVulnerabilitiesAsAffectedInVex(&doc, &cvep, idx))
				return doc.Statements[0]
			},
		},
		{
			name: "SecurityException, default not_affected",
			build: func(t *testing.T) v1beta1.Statement {
				s := baseline(t)
				applyIgnoredMatchAssessment(&s, ignoredMatchAssessment(ignoredMatchWithRule(
					v1beta1.IgnoreRule{SourceKind: "SecurityException"})))
				return s
			},
		},
		{
			name: "SecurityException carrying justification and impact",
			build: func(t *testing.T) v1beta1.Statement {
				s := baseline(t)
				applyIgnoredMatchAssessment(&s, ignoredMatchAssessment(ignoredMatchWithRule(
					v1beta1.IgnoreRule{
						SourceKind:      "SecurityException",
						Justification:   "vulnerable_code_not_present",
						ImpactStatement: "not reachable in this deployment",
					})))
				return s
			},
		},
		{
			name: "SecurityException with status fixed",
			build: func(t *testing.T) v1beta1.Statement {
				s := baseline(t)
				applyIgnoredMatchAssessment(&s, ignoredMatchAssessment(ignoredMatchWithRule(
					v1beta1.IgnoreRule{
						SourceKind:    "SecurityException",
						FixState:      string(sev1beta1.VulnerabilityStatusFixed),
						Justification: "already patched",
					})))
				return s
			},
		},
		{
			name: "SecurityException accepting risk as affected",
			build: func(t *testing.T) v1beta1.Statement {
				s := baseline(t)
				applyIgnoredMatchAssessment(&s, ignoredMatchAssessment(ignoredMatchWithRule(
					v1beta1.IgnoreRule{
						SourceKind: "SecurityException",
						FixState:   string(sev1beta1.VulnerabilityStatusAffected),
					})))
				return s
			},
		},
		{
			name: "cloud exception policy, no CRD provenance",
			build: func(t *testing.T) v1beta1.Statement {
				s := baseline(t)
				applyIgnoredMatchAssessment(&s, ignoredMatchAssessment(ignoredMatchWithRule(
					v1beta1.IgnoreRule{Vulnerability: "CVE-2024-0001"})))
				return s
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.build(t)
			converted := asOpenVEXStatement(t, s)
			err := converted.Validate()
			assert.NoError(t, err, "status=%q justification=%q impact=%q action=%q",
				s.Status, s.Justification, s.ImpactStatement, s.ActionStatement)
		})
	}
}

// A scan that finds nothing still stores a VEX document. Statements has no omitempty, so a
// nil slice serialises "statements": null, where go-vex's own vex.New() emits []. See #923.
func TestAPIServerStore_StoreVEX_EmptyDocumentUsesAnArray(t *testing.T) {
	clientset := newFakeStorageClientset()
	a := newFakeAPIServerStore("kubescape", clientset.SpdxV1beta1())

	clean := domain.CVEManifest{Name: name, Content: &v1beta1.GrypeDocument{}}
	require.NoError(t, a.StoreVEX(context.TODO(), clean, clean, false))

	stored, err := clientset.SpdxV1beta1().OpenVulnerabilityExchangeContainers("kubescape").
		Get(context.TODO(), name, metav1.GetOptions{})
	require.NoError(t, err)
	require.Empty(t, stored.Spec.Statements, "a clean image asserts nothing")
	assert.NotNil(t, stored.Spec.Statements, "but the slice must be empty, not nil")

	b, err := json.Marshal(stored.Spec)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"statements":[]`)
	assert.NotContains(t, string(b), `"statements":null`)
}

// The canonical hash must not distinguish a nil slice from an empty one, or switching to an
// empty one would re-hash every stored document and bump its version for no real change.
func TestCalculateVexCanonicalHash_NilAndEmptyStatementsAgree(t *testing.T) {
	md := v1beta1.Metadata{
		Context:   "https://openvex.dev/ns/v0.2.0",
		Author:    "kubescape.io",
		Timestamp: "2026-01-01T00:00:00Z",
	}
	nilHash, err := calculateVexCanonicalHash(v1beta1.VEX{Metadata: md})
	require.NoError(t, err)
	emptyHash, err := calculateVexCanonicalHash(v1beta1.VEX{Metadata: md, Statements: []v1beta1.Statement{}})
	require.NoError(t, err)
	assert.Equal(t, nilHash, emptyHash)
}

func TestAPIServerStore_EnableSecurityExceptionCacheInvalidation(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})

	store := &APIServerStore{
		DynamicClient:              dynClient,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}

	assert.Nil(t, store.securityExceptionInformerStop, "informer stop func must be nil before enabling")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store.EnableSecurityExceptionCacheInvalidation(ctx)
	assert.NotNil(t, store.securityExceptionInformerStop, "informer stop func must be set after enabling")

	// Replace the stop function with a sentinel to verify that subsequent calls do not overwrite it.
	var sentinelCalled bool
	store.securityExceptionInformerStop = func() {
		sentinelCalled = true
	}

	// Enabling again should be a no-op and not overwrite the stop func
	store.EnableSecurityExceptionCacheInvalidation(ctx)
	store.securityExceptionInformerStop()
	assert.True(t, sentinelCalled, "subsequent calls must not overwrite existing stop func")
}

func TestAPIServerStore_EnableSecurityExceptionCacheInvalidation_Concurrent(t *testing.T) {
	dynClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	})

	store := &APIServerStore{
		DynamicClient:              dynClient,
		Namespace:                  "kubescape",
		securityExceptionListCache: cache.New(time.Minute),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			store.EnableSecurityExceptionCacheInvalidation(ctx)
		}()
	}
	wg.Wait()

	assert.NotNil(t, store.securityExceptionInformerStop, "informer stop func must be set after concurrent enable calls")
}

func TestSanitizeResourceName_PreservesIdentityAndFormat(t *testing.T) {
	t.Run("distinct image tags with leading hyphens in labels produce distinct resource names", func(t *testing.T) {
		name1 := sanitizeResourceName("docker.io/library/nginx:v1.-beta-nohash")
		name2 := sanitizeResourceName("docker.io/library/nginx:v1.beta-nohash")
		assert.NotEmpty(t, name1)
		assert.NotEmpty(t, name2)
		assert.NotEqual(t, name1, name2, "distinct tags must not collapse into the same resource name")
	})

	t.Run("preserves valid DNS-1123 subdomain longer than 63 characters", func(t *testing.T) {
		valid66 := "deployment-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-webserver"
		res1 := sanitizeResourceName(valid66)
		assert.Equal(t, valid66, res1, "already-valid 66-character key must not be re-keyed or hashed")

		longLabel := strings.Repeat("a", 70)
		res2 := sanitizeResourceName(longLabel)
		assert.Equal(t, longLabel, res2, "already-valid 70-character key must not be truncated")
	})

	t.Run("distinct inputs requiring sanitization produce distinct hashed names", func(t *testing.T) {
		prefix := "deployment-" + strings.Repeat("a", 53)
		input1 := prefix + "_c84416"
		input2 := prefix + "_c95828"
		res1 := sanitizeResourceName(input1)
		res2 := sanitizeResourceName(input2)
		assert.NotEmpty(t, res1)
		assert.NotEmpty(t, res2)
		assert.NotEqual(t, res1, res2, "distinct containers with invalid characters must produce distinct resource names")
		assert.LessOrEqual(t, len(res1), 253)
		assert.LessOrEqual(t, len(res2), 253)
	})

	t.Run("overlong input truncated to 253 max with hash suffix", func(t *testing.T) {
		overlong := strings.Repeat("a", 300)
		res := sanitizeResourceName(overlong)
		assert.LessOrEqual(t, len(res), 253)
		assert.False(t, strings.HasSuffix(res, "-"))
	})

	t.Run("case-distinct image tags produce distinct resource names", func(t *testing.T) {
		name1 := sanitizeResourceName("Release")
		name2 := sanitizeResourceName("release")
		assert.NotEmpty(t, name1)
		assert.NotEmpty(t, name2)
		assert.NotEqual(t, name1, name2, "case-distinct tags must not collapse into the same resource name")
	})

	t.Run("store and retrieve with case-distinct ImageSlug resolves distinct keys for Release vs release", func(t *testing.T) {
		ctx1 := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
			ImageSlug: "Release",
		})
		ctx2 := context.WithValue(context.Background(), domain.WorkloadKey{}, domain.ScanCommand{
			ImageSlug: "release",
		})

		k8sName1, err1 := GetCVESummaryK8sResourceName(ctx1)
		k8sName2, err2 := GetCVESummaryK8sResourceName(ctx2)
		require.NoError(t, err1)
		require.NoError(t, err2)
		assert.NotEqual(t, k8sName1, k8sName2, "Release and release must map to distinct Kubernetes resource names")
	})

	t.Run("invalid characters and consecutive dots generate valid DNS-1123 resource names", func(t *testing.T) {
		res1 := sanitizeResourceName("a..b")
		assert.NotEmpty(t, res1)
		assert.False(t, strings.Contains(res1, ".."))

		res2 := sanitizeResourceName("___")
		assert.Empty(t, res2, "purely invalid label must sanitize to empty")
	})
}

func TestAPIServerStore_GetWorkloadLabels_NodeLabelsStayFresh(t *testing.T) {
	node := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1", "kind": "Node",
		"metadata": map[string]interface{}{"name": "node.a", "labels": map[string]interface{}{"trusted": "true"}},
	}}
	client := fakedynamic.NewSimpleDynamicClient(runtime.NewScheme(), node)
	store := &APIServerStore{DynamicClient: client, labelsCache: cache.New(time.Minute)}
	labels, err := store.GetWorkloadLabels(context.Background(), "", "Node", "node.a")
	require.NoError(t, err)
	require.Equal(t, "true", labels["trusted"])
	node.SetLabels(map[string]string{})
	gvr := schema.GroupVersionResource{Version: "v1", Resource: "nodes"}
	_, err = client.Resource(gvr).Update(context.Background(), node, metav1.UpdateOptions{})
	require.NoError(t, err)
	labels, err = store.GetWorkloadLabels(context.Background(), "", "Node", "node.a")
	require.NoError(t, err)
	require.Empty(t, labels)
	require.NoError(t, client.Resource(gvr).Delete(context.Background(), "node.a", metav1.DeleteOptions{}))
	_, err = store.GetWorkloadLabels(context.Background(), "", "Node", "node.a")
	require.Error(t, err)
}

func TestAPIServerStore_StoreCVESummary_skipsStaleScan(t *testing.T) {
	workload := domain.ScanCommand{
		Wlid:          "wlid://cluster-aaa/namespace-anyNamespaceJob/job-anyJob",
		ContainerName: "anyJobContName",
	}
	ctx := context.WithValue(context.Background(), domain.WorkloadKey{}, workload)
	ctx = context.WithValue(ctx, domain.TimestampKey{}, int64(100))

	cve := domain.CVEManifest{
		Name:    "image",
		Content: &v1beta1.GrypeDocument{},
	}
	cvep := domain.CVEManifest{
		Name:    "runtime",
		Content: &v1beta1.GrypeDocument{},
	}

	resourceName, err := GetCVESummaryK8sResourceNameWithCVEName(ctx, cve.Name)
	require.NoError(t, err)
	namespace, err := GetCVESummaryK8sResourceNamespace(ctx)
	require.NoError(t, err)

	a := NewFakeAPIServerStorage("kubescape")
	stored := &v1beta1.VulnerabilityManifestSummary{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resourceName,
			Namespace: namespace,
			Annotations: map[string]string{
				timestampMetadataKey: "200",
			},
		},
		Spec: v1beta1.VulnerabilityManifestSummarySpec{
			Severities: v1beta1.SeveritySummary{
				Critical: v1beta1.VulnerabilityCounters{All: 987654},
			},
		},
	}

	_, err = a.StorageClient.VulnerabilityManifestSummaries(namespace).Create(
		context.Background(), stored, metav1.CreateOptions{},
	)
	require.NoError(t, err)

	// This scan is older than the summary already stored.
	require.NoError(t, a.StoreCVESummary(ctx, cve, cvep, false))

	got, err := a.StorageClient.VulnerabilityManifestSummaries(namespace).Get(
		context.Background(), resourceName, metav1.GetOptions{},
	)
	require.NoError(t, err)
	require.Equal(t, "200", got.Annotations[timestampMetadataKey])
	require.Equal(t, int64(987654), got.Spec.Severities.Critical.All)
}
