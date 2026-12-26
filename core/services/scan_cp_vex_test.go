package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/adrg/xdg"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/armosec/armoapi-go/scanfailure"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/kubescape/k8s-interface/instanceidhandler"
	instanceidhandlerv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/names"
	"github.com/kubescape/kubevuln/adapters"
	v1 "github.com/kubescape/kubevuln/adapters/v1"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/core/ports"
	"github.com/kubescape/kubevuln/internal/metrics"
	"github.com/kubescape/kubevuln/internal/tools"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	"github.com/kubescape/kubevuln/internal/vexsource"
	"github.com/kubescape/kubevuln/repositories"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
)

const (
	// vexPairLoadedCVE is in a package loaded at runtime, so both SBOMs report it, and the
	// external VEX feed suppresses it. vexPairUnloadedCVE is only in the full SBOM.
	vexPairLoadedCVE   = "CVE-2099-0001"
	vexPairUnloadedCVE = "CVE-2099-0002"
)

// vexPairRecorder logs in order the scans of a ScanCP pass and everything it stores or
// submits, telling for each manifest whether external VEX is applied to it.
type vexPairRecorder struct {
	ports.CVERepository
	recordingPlatform
	events []string
}

func (r *vexPairRecorder) record(event string, cve, cvep domain.CVEManifest) {
	state := func(manifest domain.CVEManifest) string {
		if manifest.Content == nil {
			return "none"
		}
		for _, m := range manifest.Content.IgnoredMatches {
			if m.Vulnerability.ID == vexPairLoadedCVE {
				return "vex"
			}
		}
		for _, m := range manifest.Content.Matches {
			if m.Vulnerability.ID == vexPairLoadedCVE {
				return "plain"
			}
		}
		return "missing"
	}
	r.events = append(r.events, event+" full="+state(cve)+" filtered="+state(cvep))
}

func (r *vexPairRecorder) StoreCVE(ctx context.Context, cve domain.CVEManifest, withRelevancy bool) error {
	if withRelevancy {
		r.record("StoreCVE", domain.CVEManifest{}, cve)
	} else {
		r.record("StoreCVE", cve, domain.CVEManifest{})
	}
	return r.CVERepository.StoreCVE(ctx, cve, withRelevancy)
}

func (r *vexPairRecorder) StoreCVESummary(ctx context.Context, cve, cvep domain.CVEManifest, withRelevancy bool) error {
	r.record("StoreCVESummary", cve, cvep)
	return r.CVERepository.StoreCVESummary(ctx, cve, cvep, withRelevancy)
}

func (r *vexPairRecorder) StoreVEX(ctx context.Context, cve, cvep domain.CVEManifest, withRelevancy bool) error {
	r.record("StoreVEX", cve, cvep)
	return r.CVERepository.StoreVEX(ctx, cve, cvep, withRelevancy)
}

func (r *vexPairRecorder) SubmitCVE(ctx context.Context, cve, cvep domain.CVEManifest) error {
	r.record("SubmitCVE", cve, cvep)
	return r.recordingPlatform.SubmitCVE(ctx, cve, cvep)
}

// vexPairScanner fails the scans named in fails.
type vexPairScanner struct {
	fakeCVEScanner
	recorder *vexPairRecorder
	fails    []string
}

func (s *vexPairScanner) ScanSBOM(_ context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	return s.scan(sbom, "plain", v1beta1.GrypeDocument{Matches: []v1beta1.Match{matchForTest(vexPairLoadedCVE)}})
}

func (s *vexPairScanner) ScanSBOMWithVEX(_ context.Context, sbom domain.SBOM, _ []vexbatch.Document) (domain.CVEManifest, error) {
	return s.scan(sbom, "vex", v1beta1.GrypeDocument{IgnoredMatches: []v1beta1.IgnoredMatch{{Match: matchForTest(vexPairLoadedCVE)}}})
}

func (s *vexPairScanner) scan(sbom domain.SBOM, mode string, content v1beta1.GrypeDocument) (domain.CVEManifest, error) {
	scan := "scan full " + mode
	if _, filtered := sbom.Annotations[helpersv1.InstanceIDMetadataKey]; filtered {
		scan = "scan filtered " + mode
	}
	s.recorder.events = append(s.recorder.events, scan)
	if slices.Contains(s.fails, scan) {
		return domain.CVEManifest{}, errors.New(scan + " failed")
	}
	return domain.CVEManifest{Name: sbom.Name, Content: &content}, nil
}

type unsluggableInstanceID struct{ instanceidhandler.IInstanceID }

func (unsluggableInstanceID) GetSlug(bool) (string, error) { return "", errors.New("no slug") }

func vexPairPURL(name string) string {
	return "pkg:deb/debian/" + name + "@1.0-1?arch=amd64&distro=debian-12"
}

// scanCPWithVEXPair runs ScanCP on an image with two packages, only one of which is loaded.
// With filterFails, the SBOM of the image cannot be filtered.
func scanCPWithVEXPair(t *testing.T, scanner ports.CVEScanner, recorder *vexPairRecorder, server *httptest.Server, sources []vexsource.Source, filterFails bool) error {
	t.Helper()
	const imageTag = "docker.io/example/app:1.0"
	const imageID = "docker.io/example/app@sha256:c1b135231b5b1a6799346cd701da4b59e5b7ef8e694ec7b04fb23b8dbe144137"
	const wlid = "wlid://cluster-minikube/namespace-default/deployment-app"

	artifact := func(name string) map[string]any {
		return map[string]any{
			"id": name, "name": name, "version": "1.0-1", "type": "deb", "purl": vexPairPURL(name),
			"metadataType": "dpkg-db-entry",
			"metadata":     map[string]any{"package": name, "version": "1.0-1", "architecture": "amd64"},
		}
	}
	raw, err := json.Marshal(map[string]any{
		"artifacts": []any{artifact("loaded"), artifact("unloaded")},
		"files": []any{
			map[string]any{"id": "loaded-file", "location": map[string]any{"path": "/usr/bin/loaded"}},
			map[string]any{"id": "unloaded-file", "location": map[string]any{"path": "/usr/bin/unloaded"}},
		},
		"artifactRelationships": []any{
			map[string]any{"parent": "loaded", "child": "loaded-file", "type": "contains"},
			map[string]any{"parent": "unloaded", "child": "unloaded-file", "type": "contains"},
		},
		"source": map[string]any{
			"id": "app", "name": "example/app", "version": "1.0", "type": "image",
			"metadata": map[string]any{"userInput": imageTag, "repoDigests": []string{imageID}, "tags": []string{}},
		},
		"distro": map[string]any{"id": "debian", "versionID": "12", "name": "Debian GNU/Linux"},
	})
	require.NoError(t, err)
	var content v1beta1.SyftDocument
	require.NoError(t, json.Unmarshal(raw, &content))

	var instanceID instanceidhandler.IInstanceID
	instanceID, err = instanceidhandlerv1.GenerateInstanceIDFromString(
		"apiVersion-apps/v1/namespace-default/kind-Deployment/name-app/containerName-app")
	require.NoError(t, err)
	if filterFails {
		instanceID = unsluggableInstanceID{instanceID}
	}
	slug, err := names.ImageInfoToSlug(tools.NormalizeReference(imageTag), imageID)
	require.NoError(t, err)

	service := newVEXTestService(scanner, server, sources)
	service.storage = true
	service.vexGeneration = true
	service.sbomCreator = adapters.NewMockSBOMAdapter(false, false, false)
	service.cveRepository = recorder
	service.platform = recorder
	service.relevancyProvider = stubRelevancyProvider{scans: []ports.ContainerRelevancyScan{{
		ContainerName: "app",
		ImageID:       imageID,
		ImageTag:      imageTag,
		InstanceID:    instanceID,
		Labels:        map[string]string{},
		RelevantFiles: mapset.NewSet("/usr/bin/loaded"),
		Wlid:          wlid,
	}}}
	sboms := repositories.NewMemoryStorage(false, false)
	require.NoError(t, sboms.StoreSBOM(context.Background(), domain.SBOM{
		Name: slug, SBOMCreatorVersion: service.sbomCreator.Version(), Status: helpersv1.Learning, Content: &content,
	}, false))
	service.sbomRepository = sboms

	ctx, err := service.ValidateScanCP(context.Background(), domain.ScanCommand{
		Args: map[string]interface{}{domain.ArgsName: "deployment-app", domain.ArgsNamespace: "default"},
		Wlid: wlid,
	})
	require.NoError(t, err)
	return service.ScanCP(ctx)
}

// A successful pass publishes one summary after saving both manifests.
// Only a failed relevancy pass should publish an image-only summary.
func vexPairPublished(state string) []string {
	return []string{
		"StoreCVE full=" + state + " filtered=none",
		"StoreCVE full=none filtered=" + state,
		"StoreCVESummary full=" + state + " filtered=" + state,
		"StoreVEX full=" + state + " filtered=" + state,
		"SubmitCVE full=" + state + " filtered=" + state,
	}
}

// Relevancy is published by comparing the full result with the filtered one, so a VEX fallback
// in either evaluation has to reach both before the first of them is stored.
func TestScanService_ScanCPUsesOneExternalVEXOutcome(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unavailable" {
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(validExternalOpenVEX))
	}))
	defer server.Close()
	feed := []vexsource.Source{{URL: server.URL}}
	vex, plain := vexPairPublished("vex"), vexPairPublished("plain")

	for _, tt := range []struct {
		name        string
		sources     []vexsource.Source
		fails       []string
		filterFails bool
		want        []string
		wantReason  string
		wantMetric  []string
	}{
		{
			name:       "neither falls back",
			sources:    feed,
			want:       slices.Concat([]string{"scan full vex", "scan filtered vex"}, vex),
			wantMetric: []string{`{outcome="applied"} 2`},
		},
		{
			name:       "full falls back",
			sources:    feed,
			fails:      []string{"scan full vex"},
			want:       slices.Concat([]string{"scan full vex", "scan full plain"}, plain[:1], []string{"scan filtered plain"}, plain[1:]),
			wantMetric: []string{`{outcome="apply_failed"} 2`},
		},
		{
			name:       "filtered falls back",
			sources:    feed,
			fails:      []string{"scan filtered vex"},
			want:       slices.Concat([]string{"scan full vex", "scan filtered vex", "scan filtered plain", "scan full plain"}, plain),
			wantMetric: []string{`{outcome="apply_failed"} 2`},
		},
		{
			name:       "filtered falls back and full cannot follow",
			sources:    feed,
			fails:      []string{"scan filtered vex", "scan full plain"},
			want:       []string{"scan full vex", "scan filtered vex", "scan filtered plain", "scan full plain"},
			wantReason: scanfailure.ReasonCVEMatchingFailed,
			wantMetric: []string{`{outcome="apply_failed"} 2`},
		},
		{
			name:       "filtered cannot be scanned at all",
			sources:    feed,
			fails:      []string{"scan filtered vex", "scan filtered plain"},
			want:       slices.Concat([]string{"scan full vex", "scan filtered vex", "scan filtered plain"}, vex[:1], []string{"StoreCVESummary full=vex filtered=none"}),
			wantReason: scanfailure.ReasonCVEMatchingFailed,
			wantMetric: []string{`{outcome="applied"} 1`, `{outcome="apply_failed"} 1`},
		},
		{
			name:        "SBOM cannot be filtered",
			sources:     feed,
			filterFails: true,
			want:        slices.Concat([]string{"scan full vex"}, vex[:1], []string{"StoreCVESummary full=vex filtered=none"}),
			wantReason:  scanfailure.ReasonUnexpected,
			wantMetric:  []string{`{outcome="applied"} 1`},
		},
		{
			name:       "no feed available",
			sources:    []vexsource.Source{{URL: server.URL + "/unavailable"}},
			want:       slices.Concat([]string{"scan full plain"}, plain[:1], []string{"scan filtered plain"}, plain[1:]),
			wantMetric: []string{`{outcome="no_documents"} 2`},
		},
		{
			name: "no feed configured",
			want: slices.Concat([]string{"scan full plain"}, plain[:1], []string{"scan filtered plain"}, plain[1:]),
		},
		{
			name:       "no feed configured, filtered cannot be scanned",
			fails:      []string{"scan filtered plain"},
			want:       slices.Concat([]string{"scan full plain"}, plain[:1], []string{"scan filtered plain", "StoreCVESummary full=plain filtered=none"}),
			wantReason: scanfailure.ReasonCVEMatchingFailed,
		},
		{
			name:        "no feed configured, SBOM cannot be filtered",
			filterFails: true,
			want:        slices.Concat([]string{"scan full plain"}, plain[:1], []string{"StoreCVESummary full=plain filtered=none"}),
			wantReason:  scanfailure.ReasonUnexpected,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := metrics.New()
			require.NoError(t, err)
			t.Cleanup(func() { _ = m.Shutdown(context.Background()) })

			recorder := &vexPairRecorder{CVERepository: repositories.NewMemoryStorage(false, false)}
			err = scanCPWithVEXPair(t, &vexPairScanner{recorder: recorder, fails: tt.fails}, recorder, server, tt.sources, tt.filterFails)
			if tt.wantReason == "" {
				require.NoError(t, err)
			} else {
				var scanErr *domain.ScanError
				require.ErrorAs(t, err, &scanErr)
				require.Equal(t, tt.wantReason, scanErr.Reason)
			}
			require.Equal(t, tt.want, recorder.events)

			var outcomes []string
			for _, line := range strings.Split(scrapeMetrics(t, m), "\n") {
				if sample, ok := strings.CutPrefix(line, "kubevuln_external_vex_scans_total"); ok {
					outcomes = append(outcomes, sample)
				}
			}
			require.Equal(t, tt.wantMetric, outcomes)
		})
	}
}

// The advisory makes Grype panic on a finding of the package that is not loaded, so only the
// evaluation of the full SBOM hits it. The filtered SBOM could still use the document.
func TestScanService_ScanCPWithCSAFGrypeCannotApplyToFullSBOM(t *testing.T) {
	data, err := os.ReadFile("../../internal/vexbatch/testdata/csaf.json")
	require.NoError(t, err)
	var advisory map[string]any
	require.NoError(t, json.Unmarshal(data, &advisory))
	advisory["product_tree"] = map[string]any{"full_product_names": []any{map[string]any{
		"product_id": "LOADED", "name": "loaded",
		"product_identification_helper": map[string]any{"purl": vexPairPURL("loaded")},
	}}}
	loaded := map[string]any{"cve": vexPairLoadedCVE, "product_status": map[string]any{"known_not_affected": []string{"LOADED"}}}
	withoutProductStatus := map[string]any{"cve": vexPairUnloadedCVE}

	cacheHome := xdg.CacheHome
	t.Cleanup(func() { xdg.CacheHome = cacheHome })
	xdg.CacheHome = t.TempDir() // the adapter writes to its DB directory before loading the DB
	vuln := func(id, packageName string) vulnerability.Vulnerability {
		return vulnerability.Vulnerability{
			PackageName: packageName,
			Constraint:  version.MustGetConstraint("< 2.0-1", version.DebFormat),
			Reference:   vulnerability.Reference{ID: id, Namespace: "debian:distro:debian:12"},
		}
	}
	scanner := v1.NewGrypeAdapter("", config.CVEMatchingOff, nil).WithDBLoader(v1.VulnerabilityDBLoaderFunc(
		func(distribution.Config, installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			return mock.VulnerabilityProvider(vuln(vexPairLoadedCVE, "loaded"), vuln(vexPairUnloadedCVE, "unloaded")),
				&vulnerability.ProviderStatus{From: "test-db"}, nil
		}))
	require.True(t, scanner.Ready(context.Background()))

	for _, tt := range []struct {
		name            string
		vulnerabilities []any
		want            string
	}{
		{"applies to both", []any{loaded}, "vex"},
		{"panics on the full SBOM only", []any{loaded, withoutProductStatus}, "plain"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			advisory["vulnerabilities"] = tt.vulnerabilities
			feed, err := json.Marshal(advisory)
			require.NoError(t, err)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(feed)
			}))
			defer server.Close()

			recorder := &vexPairRecorder{CVERepository: repositories.NewMemoryStorage(false, false)}
			require.NoError(t, scanCPWithVEXPair(t, scanner, recorder, server,
				[]vexsource.Source{{URL: server.URL, Format: vexbatch.FormatCSAF}}, false))
			require.Equal(t, vexPairPublished(tt.want), recorder.events)
		})
	}
}
