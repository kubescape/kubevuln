package services

import (
	"context"
	"strings"
	"testing"

	"github.com/kubescape/kubevuln/adapters"
	v1 "github.com/kubescape/kubevuln/adapters/v1"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/internal/vexsource"
	"github.com/kubescape/kubevuln/repositories"
	"github.com/stretchr/testify/require"
)

func TestGrypeMatchingPolicyCacheIdentity(t *testing.T) {
	scanner := v1.NewGrypeAdapter("", config.CVEMatchingAdaptive, nil)
	for _, tc := range []struct {
		name    string
		sources []vexsource.Source
	}{
		{name: "without external VEX"},
		{name: "with external VEX", sources: []vexsource.Source{{URL: "https://vex.example.com/feed.json"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			repo := repositories.NewMemoryStorage(false, false)
			s := NewScanService(nil, nil, scanner, nil, adapters.NewMockPlatform(true, nil), nil, false, false, true, false, false)
			s.SetVEXSources(tc.sources)
			current := s.cveCacheVersion()
			// Compare stored identities only. Scans with feeds still bypass cache reads.
			legacy, revisionAndOptions, hasRevision := strings.Cut(scanner.Version(), "-policy-")
			if hasRevision {
				// Preserve option suffixes that were already part of the identity.
				_, options, hasOptions := strings.Cut(revisionAndOptions, "-")
				if hasOptions {
					legacy += "-" + options
				}
			}
			previous := legacy + strings.TrimPrefix(current, scanner.Version())
			const name, sbomVersion, dbVersion = "example-image", "same-sbom", "same-db"
			manifest := domain.CVEManifest{Name: name, SBOMCreatorVersion: sbomVersion, CVEScannerVersion: previous, CVEDBVersion: dbVersion}
			require.NoError(t, repo.StoreCVE(ctx, manifest, false))
			hit, err := repo.GetCVE(ctx, name, sbomVersion, current, dbVersion)
			require.NoError(t, err)
			require.Empty(t, hit.Name, "previous policy identity must miss with the same SBOM and DB")
			manifest.CVEScannerVersion = current
			require.NoError(t, repo.StoreCVE(ctx, manifest, false))
			hit, err = repo.GetCVE(ctx, name, sbomVersion, current, dbVersion)
			require.NoError(t, err)
			require.Equal(t, name, hit.Name, "unchanged policy identity must hit")
			t.Log("previous policy: cache miss; current policy: cache hit")
		})
	}
}
