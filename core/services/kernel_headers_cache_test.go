package services

import (
	"testing"

	"github.com/kubescape/kubevuln/adapters"
	v1 "github.com/kubescape/kubevuln/adapters/v1"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/internal/vexsource"
	"github.com/stretchr/testify/require"
)

// A cached CVE manifest is reused only when its cache version matches, so a manifest
// computed with one matchUpstreamKernelHeaders value must never be served for the other,
// with or without external VEX sources.
func TestCVECachingVersionIsScopedToKernelHeaderMatching(t *testing.T) {
	cacheVersion := func(matchUpstreamKernelHeaders bool, sources []vexsource.Source) string {
		scanner := v1.NewGrypeAdapter("", config.CVEMatchingAdaptive, nil).WithMatchUpstreamKernelHeaders(matchUpstreamKernelHeaders)
		service := NewScanService(nil, nil, scanner, nil, adapters.NewMockPlatform(true, nil), nil, false, false, true, false, false)
		service.SetVEXSources(sources)
		return service.cveCacheVersion()
	}

	require.NotEqual(t, cacheVersion(false, nil), cacheVersion(true, nil))

	sources := []vexsource.Source{{URL: "https://vex.example.com/feed.json"}}
	require.NotEqual(t, cacheVersion(false, sources), cacheVersion(true, sources))
}
