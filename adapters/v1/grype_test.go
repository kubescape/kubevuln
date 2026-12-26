package v1

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/repositories"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_grypeAdapter_Version(t *testing.T) {
	g := NewGrypeAdapter("", config.CVEMatchingOn, nil)
	version := g.Version()
	assert.NotEqual(t, version, "")
}

func TestGrypeAdapter_TrustedVendorCache(t *testing.T) {
	original := []string{"wolfi", "echo"}
	changed := []string{"wolfi"}
	equivalent := []string{" ECHO ", "wolfi", "echo", ""}
	version := func(vendors []string) string {
		return NewGrypeAdapter("", config.CVEMatchingAdaptive, vendors).Version()
	}
	assert.Equal(t, version(original), version(equivalent))
	assert.NotEqual(t, version(original), version(changed))
	for _, mode := range []config.CVEMatchingMode{config.CVEMatchingOff, config.CVEMatchingOn} {
		assert.Equal(t, NewGrypeAdapter("", mode, original).Version(), NewGrypeAdapter("", mode, changed).Version())
	}

	ctx := context.Background()
	store := repositories.NewFakeAPIServerStorage("kubescape")
	manifest := domain.CVEManifest{
		Name:              "example-image",
		Annotations:       map[string]string{helpersv1.ToolVersionMetadataKey: "same-sbom"},
		CVEScannerVersion: version(original),
		CVEDBVersion:      "same-db",
	}
	require.NoError(t, store.StoreCVE(ctx, manifest, false))
	lookup := func(vendors []string) domain.CVEManifest {
		t.Helper()
		got, err := store.GetCVE(ctx, manifest.Name, "same-sbom", version(vendors), manifest.CVEDBVersion)
		require.NoError(t, err)
		return got
	}
	require.NotNil(t, lookup(equivalent).Content)
	assert.Nil(t, lookup(changed).Content)
}

func Test_grypeAdapter_resolveUseDefaultMatchers(t *testing.T) {
	trusted := []string{"echo", "chainguard", "wolfi", "minimos", "redhat", "centos", "rockylinux", "almalinux"}
	echoDistro := &distro.Distro{Type: distro.Echo}
	ubuntuDistro := &distro.Distro{Type: distro.Ubuntu}

	tests := []struct {
		name string
		mode config.CVEMatchingMode
		dist *distro.Distro
		want bool
	}{
		{name: "off + trusted distro -> default matchers", mode: config.CVEMatchingOff, dist: echoDistro, want: true},
		{name: "off + untrusted distro -> default matchers", mode: config.CVEMatchingOff, dist: ubuntuDistro, want: true},
		{name: "off + nil distro -> default matchers", mode: config.CVEMatchingOff, dist: nil, want: true},
		{name: "on + trusted distro -> CPE matchers", mode: config.CVEMatchingOn, dist: echoDistro, want: false},
		{name: "on + untrusted distro -> CPE matchers", mode: config.CVEMatchingOn, dist: ubuntuDistro, want: false},
		{name: "on + nil distro -> CPE matchers", mode: config.CVEMatchingOn, dist: nil, want: false},
		{name: "adaptive + trusted distro -> default matchers", mode: config.CVEMatchingAdaptive, dist: echoDistro, want: true},
		{name: "adaptive + untrusted distro -> CPE matchers", mode: config.CVEMatchingAdaptive, dist: ubuntuDistro, want: false},
		{name: "adaptive + redhat distro -> default matchers", mode: config.CVEMatchingAdaptive, dist: &distro.Distro{Type: distro.RedHat}, want: true},
		{name: "adaptive + rocky distro -> default matchers", mode: config.CVEMatchingAdaptive, dist: &distro.Distro{Type: distro.RockyLinux}, want: true},
		{name: "adaptive + oracle distro -> CPE matchers", mode: config.CVEMatchingAdaptive, dist: &distro.Distro{Type: distro.OracleLinux}, want: false},
		{name: "adaptive + nil distro -> CPE matchers", mode: config.CVEMatchingAdaptive, dist: nil, want: false},
		{name: "unknown mode falls back to CPE matchers", mode: config.CVEMatchingMode("bogus"), dist: echoDistro, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &GrypeAdapter{matchingMode: tt.mode, trustedVendors: buildTrustedVendorSet(trusted)}
			assert.Equal(t, tt.want, g.resolveUseDefaultMatchers(tt.dist))
		})
	}
}

type mockProvider struct {
	vulnerability.Provider
}

func (m *mockProvider) Close() error { return nil }

// closeTrackingProvider records whether/how-many-times Close was called, so tests can
// prove the double-buffer swap in finishUpdate closes the *old* store and installs the
// *new* one, rather than the two being indistinguishable (as they were when both the old
// and new store in a test were the same *mockProvider instance).
type closeTrackingProvider struct {
	vulnerability.Provider
	closed int32
}

func (p *closeTrackingProvider) Close() error {
	atomic.AddInt32(&p.closed, 1)
	return nil
}

// waitForNotUpdating polls until a background update finishes (g.updating flips back to
// false) or fails the test after a short deadline. Background goroutines spawned by
// updateDBBackground/finishUpdate are not otherwise observable from the outside, and
// letting them outlive the test is a source of -race flakiness in later tests.
func waitForNotUpdating(t *testing.T, g *GrypeAdapter) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.RLock()
		updating := g.updating
		g.mu.RUnlock()
		if !updating {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("background update did not finish in time")
}

func Test_grypeAdapter_NonBlockingReady(t *testing.T) {
	ctx := context.Background()
	oldStore := &closeTrackingProvider{}
	newStore := &closeTrackingProvider{}
	blockLoad := make(chan struct{})

	g := &GrypeAdapter{
		store:             oldStore,
		dbStatus:          &vulnerability.ProviderStatus{From: "schema:v6%3Atest-checksum"},
		nextUpdateAttempt: time.Now().Add(24 * time.Hour),
		dbLoader: VulnerabilityDBLoaderFunc(func(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			<-blockLoad
			return newStore, &vulnerability.ProviderStatus{From: "schema:v6%3Anew-checksum"}, nil
		}),
	}

	// Initial check with valid DB returns ready immediately
	require.True(t, g.Ready(ctx))
	assert.Equal(t, "test-checksum", g.DBVersion(ctx))

	// Force the next update to be due, to trigger the background update check
	g.mu.Lock()
	g.nextUpdateAttempt = time.Now().Add(-time.Minute)
	g.mu.Unlock()

	// Trigger Ready - should launch background update without blocking
	readyCh := make(chan bool, 1)
	go func() {
		readyCh <- g.Ready(ctx)
	}()

	select {
	case isReady := <-readyCh:
		// With an existing DB, Ready returns immediately true while update runs in background
		assert.True(t, isReady)
	case <-time.After(1 * time.Second):
		t.Fatal("Ready() blocked waiting for DB update, causing lock contention")
	}

	// Verify DBVersion can acquire read locks concurrently while background update is active
	version := g.DBVersion(ctx)
	assert.Equal(t, "test-checksum", version)

	// Verify background update is active under RLock
	g.mu.RLock()
	isUpdating := g.updating
	g.mu.RUnlock()
	assert.True(t, isUpdating, "background update should be active")

	// Unblock background loadDB and wait for the swap to actually land before asserting on it
	close(blockLoad)
	waitForNotUpdating(t, g)

	g.mu.RLock()
	assert.Same(t, newStore, g.store, "the new provider from loadDB must be installed as the active store")
	g.mu.RUnlock()

	// finishUpdate closes the superseded store after releasing the guard, so give that a
	// moment to land instead of racing it right after waitForNotUpdating returns.
	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&oldStore.closed) == 1
	}, 2*time.Second, 5*time.Millisecond, "the previous store must be closed exactly once after the swap")
	assert.Equal(t, int32(0), atomic.LoadInt32(&newStore.closed), "the newly installed store must not be closed")
}

// Reproduces the exact scenario from the mentor review: a cold start (no DB ever loaded)
// where loadDB keeps failing. Before nextUpdateAttempt existed, needsUpdate short-circuited
// on dbStatus == nil, so every readiness probe re-launched a full download attempt with no
// back-off. Ready() blocks synchronously on cold start until the background attempt
// finishes, so looping it here deterministically exercises that path without a timing race.
func Test_grypeAdapter_Ready_backsOffAfterFailedColdStart(t *testing.T) {
	ctx := context.Background()
	var calls int32
	g := &GrypeAdapter{
		dbLoader: VulnerabilityDBLoaderFunc(func(distribution.Config, installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			atomic.AddInt32(&calls, 1)
			return nil, nil, errors.New("network down")
		}),
	}

	for i := 0; i < 5; i++ {
		require.False(t, g.Ready(ctx))
	}

	assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "cold-start failures must back off, not fire once per probe")

	g.mu.RLock()
	defer g.mu.RUnlock()
	assert.True(t, g.nextUpdateAttempt.After(time.Now()), "a failed cold start must schedule a future retry instead of leaving Ready always due")
}

// A load that returns no Go error but a ProviderStatus.Error is not a usable DB. Before this
// was treated as a failure, it was installed as g.store/g.dbStatus and lastDbUpdate was set
// to now, wedging the pod NotReady for 24h with nothing to trigger a retry or a restart.
func Test_grypeAdapter_Ready_treatsStatusErrorAsFailure(t *testing.T) {
	ctx := context.Background()
	statusErr := errors.New("corrupt db")
	badStore := &closeTrackingProvider{}
	g := &GrypeAdapter{
		dbLoader: VulnerabilityDBLoaderFunc(func(distribution.Config, installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			return badStore, &vulnerability.ProviderStatus{Error: statusErr}, nil
		}),
	}

	require.False(t, g.Ready(ctx))

	g.mu.RLock()
	assert.Nil(t, g.store, "a load whose status carries an error must not be installed as the active store")
	assert.True(t, g.nextUpdateAttempt.Before(time.Now().Add(6*time.Minute)), "must schedule a short retry, not the 24h success interval")
	g.mu.RUnlock()

	// Ready() unblocks as soon as the guard is released, which finishUpdate does before
	// closing the rejected store, so give the close a moment to land rather than racing it.
	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&badStore.closed) == 1
	}, 2*time.Second, 5*time.Millisecond, "the unusable store must be closed rather than leaked")
}

// Concurrent readiness probes racing Ready() while an update is in flight must not launch a
// second background load - the single-flight guard (g.updating) is only meant to be released
// once the actual load returns, not merely once updateDBBackground's own wait gives up.
func Test_grypeAdapter_Ready_singleFlightUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	var calls int32
	blockLoad := make(chan struct{})
	g := &GrypeAdapter{
		store:             &mockProvider{},
		dbStatus:          &vulnerability.ProviderStatus{From: "schema:v6%3Atest-checksum"},
		nextUpdateAttempt: time.Now().Add(-time.Minute),
		dbLoader: VulnerabilityDBLoaderFunc(func(distribution.Config, installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			atomic.AddInt32(&calls, 1)
			<-blockLoad
			return &mockProvider{}, &vulnerability.ProviderStatus{From: "schema:v6%3Anew"}, nil
		}),
	}

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.Ready(ctx)
		}()
	}
	wg.Wait()

	close(blockLoad)
	waitForNotUpdating(t, g)
	assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "concurrent Ready() calls must not launch more than one background load")
}

func forceUpdateDue(g *GrypeAdapter) {
	g.mu.Lock()
	g.nextUpdateAttempt = time.Now().Add(-time.Minute)
	g.mu.Unlock()
}

// A warm-path DB update whose load never returns (an uncancellable download hung on a
// stalled connection) must not latch g.updating true forever: updateDBBackground abandons it
// after stuckUpdateTimeout, releases the guard, and schedules a retry. A retry launched while
// the stuck load is still running must NOT start a second concurrent load against the same DB
// cache dir; once the stuck load's goroutine finally exits, the next retry loads and installs
// a fresh DB. Before #900 the guard stayed set for the pod's lifetime and no further update
// was ever attempted.
func Test_grypeAdapter_Ready_recoversFromStuckWarmUpdate(t *testing.T) {
	ctx := context.Background()
	oldStore := &closeTrackingProvider{}
	newStore := &closeTrackingProvider{}
	stuck := make(chan struct{})
	var loadCalls int32

	g := &GrypeAdapter{
		store:              oldStore,
		dbStatus:           &vulnerability.ProviderStatus{From: "schema:v6%3Aold"},
		nextUpdateAttempt:  time.Now().Add(-time.Minute),
		stuckUpdateTimeout: 20 * time.Millisecond,
		dbLoader: VulnerabilityDBLoaderFunc(func(distribution.Config, installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			if atomic.AddInt32(&loadCalls, 1) == 1 {
				<-stuck // first load models an uncancellable download that never returns
				return nil, nil, errors.New("unblocked later")
			}
			return newStore, &vulnerability.ProviderStatus{From: "schema:v6%3Anew"}, nil
		}),
	}

	// 1. First probe launches the update; the load hangs; updateDBBackground abandons it.
	require.True(t, g.Ready(ctx), "pod stays Ready while the stuck update is abandoned")
	require.Eventually(t, func() bool {
		g.mu.RLock()
		defer g.mu.RUnlock()
		return !g.updating && g.updateChan == nil
	}, 2*time.Second, 5*time.Millisecond, "a stuck warm update must be abandoned, not left latched")

	g.mu.RLock()
	assert.True(t, g.nextUpdateAttempt.After(time.Now()), "an abandoned update must schedule a bounded retry")
	assert.Same(t, oldStore, g.store, "the existing DB keeps serving while the stuck load is abandoned")
	g.mu.RUnlock()

	// 2. A retry while the stuck load still holds loadMu must skip rather than start a second
	//    concurrent load against the same DB cache dir, and must reschedule.
	forceUpdateDue(g)
	require.True(t, g.Ready(ctx))
	require.Eventually(t, func() bool {
		g.mu.RLock()
		defer g.mu.RUnlock()
		return !g.updating
	}, 2*time.Second, 5*time.Millisecond, "the bounced retry must reschedule")
	assert.Equal(t, int32(1), atomic.LoadInt32(&loadCalls), "no second load runs while the stuck one holds the DB cache dir")
	g.mu.RLock()
	assert.Same(t, oldStore, g.store)
	g.mu.RUnlock()

	// 3. The stuck load finally exits, releasing loadMu; a retry now loads and installs.
	close(stuck)
	require.Eventually(t, func() bool {
		g.mu.Lock()
		if g.store == newStore {
			g.mu.Unlock()
			return true
		}
		updating := g.updating
		if !updating {
			g.nextUpdateAttempt = time.Now().Add(-time.Minute)
		}
		g.mu.Unlock()
		if !updating {
			g.Ready(ctx)
		}
		g.mu.RLock()
		installed := g.store == newStore
		g.mu.RUnlock()
		return installed
	}, 3*time.Second, 15*time.Millisecond, "once the stuck load releases loadMu, a retry installs a fresh DB")

	g.mu.RLock()
	assert.Equal(t, int32(2), atomic.LoadInt32(&loadCalls), "exactly one load ran after the stuck one was released")
	g.mu.RUnlock()

	// A subsequent Ready() probe must keep serving and not launch any further load.
	require.True(t, g.Ready(ctx), "pod stays Ready after new store is installed")
	assert.Equal(t, int32(2), atomic.LoadInt32(&loadCalls), "no additional load launched after new store is installed")

	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&oldStore.closed) == 1
	}, 2*time.Second, 5*time.Millisecond, "the superseded store is closed once the new one is installed")
}

// A load that is slow but returns within stuckUpdateTimeout is installed normally: the
// stuck-load handling and loadMu serialization must not interfere with an ordinary refresh.
func Test_grypeAdapter_Ready_slowLoadWithinTimeoutStillInstalls(t *testing.T) {
	ctx := context.Background()
	oldStore := &closeTrackingProvider{}
	newStore := &closeTrackingProvider{}
	g := &GrypeAdapter{
		store:              oldStore,
		dbStatus:           &vulnerability.ProviderStatus{From: "schema:v6%3Aold"},
		nextUpdateAttempt:  time.Now().Add(-time.Minute),
		stuckUpdateTimeout: 500 * time.Millisecond,
		dbLoader: VulnerabilityDBLoaderFunc(func(distribution.Config, installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			time.Sleep(40 * time.Millisecond)
			return newStore, &vulnerability.ProviderStatus{From: "schema:v6%3Anew"}, nil
		}),
	}

	require.True(t, g.Ready(ctx))
	waitForNotUpdating(t, g)

	g.mu.RLock()
	assert.Same(t, newStore, g.store, "a slow-but-returning load must still be installed")
	g.mu.RUnlock()

	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&oldStore.closed) == 1
	}, 2*time.Second, 5*time.Millisecond, "the previous store is closed after the swap")
}

// A load that finally returns after updateDBBackground abandoned it as stuck must be
// discarded, not installed: its provider is closed and g.store / g.nextUpdateAttempt are left
// as abandonStuckUpdate set them, so a slow load cannot silently overwrite a newer one or
// undo the retry schedule (see #900, acceptance criterion 2).
func Test_grypeAdapter_finishUpdate_discardsAbandonedLoadResult(t *testing.T) {
	ctx := context.Background()
	oldStore := &closeTrackingProvider{}
	lateStore := &closeTrackingProvider{}
	release := make(chan struct{})

	g := &GrypeAdapter{
		store:              oldStore,
		dbStatus:           &vulnerability.ProviderStatus{From: "schema:v6%3Aold"},
		nextUpdateAttempt:  time.Now().Add(-time.Minute),
		stuckUpdateTimeout: 20 * time.Millisecond,
		dbLoader: VulnerabilityDBLoaderFunc(func(distribution.Config, installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			<-release
			return lateStore, &vulnerability.ProviderStatus{From: "schema:v6%3Alate"}, nil
		}),
	}

	require.True(t, g.Ready(ctx))
	require.Eventually(t, func() bool {
		g.mu.RLock()
		defer g.mu.RUnlock()
		return !g.updating
	}, 2*time.Second, 5*time.Millisecond)

	g.mu.RLock()
	abandonSchedule := g.nextUpdateAttempt
	g.mu.RUnlock()

	// The abandoned load now returns a perfectly good DB - too late to be trusted.
	close(release)
	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&lateStore.closed) == 1
	}, 2*time.Second, 5*time.Millisecond, "a load result that returns after abandonment must be closed")

	g.mu.RLock()
	defer g.mu.RUnlock()
	assert.Same(t, oldStore, g.store, "a discarded late load must not replace the active store")
	assert.Equal(t, int32(0), atomic.LoadInt32(&oldStore.closed), "the active store must not be closed by a discarded late load")
	assert.Equal(t, abandonSchedule, g.nextUpdateAttempt, "a discarded late load must not touch the retry schedule")
}

// Grype's distro types are lowercase slugs compared verbatim, so a configured vendor was
// only trusted when written exactly that way. "Wolfi", or a slug with the whitespace a JSON
// list easily carries, went into the set as a key nothing matches, and adaptive mode quietly
// kept CPE matching on for a vendor the operator had asked it to trust.
func TestBuildTrustedVendorSet_NormalizesSlugs(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		trusted    bool
	}{
		{"canonical", "wolfi", true},
		{"capitalised", "Wolfi", true},
		{"upper case", "WOLFI", true},
		{"leading space", " wolfi", true},
		{"trailing space", "wolfi ", true},
		{"a different vendor", "chainguard", false},
		{"not a distro at all", "not-a-distro", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &GrypeAdapter{
				matchingMode:   config.CVEMatchingAdaptive,
				trustedVendors: buildTrustedVendorSet([]string{tt.configured}),
			}
			// useDefaultMatchers is true exactly when the distro is trusted, which is what
			// turns the CPE matchers off for it.
			assert.Equal(t, tt.trusted, g.resolveUseDefaultMatchers(&distro.Distro{Type: distro.Wolfi}),
				"vendor %q against a wolfi image", tt.configured)
		})
	}
}

// An empty entry is dropped rather than becoming a key that matches a distro with no type.
func TestBuildTrustedVendorSet_SkipsEmpty(t *testing.T) {
	set := buildTrustedVendorSet([]string{"", "   ", "wolfi"})
	assert.Equal(t, map[distro.Type]bool{distro.Wolfi: true}, set)
}

func TestDefaultMatchers_CVEMatchingOffDoesNotProduceCPEMatch(t *testing.T) {
	provider := mock.VulnerabilityProvider(
		vulnerability.Vulnerability{
			PackageName: "java_se",
			Constraint: version.MustGetConstraint(
				"< 1.8.0_401",
				version.JVMFormat,
			),
			Reference: vulnerability.Reference{
				ID:        "CVE-DEBUG-CVE-MATCHING-OFF",
				Namespace: "nvd:cpe",
			},
			CPEs: []cpe.CPE{
				cpe.Must(
					"cpe:2.3:a:oracle:java_se:*:*:*:*:*:*:*:*",
					"",
				),
			},
		},
	)

	packages := []pkg.Package{
		{
			Name:    "java_se",
			Version: "1.8.0_400",
			Type:    syftPkg.BinaryPkg,
			CPEs: []cpe.CPE{
				cpe.Must(
					"cpe:2.3:a:oracle:java_se:*:*:*:*:*:*:*:*",
					"",
				),
			},
		},
	}

	vm := grype.VulnerabilityMatcher{
		VulnerabilityProvider: provider,
		Matchers:              getMatchers(true),
		NormalizeByCVE:        true,
	}

	matches, _, err := vm.FindMatches(packages, pkg.Context{})
	require.NoError(t, err)

	matchCount := 0
	for m := range matches.Enumerate() {
		matchCount++
		for _, detail := range m.Details {
			t.Logf(
				"FOUND: CVE=%s matcher=%s type=%s",
				m.Vulnerability.ID,
				detail.Matcher,
				detail.Type,
			)
		}
	}

	assert.Equal(t, 0, matchCount, "CVEMatchingOff must not produce CPE matches")
}

func TestDefaultMatchers_CVEMatchingOnProducesCPEMatch(t *testing.T) {
	provider := mock.VulnerabilityProvider(
		vulnerability.Vulnerability{
			PackageName: "java_se",
			Constraint: version.MustGetConstraint(
				"< 1.8.0_401",
				version.JVMFormat,
			),
			Reference: vulnerability.Reference{
				ID:        "CVE-DEBUG-CVE-MATCHING-ON",
				Namespace: "nvd:cpe",
			},
			CPEs: []cpe.CPE{
				cpe.Must(
					"cpe:2.3:a:oracle:java_se:*:*:*:*:*:*:*:*", ""),
			},
		},
	)

	packages := []pkg.Package{
		{
			Name:    "java_se",
			Version: "1.8.0_400",
			Type:    syftPkg.BinaryPkg,
			CPEs: []cpe.CPE{
				cpe.Must("cpe:2.3:a:oracle:java_se:*:*:*:*:*:*:*:*", ""),
			},
		},
	}

	vm := grype.VulnerabilityMatcher{
		VulnerabilityProvider: provider,
		Matchers:              getMatchers(false),
		NormalizeByCVE:        true,
	}

	matches, _, err := vm.FindMatches(packages, pkg.Context{})
	require.NoError(t, err)

	foundCPEMatch := false

	for m := range matches.Enumerate() {
		if m.Vulnerability.ID != "CVE-DEBUG-CVE-MATCHING-ON" {
			continue
		}

		for _, detail := range m.Details {
			if detail.Type == "cpe-match" {
				foundCPEMatch = true
			}
		}
	}

	assert.True(t, foundCPEMatch, "CVEMatchingOn must produce a CPE match for the expected CVE")
}

// docs/CONFIGURATION.md promises that the "on" mode enables CPE matching everywhere, and
// adaptive mode uses the same matchers for every image from an untrusted vendor. Grype gives
// each language matcher its own UseCPEs switch, so one left out of getMatchers(false) silently
// keeps the zero value and never searches by CPE.
func TestCVEMatchingOn_ProducesCPEMatchForEveryLanguageMatcher(t *testing.T) {
	const widgetCPE = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"

	tests := []struct {
		name     string
		pkgType  syftPkg.Type
		language syftPkg.Language
	}{
		{name: "python", pkgType: syftPkg.PythonPkg, language: syftPkg.Python},
		{name: "rust", pkgType: syftPkg.RustPkg, language: syftPkg.Rust},
		{name: "hex", pkgType: syftPkg.HexPkg, language: syftPkg.Elixir},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := mock.VulnerabilityProvider(vulnerability.Vulnerability{
				PackageName: "widget",
				Constraint:  version.MustGetConstraint("< 1.2.0", version.SemanticFormat),
				Reference:   vulnerability.Reference{ID: "CVE-0000-0001", Namespace: "nvd:cpe"},
				CPEs:        []cpe.CPE{cpe.Must(widgetCPE, "")},
			})
			packages := []pkg.Package{{
				Name:     "widget",
				Version:  "1.1.0",
				Type:     tt.pkgType,
				Language: tt.language,
				CPEs:     []cpe.CPE{cpe.Must(widgetCPE, "")},
			}}

			vm := grype.VulnerabilityMatcher{
				VulnerabilityProvider: provider,
				Matchers:              getMatchers(false),
				NormalizeByCVE:        true,
			}
			matches, _, err := vm.FindMatches(packages, pkg.Context{})
			require.NoError(t, err)

			foundCPEMatch := false
			for m := range matches.Enumerate() {
				for _, detail := range m.Details {
					if detail.Type == "cpe-match" {
						foundCPEMatch = true
					}
				}
			}
			assert.True(t, foundCPEMatch, "CVEMatchingOn must produce a CPE match for a %s package", tt.pkgType)
		})
	}
}

func Test_GrypeAdapter_WithDBLoader(t *testing.T) {
	g := NewGrypeAdapter("https://example.com/listing.json", config.CVEMatchingOff, nil)
	assert.IsType(t, DefaultVulnerabilityDBLoader{}, g.getDBLoader())

	called := false
	customLoader := VulnerabilityDBLoaderFunc(func(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
		called = true
		return nil, nil, nil
	})

	g = g.WithDBLoader(customLoader)
	assert.NotNil(t, g.getDBLoader())

	_, _, _ = g.getDBLoader().LoadDB(distribution.Config{}, installation.Config{})
	assert.True(t, called)
}
