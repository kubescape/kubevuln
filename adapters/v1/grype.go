package v1

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adrg/xdg"
	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/dotnet"
	"github.com/anchore/grype/grype/matcher/golang"
	"github.com/anchore/grype/grype/matcher/hex"
	"github.com/anchore/grype/grype/matcher/java"
	"github.com/anchore/grype/grype/matcher/javascript"
	"github.com/anchore/grype/grype/matcher/python"
	"github.com/anchore/grype/grype/matcher/ruby"
	"github.com/anchore/grype/grype/matcher/rust"
	"github.com/anchore/grype/grype/matcher/stock"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/presenter/models"
	"github.com/anchore/grype/grype/vulnerability"
	syftPkg "github.com/anchore/syft/syft/pkg"
	syftSBOM "github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubevuln/config"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/core/ports"
	"github.com/kubescape/kubevuln/internal/tools"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	"go.opentelemetry.io/otel"
)

// Observability annotation keys for CVE manifests. They follow the same
// kubescape.io/<kebab> convention as the shared keys in k8s-interface, but are
// kubevuln-local since they describe a kubevuln scanning decision.
const (
	// CVEMatchingModeMetadataKey records the configured matching mode (off/on/adaptive).
	CVEMatchingModeMetadataKey = "kubescape.io/cve-matching-mode"
	// VendorTrustedMatchMetadataKey records the trusted vendor distro when adaptive
	// mode downgraded a scan to that vendor's authoritative feed.
	VendorTrustedMatchMetadataKey = "kubescape.io/vendor-trusted-match"
)

const (
	// defaultStuckUpdateTimeout is how long updateDBBackground waits for a single
	// grype.LoadVulnerabilityDB call before giving up on it. The call takes no context and
	// cannot be cancelled, and the pinned grype's download client carries no response-body
	// read timeout, so a stalled connection hangs the load goroutine indefinitely.
	defaultStuckUpdateTimeout = 15 * time.Minute
	// stuckUpdateRetryDelay is how far out the next attempt is scheduled once a load has
	// been abandoned as stuck, matching the retry cadence finishUpdate uses on failure.
	stuckUpdateRetryDelay = 5 * time.Minute
)

// GrypeAdapter implements CVEScanner from ports using Grype's API
type GrypeAdapter struct {
	// nextUpdateAttempt is when Ready may next launch a background update. It is set on
	// every terminal outcome of a background update (success -> +24h, failure -> +5m,
	// abandoned-as-stuck -> +5m) and gates retries independently of dbStatus, so a cold
	// start that keeps failing (and therefore never sets dbStatus) still backs off between
	// attempts instead of firing once per readiness probe.
	nextUpdateAttempt time.Time
	dbStatus          *vulnerability.ProviderStatus
	store             vulnerability.Provider
	distCfg           distribution.Config
	installCfg        installation.Config
	mu                sync.RWMutex
	matchingMode      config.CVEMatchingMode
	trustedVendors    map[distro.Type]bool
	updating          bool
	updateChan        chan struct{}

	// matchUpstreamKernelHeaders keeps the kernel-header matches that the Grype CLI hides
	// by default (its match-upstream-kernel-headers option). See ignoreRules.
	matchUpstreamKernelHeaders bool

	// scans counts the scans running against the current store. A scan holds the lock
	// only to take the store and join this group, so a store swap never waits on a scan,
	// and neither does anything else that takes the lock, such as Ready; the swap
	// replaces the group with a fresh one and closes the old store once the old group
	// drained.
	scans *sync.WaitGroup
	// loadMu is held for the entire duration of a loadFn call, so at most one load ever
	// runs against installCfg.DBRootDir at a time. grype's v6 curator deletes the active
	// DB directory and renames a freshly downloaded one into its place with no
	// cross-call synchronization, so two concurrent loads can leave the on-disk DB
	// corrupted or stale. A load abandoned as stuck keeps holding this until its
	// uncancellable goroutine finally exits, which is what makes a retry safe: the retry's
	// goroutine sees the lock held (TryLock fails), skips, and reschedules (see #900).
	loadMu sync.Mutex
	// stuckUpdateTimeout overrides defaultStuckUpdateTimeout. Set only by tests, which
	// cannot wait out the 15-minute production value; zero means use the default.
	stuckUpdateTimeout time.Duration
	dbLoader           VulnerabilityDBLoader
	// now is set before scanning; nil uses time.Now. It lets tests control report time.
	now func() time.Time
}

var _ ports.CVEScanner = (*GrypeAdapter)(nil)

// NewGrypeAdapter initializes the GrypeAdapter structure
// DB loading is done via readiness probes
func NewGrypeAdapter(listingURL string, matchingMode config.CVEMatchingMode, trustedVendors []string) *GrypeAdapter {
	distCfg := distribution.DefaultConfig()
	distCfg.LatestURL = listingURL
	g := &GrypeAdapter{
		distCfg: distCfg,
		installCfg: installation.Config{
			DBRootDir: filepath.Join(xdg.CacheHome, "grype", "db"),
		},
		matchingMode:   matchingMode,
		trustedVendors: buildTrustedVendorSet(trustedVendors),
		dbLoader:       DefaultVulnerabilityDBLoader{},
		scans:          &sync.WaitGroup{},
	}
	return g
}

// WithMatchUpstreamKernelHeaders sets whether kernel-header packages keep the matches
// they get through the upstream kernel source package, which the Grype CLI ignores by
// default. It changes Version, so it should be called during initialization, before the
// adapter scans or reports its version.
func (g *GrypeAdapter) WithMatchUpstreamKernelHeaders(enabled bool) *GrypeAdapter {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.matchUpstreamKernelHeaders = enabled
	return g
}

// WithDBLoader configures a custom VulnerabilityDBLoader. It should be called during initialization before background operations start.
func (g *GrypeAdapter) WithDBLoader(loader VulnerabilityDBLoader) *GrypeAdapter {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dbLoader = loader
	return g
}

func (g *GrypeAdapter) getDBLoader() VulnerabilityDBLoader {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.dbLoader != nil {
		return g.dbLoader
	}
	return DefaultVulnerabilityDBLoader{}
}

// buildTrustedVendorSet maps configured vendor slugs to Grype distro types.
//
// Grype's distro types are lowercase slugs that it compares verbatim, so a configured slug
// is normalised rather than taken as written: "Wolfi", or one with the whitespace a JSON
// list easily carries, would otherwise sit in the set as a key no distro ever matches, and
// the vendor would stay untrusted with nothing to say so. A slug that is not one of Grype's
// types cannot match either, so it is called out for the same reason: adaptive mode is meant
// to turn CPE matching off for these vendors, and a typo silently leaves it on.
func buildTrustedVendorSet(vendors []string) map[distro.Type]bool {
	known := make(map[distro.Type]bool, len(distro.All))
	for _, t := range distro.All {
		known[t] = true
	}

	set := make(map[distro.Type]bool, len(vendors))
	for _, v := range vendors {
		slug := distro.Type(strings.ToLower(strings.TrimSpace(v)))
		if slug == "" {
			continue
		}
		if !known[slug] {
			// Kept in the set regardless: it can never match, and dropping it would be a
			// second silent behaviour rather than a reported one.
			logger.L().Warning("trusted vendor is not a distro Grype recognizes, it will never match",
				helpers.String("vendor", v))
		}
		set[slug] = true
	}
	return set
}

// ErrDockerUnavailable is returned (wrapped) when no usable container runtime
// could be reached. Callers that only want to skip on environment unavailability
// -- as opposed to failing on genuine container setup errors (bad image, registry,
// port mapping, ...) -- should check for it with errors.Is.
//
// The Docker-container-backed grype-DB fixture that returns this (NewGrypeAdapterFixedDB
// and friends) lives in grype_docker_fixture.go, gated behind the dockerfixture build tag
// so its testcontainers-go/docker/docker dependency never reaches the production binary
// by default (see #929) -- but the sentinel stays here, ungated, since tests in grype_test.go
// and core/services/scan_test.go both need to check errors.Is(err, ErrDockerUnavailable)
// regardless of build tags.
var ErrDockerUnavailable = errors.New("container runtime unavailable")

func (g *GrypeAdapter) dbVersionLocked() string {
	return dbVersionOf(g.dbStatus)
}

// dbVersionOf is the checksum part of a provider status, the version CVE manifests carry.
func dbVersionOf(status *vulnerability.ProviderStatus) string {
	if status == nil {
		return ""
	}
	parts := strings.Split(status.From, "%3A")
	return parts[len(parts)-1]
}

// DBVersion returns the vulnerabilities DB checksum which is used to tag CVE manifests
func (g *GrypeAdapter) DBVersion(context.Context) string {
	g.mu.RLock()
	defer g.mu.RUnlock()

	return g.dbVersionLocked()
}

// Ready returns the status of the vulnerabilities DB, triggering non-blocking background updates as needed.
func (g *GrypeAdapter) Ready(ctx context.Context) bool {
	g.mu.RLock()
	hasValidDB := g.store != nil && g.dbStatus != nil && g.dbStatus.Error == nil
	needsUpdate := time.Now().After(g.nextUpdateAttempt)
	isUpdating := g.updating
	g.mu.RUnlock()

	if needsUpdate && !isUpdating {
		g.mu.Lock()
		if time.Now().After(g.nextUpdateAttempt) && !g.updating {
			g.updating = true
			g.updateChan = make(chan struct{})
			ch := g.updateChan
			g.mu.Unlock()

			go g.updateDBBackground(ctx, ch)
		} else {
			g.mu.Unlock()
		}
	}

	// On cold start (no DB loaded yet), wait for the initial background update to finish or context to cancel
	if !hasValidDB {
		g.mu.RLock()
		ch := g.updateChan
		g.mu.RUnlock()
		if ch != nil {
			select {
			case <-ch:
			case <-ctx.Done():
			}
		}
	}

	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.store != nil && g.dbStatus != nil && g.dbStatus.Error == nil
}

// updateDBBackground launches the actual DB load in its own goroutine and waits up to
// stuckUpdateTimeout for it, purely so a slow/stuck download doesn't hold up this goroutine
// forever. grype.LoadVulnerabilityDB takes no context and cannot be cancelled, so giving up
// on the wait does NOT stop the load - it keeps writing to installCfg.DBRootDir in the
// background.
//
// ch identifies this attempt: it is the g.updateChan created for it. finishUpdate,
// abandonStuckUpdate and releaseAttempt compare g.updateChan against ch to tell whether this
// attempt still owns the in-flight slot, so a load that eventually returns after being
// abandoned as stuck can be discarded instead of clobbering a newer one (see #900).
//
// The load goroutine holds g.loadMu for its whole run, so a retry launched after this
// attempt was abandoned cannot start a second concurrent load against the same DBRootDir
// (grype's loader is not safe to run twice against one directory) - its goroutine sees the
// lock held and reschedules instead.
func (g *GrypeAdapter) updateDBBackground(ctx context.Context, ch chan struct{}) {
	// Use context.WithoutCancel to prevent the update from being cancelled if the request context (e.g. readiness probe) is cancelled
	ctx, span := otel.Tracer("").Start(context.WithoutCancel(ctx), "GrypeAdapter.UpdateDB")
	defer span.End()
	logger.L().Info("updating grype DB",
		helpers.String("listingURL", g.distCfg.LatestURL))

	g.mu.RLock()
	hasExistingDB := g.store != nil
	g.mu.RUnlock()

	loader := g.getDBLoader()

	done := make(chan struct{})
	go func() {
		defer close(done)

		if !g.loadMu.TryLock() {
			// A previous load - almost always one abandoned as stuck - is still running
			// against installCfg.DBRootDir. Running loader.LoadDB now would race grype's
			// delete-then-rename of the active DB directory. Skip and reschedule; the
			// retry gets the lock once that goroutine finally exits.
			logger.L().Ctx(ctx).Warning("grype DB update skipped: a previous load is still in flight against the DB cache dir",
				helpers.String("retryIn", stuckUpdateRetryDelay.String()))
			g.releaseAttempt(ch, stuckUpdateRetryDelay)
			return
		}
		defer g.loadMu.Unlock()

		if logger.L().GetLevel() == "debug" {
			if distClient, err := distribution.NewClient(g.distCfg); err == nil {
				if archive, err := distClient.IsUpdateAvailable(nil); err == nil && archive != nil {
					if archiveURL, err := distClient.ResolveArchiveURL(*archive); err == nil {
						logger.L().Debug("downloading grype DB", helpers.String("archiveURL", archiveURL))
					}
				}
			}
		}
		if err := checkDBDirWritable(g.installCfg.DBRootDir); err != nil {
			logger.L().Ctx(ctx).Warning("grype DB root dir is not writable",
				helpers.Error(err),
				helpers.String("dbRootDir", g.installCfg.DBRootDir))
		}
		store, dbStatus, err := loader.LoadDB(g.distCfg, g.installCfg)
		g.finishUpdate(ctx, ch, hasExistingDB, store, dbStatus, err)
	}()

	timeout := g.stuckUpdateTimeout
	if timeout <= 0 {
		timeout = defaultStuckUpdateTimeout
	}

	select {
	case <-done:
	case <-time.After(timeout):
		// grype.LoadVulnerabilityDB takes no context and cannot be cancelled, and the
		// pinned grype's HTTP client bounds only dial/TLS handshake, not response-body
		// reads (its withUserAgent post-processor replaces the *http.Client wholesale,
		// silently dropping any Timeout we set on distCfg). A connection that stalls
		// mid-download therefore hangs the load goroutine forever, so finishUpdate would
		// never run on its own.
		//
		// On a cold start there is nothing to lose, so restart - the one case where this
		// loses non-blocking behaviour is a download that is genuinely stuck, not merely
		// slow, which is the same condition that used to trigger os.Exit(0) unconditionally
		// before #427. With an existing DB the pod is healthy and serving, so keep it that
		// way: release the single-flight guard and schedule a fresh attempt here rather than
		// waiting on a load that may never return. Without this, an uncancellable load that
		// hangs forever would leave g.updating latched true for the pod's lifetime and
		// Ready() would never launch another update - the pod would keep scanning against an
		// ever-staler DB with no recovery (see #900).
		if !hasExistingDB {
			logger.L().Ctx(ctx).Error("grype DB initial download stuck past the load timeout with an uncancellable load in flight, restarting to recover")
			os.Exit(0)
		}
		g.abandonStuckUpdate(ctx, ch)
	}
}

// releaseAttempt relinquishes the in-flight update slot owned by ch: it clears the
// single-flight guard, closes ch (which unblocks any cold-start Ready waiters), and
// schedules the next attempt delay from now. It is a no-op returning false if ch no longer
// owns the slot - a newer attempt has taken over, or finishUpdate already ran - so the
// caller must not touch g.store/g.dbStatus either in that case.
func (g *GrypeAdapter) releaseAttempt(ch chan struct{}, delay time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.updateChan != ch {
		return false
	}
	g.updating = false
	close(g.updateChan)
	g.updateChan = nil
	g.nextUpdateAttempt = time.Now().Add(delay)
	return true
}

// abandonStuckUpdate gives up on a load that updateDBBackground has waited out and schedules
// a fresh attempt. The load goroutine keeps running (grype.LoadVulnerabilityDB cannot be
// cancelled) and keeps holding g.loadMu, so the retry's goroutine will skip until it exits.
// Only ever called on the warm path (an existing DB is still serving), so the pod stays
// Ready throughout.
func (g *GrypeAdapter) abandonStuckUpdate(ctx context.Context, ch chan struct{}) {
	g.mu.RLock()
	existingVersion := g.dbVersionLocked()
	g.mu.RUnlock()

	if g.releaseAttempt(ch, stuckUpdateRetryDelay) {
		logger.L().Ctx(ctx).Error("grype DB update stuck past the load timeout with an uncancellable load in flight; continuing with the existing DB and scheduling a retry",
			helpers.String("existingDBVersion", existingVersion),
			helpers.String("retryIn", stuckUpdateRetryDelay.String()))
	}
}

// finishUpdate is invoked exactly once per loadFn call, by the goroutine that ran it, whether
// or not updateDBBackground's own wait already gave up. It first checks whether this attempt
// still owns the in-flight slot (g.updateChan == ch); if not - it was abandoned as stuck, or
// a newer attempt is in flight - the load result is discarded (its store closed) and nothing
// else is touched, since the guard, updateChan and nextUpdateAttempt now belong to another
// attempt (see #900).
//
// The owner check and every state mutation it gates (installing the store/status, scheduling
// the next attempt, releasing the guard) happen under a single g.mu acquisition, so an
// abandon that lands between them cannot half-apply a stale result. The provider I/O (closing
// the old or the rejected store, cleaning DBRootDir) happens after unlocking, so scans only
// block for the swap itself; it is still serialized against a concurrent load by g.loadMu,
// which the caller holds for the whole of finishUpdate.
func (g *GrypeAdapter) finishUpdate(ctx context.Context, ch chan struct{}, hasExistingDB bool, store vulnerability.Provider, dbStatus *vulnerability.ProviderStatus, err error) {
	now := time.Now()

	// A successful load whose reported status still carries an error is not usable: treat
	// it the same as a load failure so Ready() keeps reporting not-ready and a retry gets
	// scheduled, instead of wedging the pod NotReady for 24h with nothing to recover it.
	if err == nil && dbStatus != nil && dbStatus.Error != nil {
		err = dbStatus.Error
	}

	if err != nil {
		g.mu.Lock()
		owner := g.updateChan == ch
		if owner {
			g.nextUpdateAttempt = now.Add(stuckUpdateRetryDelay)
			g.updating = false
			close(g.updateChan)
			g.updateChan = nil
		}
		g.mu.Unlock()

		if !owner {
			g.discardLoadResult(ctx, store)
			return
		}
		logger.L().Ctx(ctx).Error("failed to update grype DB", helpers.Error(err))
		if store != nil {
			if closeErr := store.Close(); closeErr != nil {
				logger.L().Ctx(ctx).Warning("failed to close grype DB opened despite reported status error", helpers.Error(closeErr))
			}
		}
		if !hasExistingDB {
			if delErr := tools.DeleteContents(g.installCfg.DBRootDir); delErr != nil {
				logger.L().Ctx(ctx).Warning("failed to clean up grype DB cache", helpers.Error(delErr),
					helpers.String("DBRootDir", g.installCfg.DBRootDir))
			}
		}
		return
	}

	g.mu.Lock()
	owner := g.updateChan == ch
	var oldStore vulnerability.Provider
	var oldScans *sync.WaitGroup
	if owner {
		oldStore = g.store
		g.store = store
		g.dbStatus = dbStatus
		// A loader may hand the same provider back; its scans keep their group, so a
		// later swap to another provider still waits for every scan on this one.
		if store != oldStore || g.scans == nil {
			oldScans = g.scans
			g.scans = &sync.WaitGroup{}
		}
		// Schedule the next routine refresh in 24 hours
		g.nextUpdateAttempt = now.Add(24 * time.Hour)
		g.updating = false
		close(g.updateChan)
		g.updateChan = nil
	}
	g.mu.Unlock()

	if !owner {
		g.discardLoadResult(ctx, store)
		return
	}
	if oldStore != nil && oldStore != store {
		// The scans that took the old store finish on it; it closes behind the last one.
		if oldScans != nil {
			oldScans.Wait()
		}
		if closeErr := oldStore.Close(); closeErr != nil {
			logger.L().Ctx(ctx).Warning("failed to close previous grype DB", helpers.Error(closeErr))
		}
	}
	logger.L().Info("grype DB updated")
}

// discardLoadResult closes a provider from a load whose attempt no longer owns the in-flight
// slot, so its file handles and any locks are released rather than leaked.
func (g *GrypeAdapter) discardLoadResult(ctx context.Context, store vulnerability.Provider) {
	logger.L().Ctx(ctx).Warning("discarding grype DB load result that returned after its attempt was abandoned or superseded")
	if store != nil {
		if closeErr := store.Close(); closeErr != nil {
			logger.L().Ctx(ctx).Warning("failed to close discarded grype DB", helpers.Error(closeErr))
		}
	}
}

const dummyLayer = "generatedlayer"

// ApplyVEX applies external VEX documents to Grype matches.
func (g *GrypeAdapter) ApplyVEX(
	documents []vexbatch.Document,
	pkgContext *pkg.Context,
	matches *match.Matches,
	ignoredMatches []match.IgnoredMatch,
	ignoreRules []match.IgnoreRule,
) (*match.Matches, []match.IgnoredMatch, error) {
	return vexbatch.Apply(
		documents,
		pkgContext,
		matches,
		ignoredMatches,
		ignoreRules,
	)
}

// ScanSBOM generates a CVE manifest by scanning an SBOM
func (g *GrypeAdapter) ScanSBOM(ctx context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	return g.scanSBOM(ctx, sbom, nil)
}

// ScanSBOMWithVEX scans an SBOM and applies the supplied external VEX documents
// before compiling the Grype results.
func (g *GrypeAdapter) ScanSBOMWithVEX(
	ctx context.Context,
	sbom domain.SBOM,
	documents []vexbatch.Document,
) (domain.CVEManifest, error) {
	return g.scanSBOM(ctx, sbom, documents)
}

func (g *GrypeAdapter) scanSBOM(ctx context.Context, sbom domain.SBOM, documents []vexbatch.Document) (domain.CVEManifest, error) {
	ctx, span := otel.Tracer("").Start(ctx, "GrypeAdapter.ScanSBOM")
	defer span.End()

	g.mu.RLock()
	store, status, scans := g.store, g.dbStatus, g.scans
	ignoreRules := g.ignoreRules()
	if store == nil || status == nil || status.Error != nil {
		g.mu.RUnlock()
		return domain.CVEManifest{}, domain.ErrInitVulnDB
	}
	if scans != nil { // nil only for an adapter built as a literal, which tests do
		scans.Add(1)
		defer scans.Done()
	}
	g.mu.RUnlock()

	logger.L().Debug("decoding SBOM",
		helpers.String("name", sbom.Name))
	s, err := domainToSyft(*sbom.Content)
	if err != nil {
		return domain.CVEManifest{}, err
	}

	dist := distro.FromRelease(s.Artifacts.LinuxDistribution, distro.DefaultFixChannels())

	logger.L().Debug("reading packages from SBOM", helpers.String("name", sbom.Name))
	// Relationships are new in grype v0.121: they populate Package.RelatedPackages, which the
	// apk/rpm/dpkg matchers use to suppress a finding already reported against the OS package
	// owning the same files. Passing them matches what grype's own providers do, and so does
	// dropping the packages an OS package owns before matching (see removePackagesByOverlap).
	packages := pkg.FromPtrs(removePackagesByOverlap(pkg.FromCollection(s.Artifacts.Packages, s.Relationships, pkg.SynthesisConfig{
		GenerateMissingCPEs: false,
		Distro: pkg.DistroConfig{
			Override:    dist,
			FixChannels: distro.DefaultFixChannels(),
		}})))

	pkgContext := pkg.Context{
		Source: &s.Source,
		Distro: dist,
	}
	useDefaultMatchers := g.resolveUseDefaultMatchers(dist)
	vulnMatcher := grype.VulnerabilityMatcher{
		VulnerabilityProvider: store,
		Matchers:              getMatchers(useDefaultMatchers),
		NormalizeByCVE:        true,
	}

	logger.L().Debug("finding vulnerabilities",
		helpers.String("name", sbom.Name))
	remainingMatches, ignoredMatches, err := vulnMatcher.FindMatches(packages, pkgContext)
	if err != nil {
		return domain.CVEManifest{}, err
	}
	unknownAPK := false
	if g.matchingMode == config.CVEMatchingAdaptive && useDefaultMatchers {
		// Only binaries present in this scan are eligible for the extra
		// pass. Decide ownership against the whole image in both scans.
		var unowned []pkg.Package
		unowned, unknownAPK = adaptiveBinaries(sbom, s, packages)
		if len(unowned) > 0 {
			cpeMatcher := grype.VulnerabilityMatcher{
				VulnerabilityProvider: store,
				Matchers:              []match.Matcher{stock.NewStockMatcher(stock.MatcherConfig{UseCPEs: true})},
				NormalizeByCVE:        true,
			}
			unownedMatches, unownedIgnored, err := cpeMatcher.FindMatches(unowned, pkgContext)
			if err != nil {
				return domain.CVEManifest{}, err
			}
			remainingMatches.Merge(*unownedMatches)
			ignoredMatches = append(ignoredMatches, unownedIgnored...)
		}
	}
	// The kernel-header rules run on every match found above, after both passes.
	remainingMatches, kernelHeaderIgnoredMatches := applyKernelHeaderRules(remainingMatches, ignoreRules)
	ignoredMatches = append(kernelHeaderIgnoredMatches, ignoredMatches...)

	imageMetadata, ok := s.Source.Metadata.(source.ImageMetadata)
	if len(documents) > 0 && ok && (len(imageMetadata.Tags) > 0 || len(imageMetadata.RepoDigests) > 0) {
		logger.L().Debug("applying external VEX documents",
			helpers.String("name", sbom.Name),
			helpers.Int("documents", len(documents)),
		)

		remainingMatches, ignoredMatches, err = applyExternalVEX(documents, &pkgContext, remainingMatches, ignoredMatches)
		if err != nil {
			return domain.CVEManifest{}, err
		}
	}

	logger.L().Debug("compiling results",
		helpers.String("name", sbom.Name))
	doc, err := models.NewDocument(clio.Identification{}, packages, pkgContext, *remainingMatches, ignoredMatches, store, nil, status, models.DefaultSortStrategy, false, nil)
	if err != nil {
		return domain.CVEManifest{}, err
	}

	logger.L().Debug("converting results to common format",
		helpers.String("name", sbom.Name))
	vulnerabilityResults, err := grypeToDomain(doc)
	if err != nil {
		return domain.CVEManifest{}, err
	}
	// Stamp only a successfully generated report, independently of storage or upload.
	// Cached reports retain their evaluation time instead of the latest request time.
	now := g.now
	if now == nil {
		now = time.Now
	}
	reportCreatedAt := now().UTC().Truncate(time.Second)

	// The manifest's metadata is the SBOM's plus what this scan adds, in maps of its
	// own: the SBOM's maps belong to the caller and, through singleflight, to every
	// scan of the same image running at the same time.
	scanID, _ := ctx.Value(domain.ScanIDKey{}).(string)
	annotations := make(map[string]string, len(sbom.Annotations)+3)
	maps.Copy(annotations, sbom.Annotations)
	annotations[helpersv1.ScanIdMetadataKey] = scanID

	// record the matching mode so backend/UI can explain count differences;
	// when adaptive mode actually downgraded this scan to a trusted vendor's
	// feed, flag the matched vendor distro as well.
	annotations[CVEMatchingModeMetadataKey] = string(g.matchingMode)
	var uncheckedBinaries map[string]bool
	if sbom.FullInventory != nil {
		// The runtime report depends on the full inventory, even if no
		// binary survived filtering. Never certify the subset itself.
		delete(annotations, domain.APKOwnershipAnnotation)
		if evidence := sbom.FullInventory.Annotations[domain.APKOwnershipAnnotation]; evidence != "" {
			annotations[domain.APKOwnershipAnnotation] = evidence
		}
	}
	if unknownAPK {
		annotations[domain.APKOwnershipAnnotation] = domain.APKOwnershipUnknown
		if sbom.FullInventory != nil {
			uncheckedBinaries = make(map[string]bool)
			for _, p := range packages {
				if p.Type == syftPkg.BinaryPkg && p.PURL != "" && len(p.CPEs) > 0 {
					uncheckedBinaries[p.PURL] = true
				}
			}
		}
	}
	if g.matchingMode == config.CVEMatchingAdaptive && useDefaultMatchers && dist != nil {
		annotations[VendorTrustedMatchMetadataKey] = dist.Type.String()
	}

	logger.L().Debug("returning CVE manifest",
		helpers.String("name", sbom.Name),
		helpers.Int("vulnerabilities", len(vulnerabilityResults.Matches)))
	return domain.CVEManifest{
		ReportCreatedAt:      reportCreatedAt,
		UncheckedBinaryPURLs: uncheckedBinaries,
		Name:                 sbom.Name,
		SBOMCreatorVersion:   sbom.SBOMCreatorVersion,
		CVEScannerVersion:    g.Version(),
		CVEDBVersion:         dbVersionOf(status),
		Annotations:          annotations,
		Labels:               maps.Clone(sbom.Labels),
		Content:              vulnerabilityResults,
	}, nil
}

// Runtime filtering can remove a package and all evidence of its files.
// A retained binary still needs the same ownership decision as in the full
// image. A stored subset without its original inventory cannot make it.
func adaptiveBinaries(input domain.SBOM, inventory *syftSBOM.SBOM, candidates []pkg.Package) ([]pkg.Package, bool) {
	_, filtered := input.Annotations[helpersv1.InstanceIDMetadataKey]
	if filtered {
		if input.FullInventory == nil || input.FullInventory.Content == nil {
			return nil, false
		}
		input = *input.FullInventory
		if _, subset := input.Annotations[helpersv1.InstanceIDMetadataKey]; subset {
			return nil, false
		}
	}
	// Older producers and imports cannot attest to the APK records before
	// stripping. Remember this gap on the report for cache and VEX updates.
	if input.Imported() || input.Annotations[domain.APKOwnershipAnnotation] != domain.APKOwnershipSizeChecked {
		for _, p := range input.Content.Artifacts {
			if p.Type == string(syftPkg.ApkPkg) {
				return nil, true
			}
		}
	}
	if filtered {
		if !slices.ContainsFunc(candidates, func(p pkg.Package) bool { return p.Type == syftPkg.BinaryPkg }) {
			return nil, false
		}
		full, err := domainToSyft(*input.Content)
		if err != nil {
			return nil, false
		}
		inventory = full
	}
	return unownedBinaries(inventory.Artifacts.Packages, inventory.Relationships, candidates), false
}

// resolveUseDefaultMatchers decides, for a single scan, whether to use Grype's
// default (CPE-off) matcher configuration. In adaptive mode this is true only
// when the scanned image's distro is a trusted vendor, so CPE name-fuzzing is
// dropped in favour of the vendor's authoritative feed.
func (g *GrypeAdapter) resolveUseDefaultMatchers(dist *distro.Distro) bool {
	switch g.matchingMode {
	case config.CVEMatchingOff:
		return true
	case config.CVEMatchingOn:
		return false
	case config.CVEMatchingAdaptive:
		return dist != nil && g.trustedVendors[dist.Type]
	default:
		// LoadConfig rejects unknown modes, but NewGrypeAdapter is exported and
		// takes a raw mode; fall back to CPE-on (the safe, no-false-negative choice).
		return false
	}
}

func getMatchers(useDefaultMatchers bool) []match.Matcher {
	if useDefaultMatchers {
		return matcher.NewDefaultMatchers(defaultMatcherConfig())
	}
	return matcher.NewDefaultMatchers(
		matcher.Config{
			Java: java.MatcherConfig{
				ExternalSearchConfig: java.ExternalSearchConfig{MavenBaseURL: "https://search.maven.org/solrsearch/select"},
				UseCPEs:              true,
			},
			Ruby:       ruby.MatcherConfig{UseCPEs: true},
			Python:     python.MatcherConfig{UseCPEs: true},
			Dotnet:     dotnet.MatcherConfig{UseCPEs: true},
			Javascript: javascript.MatcherConfig{UseCPEs: true},
			Golang:     golang.MatcherConfig{UseCPEs: true},
			Rust:       rust.MatcherConfig{UseCPEs: true},
			Hex:        hex.MatcherConfig{UseCPEs: true},
			Stock:      stock.MatcherConfig{UseCPEs: true},
		},
	)
}

func defaultMatcherConfig() matcher.Config {
	return matcher.Config{
		Java: java.MatcherConfig{
			ExternalSearchConfig: java.ExternalSearchConfig{MavenBaseURL: "https://search.maven.org/solrsearch/select"},
			UseCPEs:              false,
		},
		Ruby:       ruby.MatcherConfig{UseCPEs: false},
		Python:     python.MatcherConfig{UseCPEs: false},
		Dotnet:     dotnet.MatcherConfig{UseCPEs: false},
		Javascript: javascript.MatcherConfig{UseCPEs: false},
		Golang: golang.MatcherConfig{
			UseCPEs:                                false,
			AlwaysUseCPEForStdlib:                  true,
			AllowMainModulePseudoVersionComparison: false,
		},
		Stock: stock.MatcherConfig{UseCPEs: false},
	}
}

// checkDBDirWritable probes write access by creating and immediately removing a temp file.
func checkDBDirWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".write-check-*")
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Remove(f.Name()); err != nil {
		return err
	}
	return nil
}

// ignoreLinuxKernelHeaders are the rules the Grype CLI adds unless
// match-upstream-kernel-headers is set. Kernel-header packages (linux-libc-dev and
// friends) are built from the kernel source package, so they match every kernel CVE
// indirectly through it, although they ship no kernel code. Grype defines these rules in
// its CLI, not in the library, so a library user has to pass them itself. Copied from
// grype v0.121.0, cmd/grype/cli/commands/root.go; keep them in sync when bumping grype.
// kubevuln applies them through applyKernelHeaderRules, which keeps a match that also
// has direct evidence, unlike the CLI.
//
// The names are regular expressions that Grype anchors as ^name$. None of them has a
// top-level alternation, so they are not affected by anchore/grype#3974.
var ignoreLinuxKernelHeaders = []match.IgnoreRule{
	{Package: match.IgnoreRulePackage{Name: "kernel-headers", UpstreamName: "kernel", Type: string(syftPkg.RpmPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux(-.*)?-headers-.*", UpstreamName: "linux.*", Type: string(syftPkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux-libc-dev", UpstreamName: "linux", Type: string(syftPkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
	{Package: match.IgnoreRulePackage{Name: "linux-kbuild-.*", UpstreamName: "linux.*", Type: string(syftPkg.DebPkg)}, MatchType: match.ExactIndirectMatch},
}

// kernelHeadersIgnoredVersionSuffix marks the scanner version of results computed with
// ignoreLinuxKernelHeaders. Results computed without them carry no kernel-header
// suffix, so manifests from one setting cannot be reused for the other.
const kernelHeadersIgnoredVersionSuffix = "-ignore-kernel-headers"

// ignoreRules returns the kernel-header rules applied to the matches, or none when
// matchUpstreamKernelHeaders is set. The caller holds g.mu.
func (g *GrypeAdapter) ignoreRules() []match.IgnoreRule {
	if g.matchUpstreamKernelHeaders {
		return nil
	}
	return slices.Clone(ignoreLinuxKernelHeaders)
}

// kernelHeaderIgnoreFilter applies the kernel-header rules only to a match whose details
// are all indirect matches through the upstream kernel package.
//
// Grype merges the records of one vulnerability for one package into a single match, so
// a CVE filed both against linux-libc-dev itself and against the linux source package
// gives one match with a direct and an indirect detail. A rule with MatchType
// ExactIndirectMatch applies when any detail is indirect, so given to Grype's matcher, as
// the CLI does, it would ignore the whole match, direct evidence included. A match with
// any other detail stays a finding here: the direct record says the header package
// itself is affected.
type kernelHeaderIgnoreFilter []match.IgnoreRule

func (f kernelHeaderIgnoreFilter) IgnoreMatch(m match.Match) []match.IgnoreRule {
	if len(m.Details) == 0 {
		return nil
	}
	for _, d := range m.Details {
		if d.Type != match.ExactIndirectMatch {
			return nil
		}
	}
	var applied []match.IgnoreRule
	for _, rule := range f {
		applied = append(applied, rule.IgnoreMatch(m)...)
	}
	return applied
}

// applyKernelHeaderRules moves the matches that rules ignore, see kernelHeaderIgnoreFilter,
// from matches to the returned ignored matches. It runs after Grype's matcher, so on the
// matches already normalized by CVE; the rules check only the package and the match
// type, which normalization does not change.
func applyKernelHeaderRules(matches *match.Matches, rules []match.IgnoreRule) (*match.Matches, []match.IgnoredMatch) {
	if len(rules) == 0 {
		return matches, nil
	}
	kept, ignored := match.ApplyIgnoreFilters(matches.Sorted(), kernelHeaderIgnoreFilter(rules))
	remaining := match.NewMatches(kept...)
	return &remaining, ignored
}

// applyExternalVEX applies external VEX documents to the matches Grype kept, after its
// ignore rules ran. The matches the ignore rules removed are left out of the VEX
// processor: given no VEX ignore rules, it moves an ignored match back to the results
// when a document says the product is affected or under investigation, which would undo
// the kernel-header rules whenever a vendor feed lists a kernel CVE as affected for
// kernel-headers. The Grype CLI never does that by default either, because it passes the
// VEX processor rules for fixed and not_affected only. The ignored matches keep the order
// the CLI gives them: those of the ignore rules first, then those of the VEX documents.
func applyExternalVEX(
	documents []vexbatch.Document,
	pkgContext *pkg.Context,
	remainingMatches *match.Matches,
	ignoredMatches []match.IgnoredMatch,
) (*match.Matches, []match.IgnoredMatch, error) {
	remainingMatches, vexIgnoredMatches, err := vexbatch.Apply(documents, pkgContext, remainingMatches, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	return remainingMatches, append(slices.Clip(ignoredMatches), vexIgnoredMatches...), nil
}

// Increment when Kubevuln's matching policy changes results without a change
// to the Grype version, vulnerability database, or configured matching mode.
const grypeMatchingPolicyRevision = "3"

// Version returns Grype's version which is used to tag CVE manifests. It includes every
// setting that changes the results, since the cache reuses a manifest of the same version.
func (g *GrypeAdapter) Version() string {
	v := tools.PackageVersion("github.com/anchore/grype")
	if g.matchingMode == config.CVEMatchingAdaptive {
		// Hash the normalized set in a stable order. Length prefixes keep
		// vendor names containing separators distinct from multiple names.
		h := sha256.New()
		for _, vendor := range slices.Sorted(maps.Keys(g.trustedVendors)) {
			_, _ = fmt.Fprintf(h, "%d:%s", len(vendor), vendor)
		}
		v += fmt.Sprintf("-vendors-%x", h.Sum(nil)[:8])
	}
	v += "-matching-" + string(g.matchingMode) + "-policy-" + grypeMatchingPolicyRevision
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.matchUpstreamKernelHeaders {
		v += kernelHeadersIgnoredVersionSuffix
	}
	return v
}
