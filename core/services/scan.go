package services

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/akyoto/cache"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/scanfailure"
	wlidpkg "github.com/armosec/utils-k8s-go/wlid"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/google/uuid"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/instanceidhandler"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/names"
	v1 "github.com/kubescape/kubevuln/adapters/v1"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/core/ports"
	"github.com/kubescape/kubevuln/internal/metrics"
	"github.com/kubescape/kubevuln/internal/safefetch"
	"github.com/kubescape/kubevuln/internal/syftsource"
	"github.com/kubescape/kubevuln/internal/tools"
	"github.com/kubescape/kubevuln/internal/vexbatch"
	"github.com/kubescape/kubevuln/internal/vexsource"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/kubescape/storage/pkg/registry/file/dynamicpathdetector"
	"github.com/moby/moby/api/types/registry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/singleflight"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/record"
)

const (
	cleaningInterval = 1 * time.Minute
	ttl              = 10 * time.Minute
)

// ScanService implements ScanService from ports, this is the business component
// business logic should be independent of implementations
type ScanService struct {
	sbomCreator       ports.SBOMCreator
	sbomRepository    ports.SBOMRepository
	cveScanner        ports.CVEScanner
	cveRepository     ports.CVERepository
	partialRelevancy  bool
	platform          ports.Platform
	relevancyProvider ports.Relevancy
	sbomGeneration    bool
	storeFilteredSbom bool
	storage           bool
	vexGeneration     bool
	vexSources        []vexsource.Source
	vexSubscriptions  *vexsource.Subscriptions
	vexIngestor       vexsource.Ingestor
	tooManyRequests   *cache.Cache
	oversizedCVE      *cache.Cache
	metrics           *metrics.Metrics
	eventRecorder     record.EventRecorder
	sfGroup           singleflight.Group
}

// SetMetrics attaches an optional Metrics instance to the service. It is not
// a constructor parameter so existing callers (including the many test call
// sites) are unaffected; metric recording is a no-op until this is called.
func (s *ScanService) SetMetrics(m *metrics.Metrics) {
	s.metrics = m
}

// SetEventRecorder attaches an optional EventRecorder to the service. It is not a
// constructor parameter so existing callers (including the many test call sites) are
// unaffected; suppression events are a no-op (suppressions are still logged, just not
// recorded as K8s Events) until this is called.
func (s *ScanService) SetEventRecorder(r record.EventRecorder) {
	s.eventRecorder = r
}

// SetVEXSubscriptions enables installation-scoped feeds alongside static sources.
func (s *ScanService) SetVEXSubscriptions(subscriptions *vexsource.Subscriptions) {
	s.vexSubscriptions = subscriptions
}

// SetVEXSources configures external VEX feeds for subsequent image scans.
// The source list is copied so callers cannot mutate the running service configuration.
func (s *ScanService) SetVEXSources(sources []vexsource.Source) {
	s.vexSources = append([]vexsource.Source(nil), sources...)
	if len(s.vexSources) > 0 {
		s.vexIngestor = vexsource.Ingestor{Fetcher: safefetch.New()}
	}
}

var _ ports.ScanService = (*ScanService)(nil)

// NewScanService initializes the ScanService with all injected dependencies
func NewScanService(sbomCreator ports.SBOMCreator, sbomRepository ports.SBOMRepository, cveScanner ports.CVEScanner, cveRepository ports.CVERepository, platform ports.Platform, relevancyProvider ports.Relevancy, storage bool, vexGeneration bool, sbomGeneration bool, storeFilteredSbom bool, partialRelevancy bool) *ScanService {
	return &ScanService{
		cveRepository:     cveRepository,
		cveScanner:        cveScanner,
		partialRelevancy:  partialRelevancy,
		platform:          platform,
		relevancyProvider: relevancyProvider,
		sbomCreator:       sbomCreator,
		sbomGeneration:    sbomGeneration,
		sbomRepository:    sbomRepository,
		storage:           storage,
		storeFilteredSbom: storeFilteredSbom,
		tooManyRequests:   cache.New(cleaningInterval),
		oversizedCVE:      cache.New(cleaningInterval),
		vexGeneration:     vexGeneration,
	}
}

type vexCapableCVEScanner interface {
	ScanSBOMWithVEX(context.Context, domain.SBOM, []vexbatch.Document) (domain.CVEManifest, error)
}

func (s *ScanService) hasExternalVEXSources() bool {
	return len(s.vexSources) > 0 || s.vexSubscriptions != nil
}

// cveCacheVersion separates manifests produced with external VEX feeds from ordinary
// Grype manifests. Feed-enabled scans bypass cache reads so changed feed contents are
// picked up on every scan; the source configuration suffix prevents those results from
// being reused after the feed configuration is removed or changed.
func (s *ScanService) cveCacheVersion() string {
	version := s.cveScanner.Version()
	if !s.hasExternalVEXSources() {
		return version
	}
	h := sha256.New()
	if s.vexSubscriptions != nil {
		_, _ = h.Write([]byte("vexsources.kubescape.io/v1beta1"))
	}
	for _, source := range s.vexSources {
		sourceURL := strings.TrimSpace(source.URL)
		format := strings.ToLower(strings.TrimSpace(string(source.Format)))
		if format == "" {
			format = string(vexbatch.FormatOpenVEX)
		}
		_, _ = fmt.Fprintf(h, "%d:%s%d:%s", len(sourceURL), sourceURL, len(format), format)
	}
	return fmt.Sprintf("%s-vex-%x", version, h.Sum(nil)[:8])
}

// ingestExternalVEX fetches configured sources for one scan evaluation.
// The caller owns the returned batch and must clean it up after related SBOM scans.
func (s *ScanService) ingestExternalVEX(ctx context.Context) *vexsource.Batch {
	if !s.hasExternalVEXSources() {
		return nil
	}
	batch := s.vexIngestor.IngestBatch(ctx, s.vexSources)
	if s.vexSubscriptions != nil {
		workload, _ := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
		image := workload.ImageTagNormalized
		if image == "" {
			image = workload.ImageTag
		}
		if image == "" && strings.Contains(workload.ImageHash, "@") {
			image = workload.ImageHash
		}
		if err := s.vexSubscriptions.Stage(ctx, image, &batch); err != nil {
			s.reportExternalVEXError(ctx, err)
		}
	}
	if err := batch.Err(); err != nil {
		s.reportExternalVEXError(ctx, err)
	}
	return &batch
}

// scanSBOMWithVEX applies an existing VEX snapshot. Related SBOM evaluations reuse the
// same documents so their vulnerability results cannot diverge by feed state.
// While sources are configured, the returned outcome tells whether the documents were
// applied or why the findings were produced without them. It is empty otherwise. The caller
// records it on kubevuln_external_vex_scans_total, since ScanCP may still discard the result.
func (s *ScanService) scanSBOMWithVEX(ctx context.Context, sbom domain.SBOM, documents []vexbatch.Document) (cve domain.CVEManifest, outcome string, err error) {
	if len(documents) == 0 {
		if s.hasExternalVEXSources() {
			outcome = metrics.ExternalVEXScanNoDocuments
		}
		cve, err = s.cveScanner.ScanSBOM(ctx, sbom)
		return cve, outcome, err
	}
	scanner, ok := s.cveScanner.(vexCapableCVEScanner)
	if !ok {
		s.reportExternalVEXError(ctx, fmt.Errorf("configured VEX sources cannot be applied: CVE scanner does not support ScanSBOMWithVEX"))
		cve, err = s.cveScanner.ScanSBOM(ctx, sbom)
		return cve, metrics.ExternalVEXScanUnsupported, err
	}
	cve, err = scanner.ScanSBOMWithVEX(ctx, sbom, documents)
	if err != nil {
		s.reportExternalVEXError(ctx, fmt.Errorf("applying external VEX documents: %w", err))
		cve, err = s.cveScanner.ScanSBOM(ctx, sbom)
		return cve, metrics.ExternalVEXScanApplyFailed, err
	}
	return cve, metrics.ExternalVEXScanApplied, nil
}

// scanSBOM owns the VEX batch for a single-SBOM evaluation.
func (s *ScanService) scanSBOM(ctx context.Context, sbom domain.SBOM) (domain.CVEManifest, error) {
	batch := s.ingestExternalVEX(ctx)
	if batch == nil {
		return s.cveScanner.ScanSBOM(ctx, sbom)
	}
	defer batch.Cleanup()
	cve, outcome, err := s.scanSBOMWithVEX(ctx, sbom, batch.Documents)
	metrics.RecordExternalVEXScan(ctx, outcome)
	return cve, err
}

// reportExternalVEXError keeps optional feed failures diagnostic-only. Platform.ReportError
// marks the backend job as failed, so it must not be used for optional VEX errors.
func (s *ScanService) reportExternalVEXError(ctx context.Context, err error) {
	logger.L().Ctx(ctx).Warning("external VEX processing failed; continuing with normal vulnerability scanning", helpers.Error(err))
}

// rateLimitCacheKey returns the canonical key used to record and query registry rate-limit (429) backoffs.
// It uses workload.ImageTagNormalized along with a hash of any provided credentials.
// Including the credentials ensures that a 429 encountered by an unauthenticated pull
// does not cause a cross-tenant denial-of-service for workloads that use valid imagePullSecrets
// to bypass the rate limit. ImageHash is avoided because ScanRegistry payloads never populate it.
func rateLimitCacheKey(workload domain.ScanCommand) string {
	fingerprint := credentialsFingerprint(workload)
	if fingerprint == "" {
		return workload.ImageTagNormalized
	}
	return fmt.Sprintf("%s|%s", workload.ImageTagNormalized, fingerprint)
}

// credentialsFingerprint hashes the workload's credentials, so that keys built from it keep
// callers holding different credentials apart. Empty when the workload carries none.
func credentialsFingerprint(workload domain.ScanCommand) string {
	if len(workload.CredentialsList) == 0 {
		return ""
	}
	h := sha256.New()
	for _, cred := range workload.CredentialsList {
		// codeql[go/weak-crypto, go/weak-password-hashing]
		fmt.Fprintf(h, "%d:%s|%d:%s|%d:%s|%d:%s|%d:%s|%d:%s\n", //nolint:errcheck // hash.Hash.Write never returns an error
			len(cred.Username), cred.Username,
			len(cred.Password), cred.Password,
			len(cred.Auth), cred.Auth,
			len(cred.IdentityToken), cred.IdentityToken,
			len(cred.RegistryToken), cred.RegistryToken,
			len(cred.ServerAddress), cred.ServerAddress)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// sbomSingleflightKey identifies the SBOM a caller is about to produce, so concurrent
// callers only share work when they are asking for the same one.
//
// It keys on ImageSlug rather than the image tag. The slug carries the image digest and is
// what the SBOM is stored under, so it is the identity of the object being created. The tag
// is not: a mutable tag can point at two different digests at the same time, during a
// rollout or after a repush, and those are different images that must not share a result.
// rateLimitCacheKey leaves the digest out on purpose, because a registry rate limits by
// repository rather than by digest, which makes it the wrong identity here.
func sbomSingleflightKey(workload domain.ScanCommand, opts domain.RegistryOptions) string {
	// Registry scans may import inventory; workload and instance scans require
	// local generation for runtime file coverage and must not join that flight.
	registryInventory := workload.Wlid == "" && workload.InstanceID == ""
	return fmt.Sprintf("%s|%s|%s|http:%t|skiptls:%t|registryinventory:%t", workload.ImageSlug, credentialsFingerprint(workload),
		opts.Platform, opts.InsecureUseHTTP, opts.InsecureSkipTLSVerify, registryInventory)
}

// checkCreateSBOM records a rate-limit (429) backoff entry in the tooManyRequests cache if the error indicates a rate-limited registry pull.
func (s *ScanService) checkCreateSBOM(err error, key string) {
	if tools.IsRateLimitError(err) {
		s.tooManyRequests.Set(key, true, ttl)
	}
}

// oversizedCVEKey identifies a CVE manifest by the same inputs GetCVE uses to decide whether a
// stored manifest is still valid. Any change to the image (the slug carries its digest) or to
// the tool/db versions produces a different key, so a remembered rejection stops applying.
// dbVersion is the value captured at the start of this pass, i.e. the one the match runs
// against, so a DB reload in the middle of a scan cannot key the marker to a version that was
// never matched.
func (s *ScanService) oversizedCVEKey(imageSlug, dbVersion string) string {
	return fmt.Sprintf("%s|%s|%s|%s", imageSlug, s.sbomCreator.Version(), s.cveCacheVersion(), dbVersion)
}

// rememberOversizedCVE records that storage rejected this image's full CVE manifest as too
// large. A 413 is deterministic for a given manifest and server request limit, and ScanCP runs
// again for the same ContainerProfile on every update, so without the marker each run repeats
// the full grype match and backend upload only to hit the same rejection (see #1268). Only a
// failure from the full-manifest store reaches it (manifestStoreError): the summary and the
// per-instance filtered manifest are different objects, and either can be refused while the
// image-wide manifest still fits. The entry has no expiry:
// the version-keyed inputs cover scanner, DB and image changes, and a restart clears it.
func (s *ScanService) rememberOversizedCVE(imageSlug, dbVersion string, resultErr error) {
	var storeErr *manifestStoreError
	if errors.As(resultErr, &storeErr) && isResultTooLargeError(resultErr) {
		s.oversizedCVE.Set(s.oversizedCVEKey(imageSlug, dbVersion), true, 0)
	}
}

// manifestStoreError marks a failure from storing the image-wide CVE manifest itself, as
// opposed to its summary or a per-instance filtered copy. Only the manifest is refused for
// every workload of the image, so only this error may set the oversized marker: a rejected
// summary or filtered manifest leaves the image scannable.
type manifestStoreError struct{ err error }

func (e *manifestStoreError) Error() string { return e.err.Error() }

func (e *manifestStoreError) Unwrap() error { return e.err }

// GenerateSBOM implements the "Generate SBOM flow". It is live: cmd/http/main.go routes
// POST v1/generateSBOM here, through ValidateGenerateSBOM and the same rejection and scan
// metrics as the other flows.
func (s *ScanService) GenerateSBOM(ctx context.Context) error {
	ctx, span := otel.Tracer("").Start(ctx, "ScanService.GenerateSBOM")
	defer span.End()

	ctx = addTimestamp(ctx)

	// retrieve workload from context
	workload, ok := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	if !ok {
		return domain.ErrCastingWorkload
	}
	domain.UpdateScanPhase(ctx, "sbom_generation")

	sbom, storeErr, err := s.getOrCreateSBOM(ctx, workload)
	if err != nil {
		return err
	}

	// do not treat a timed out or too-large SBOM as a successful scan — mirrors the same
	// check in ScanCP/ScanCVE/ScanRegistry, which this flow had lost track of (see #540).
	// Ahead of storeErr so the size verdict stays the reported reason, as it did when the
	// store lived below this check.
	if sbom.Status == helpersv1.Incomplete || sbom.Status == helpersv1.TooLarge {
		reason := classifySBOMStatusWithAnnotation(sbom.Status, sbom.Annotations)
		_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, reason, nil)
		return &domain.ScanError{Reason: reason, Err: domain.ErrIncompleteSBOM}
	}

	// getOrCreateSBOM already stored what it created, so there is nothing to write here.
	// Storing is the whole point of this endpoint though, so unlike the scan flows, which
	// carry on with an SBOM they could not persist, a failure there is reported as one.
	if storeErr != nil {
		_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureBackendPost,
			scanfailure.ReasonSBOMStorageFailed, storeErr)
		return &domain.ScanError{Reason: scanfailure.ReasonSBOMStorageFailed, Err: storeErr}
	}

	return nil
}

// Ready proxies the cveScanner's readiness
func (s *ScanService) Ready(ctx context.Context) bool {
	return s.cveScanner.Ready(ctx)
}

// ScanCP implements the "Scanning for CVEs" flow triggered by ContainerProfiles relevancy data.
func (s *ScanService) ScanCP(mainCtx context.Context) error {
	mainCtx, span := otel.Tracer("").Start(mainCtx, "ScanService.ScanCP")
	defer span.End()

	mainCtx = addTimestamp(mainCtx)

	// retrieve workload from context
	workload, ok := mainCtx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	if !ok {
		return domain.ErrCastingWorkload
	}
	name, _ := workload.Args[domain.ArgsName].(string)
	namespace, _ := workload.Args[domain.ArgsNamespace].(string)
	logger.L().Info("scan started",
		helpers.String("name", name),
		helpers.String("namespace", namespace),
		helpers.String("jobID", workload.JobID))
	domain.UpdateScanPhase(mainCtx, "relevancy_lookup")

	scans, err := s.relevancyProvider.GetContainerRelevancyScans(mainCtx, namespace, name, s.partialRelevancy)
	if err != nil {
		return fmt.Errorf("getting container relevancy scans: %w", err)
	}

	// failed counts containers that did not produce a scan result; lastFailure is the most
	// recent one's classified error. If any container fails, ScanCP must not report success
	// (see #816): a container-level failure is a real scan failure, not the informational
	// "come back once the profile is complete" signal domain.ErrPartialContainerProfile
	// carries from the relevancy lookup above, so it is surfaced the same way GenerateSBOM,
	// ScanCVE and ScanRegistry surface theirs — as a returned *domain.ScanError.
	var failed int
	var lastFailure error
	var persistenceErr error

	for _, scan := range scans {
		if scan.HostNodeName != "" {
			if err := s.scanHostCP(mainCtx, workload, scan); err != nil {
				return err
			}
			continue
		}
		imageTagNormalized := tools.NormalizeReference(scan.ImageTag)
		slug, err := names.ImageInfoToSlug(imageTagNormalized, scan.ImageID)
		if err != nil {
			logger.L().Ctx(mainCtx).Error("getting image slug, skipping scan", helpers.Error(err),
				helpers.String("imageTag", scan.ImageTag),
				helpers.String("imageID", scan.ImageID))
			failed++
			lastFailure = &domain.ScanError{Reason: scanfailure.ReasonUnexpected, Err: fmt.Errorf("getting image slug: %w", err)}
			continue // we need the slug
		}

		instanceIDSlug, _ := scan.InstanceID.GetSlug(false)

		// create a workload inside a new context
		subWorkload := domain.ScanCommand{
			CredentialsList:    workload.CredentialsList,
			ImageHash:          v1.NormalizeImageID(scan.ImageID, scan.ImageTag),
			Wlid:               scan.Wlid,
			ImageSlug:          slug,
			ImageTag:           scan.ImageTag,
			ImageTagNormalized: imageTagNormalized,
			JobID:              uuid.NewString(),
			ContainerName:      scan.ContainerName,
			InstanceID:         instanceIDSlug,
			ParentJobID:        workload.ParentJobID,
			Args:               workload.Args,
			Session:            workload.Session,
		}
		ctx := enrichContext(mainCtx, subWorkload, s.Version())

		// captured once so the marker check, the cache lookup and rememberOversizedCVE all use
		// the DB version this pass actually matched against
		dbVersion := s.cveScanner.DBVersion(ctx)

		// storage rejected this image's manifest as too large on an earlier pass; rescanning
		// cannot change the size, so report the same classified failure without repeating the
		// match and upload. Mirrors the GetCVE guard below: external VEX feeds can change a
		// manifest between scans, so the marker does not apply while they are configured.
		if s.storage && !s.hasExternalVEXSources() {
			if _, remembered := s.oversizedCVE.Get(s.oversizedCVEKey(slug, dbVersion)); remembered {
				logger.L().Ctx(ctx).Warning("skipping scan of an image whose CVE manifest exceeds the storage request limit",
					helpers.String("imageSlug", slug))
				_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureCVE, ReasonResultTooLarge, nil)
				failed++
				lastFailure = &domain.ScanError{Reason: ReasonResultTooLarge, Err: fmt.Errorf("CVE manifest for %q exceeds the storage request limit", slug)}
				continue
			}
		}

		// check if CVE manifest is already available
		cve := domain.CVEManifest{}
		if s.storage && !s.hasExternalVEXSources() {
			cve, err = s.cveRepository.GetCVE(ctx, slug, s.sbomCreator.Version(), s.cveCacheVersion(), dbVersion)
			if err != nil {
				logger.L().Ctx(ctx).Warning("getting CVE", helpers.Error(err),
					helpers.String("imageSlug", slug))
				// no continue, we move on
			}
		}
		sbom := domain.SBOM{}

		// check if we need SBOM
		if cve.Content == nil || s.storage {
			domain.UpdateScanPhase(mainCtx, "sbom_generation")
			var sbomErr error
			sbom, _, sbomErr = s.getOrCreateSBOM(ctx, subWorkload)
			if sbomErr != nil {
				logger.L().Ctx(ctx).Error("creating SBOM, skipping scan", helpers.Error(sbomErr),
					helpers.String("imageSlug", slug))
				failed++
				reason := classifySBOMError(sbomErr)
				var scanErr *domain.ScanError
				if errors.As(sbomErr, &scanErr) {
					reason = scanErr.Reason
				}
				lastFailure = &domain.ScanError{Reason: reason, Err: fmt.Errorf("creating SBOM: %w", sbomErr)}
				continue // we need the SBOM
			}
			if !s.sbomGeneration && sbom.Content == nil {
				logger.L().Ctx(ctx).Error("missing SBOM, skipping scan",
					helpers.String("imageSlug", slug))
				failed++
				lastFailure = &domain.ScanError{Reason: scanfailure.ReasonUnexpected, Err: domain.ErrMissingSBOM}
				continue // we need the SBOM
			}

			// check SBOM status
			if sbom.Status == helpersv1.Incomplete || sbom.Status == helpersv1.TooLarge {
				logger.L().Ctx(ctx).Warning("incomplete or too large SBOM, skipping scan",
					helpers.String("imageSlug", slug))
				reason := classifySBOMStatusWithAnnotation(sbom.Status, sbom.Annotations)
				_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, reason, nil)
				failed++
				lastFailure = &domain.ScanError{Reason: reason, Err: domain.ErrIncompleteSBOM}
				continue // do not process this SBOM
			}
		}

		vexBatch := s.ingestExternalVEX(ctx)
		var vexDocuments []vexbatch.Document
		if vexBatch != nil {
			vexDocuments = vexBatch.Documents
		}
		cleanupVEX := func() {
			if vexBatch != nil {
				vexBatch.Cleanup()
			}
		}

		// generate SBOM' from SBOM and relevant files
		sbomp := domain.SBOM{}
		var sbompErr error
		if s.storage {
			sbomp, sbompErr = filterSBOM(sbom, scan.InstanceID, scan.Wlid, scan.RelevantFiles, scan.Labels, scan.Completion)
		}

		var resultErr error
		var filteredCve domain.CVEManifest
		var exceptions exceptionSnapshot
		var preserveRelevancy bool
		cvep := domain.CVEManifest{}
		var cvepErr error
		var vexOutcome, cvepVEXOutcome string
		// if CVE manifest is not available, create it
		if cve.Content == nil {
			domain.UpdateScanPhase(mainCtx, "cve_matching")
			// scan for CVE
			cve, vexOutcome, err = s.scanSBOMWithVEX(ctx, sbom, vexDocuments)
			if vexOutcome == metrics.ExternalVEXScanApplied && sbomp.Content != nil {
				// A finding missing from CVE' is published as not loaded, so external VEX has to
				// apply to both results or to neither, which must be known before CVE is stored.
				cvep, cvepVEXOutcome, cvepErr = s.scanSBOMWithVEX(ctx, sbomp, vexDocuments)
				metrics.RecordExternalVEXScan(ctx, cvepVEXOutcome)
				if cvepErr == nil && cvepVEXOutcome != metrics.ExternalVEXScanApplied {
					vexOutcome = cvepVEXOutcome
					cve, err = s.cveScanner.ScanSBOM(ctx, sbom)
				}
			}
			if vexOutcome != "" {
				metrics.RecordExternalVEXScan(ctx, vexOutcome)
			}
			if err != nil {
				logger.L().Ctx(ctx).Error("scanning SBOM, skipping scan", helpers.Error(err),
					helpers.String("imageSlug", slug))
				_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureCVE,
					scanfailure.ReasonCVEMatchingFailed, err)
				failed++
				lastFailure = &domain.ScanError{Reason: scanfailure.ReasonCVEMatchingFailed, Err: fmt.Errorf("scanning SBOM: %w", err)}
				cleanupVEX()
				continue // we need the CVE
			}

			// apply security exceptions for storage (copy — original stays intact for SubmitCVE)
			// Use one exception snapshot for the image and its runtime subset.
			// Two lookups can disagree even within a single workload scan.
			if cve.Content != nil {
				exceptions = s.lookupExceptions(ctx)
			}
			filteredCve = s.filterManifest(ctx, cve, exceptions.policies)

			if s.storage {
				filteredCve.CreateOnly = !exceptions.complete
				// A workload has one summary for both manifests. Publish it
				// only after the relevant result is ready, so a create-only
				// write cannot collide with our own partial summary.
				filteredCve.CVEScannerVersion = s.cveCacheVersion()
				resultErr = s.storeCVEManifest(ctx, filteredCve, false)
			}
		} else {
			// Publish VEX after computing the relevancy result below.
			cve, filteredCve, exceptions, preserveRelevancy, resultErr = s.reconcileCachedCVE(ctx, cve, slug, false)
		}
		persistenceErr = errors.Join(persistenceErr, resultErr)
		s.rememberOversizedCVE(slug, dbVersion, resultErr)

		// Publish one combined summary on success. If relevancy fails, keep
		// the full image result discoverable without losing valid runtime data.
		publishImageFallback := func() {
			if resultErr == nil {
				persistenceErr = errors.Join(persistenceErr, s.refreshCachedCVESummary(ctx, filteredCve, preserveRelevancy, exceptions))
			}
		}

		if s.storage {
			if sbompErr != nil {
				publishImageFallback()
				logger.L().Ctx(ctx).Error("filtering SBOM, skipping scan", helpers.Error(sbompErr),
					helpers.String("instanceID", scan.InstanceID.GetStringFormatted()))
				failed++
				lastFailure = &domain.ScanError{Reason: scanfailure.ReasonUnexpected, Err: fmt.Errorf("filtering SBOM: %w", sbompErr)}
				cleanupVEX()
				continue // we need the SBOM'
			}
			if s.storeFilteredSbom {
				err = s.sbomRepository.StoreSBOM(ctx, sbomp, true)
				if err != nil {
					logger.L().Ctx(ctx).Warning("storing filtered SBOM", helpers.Error(err),
						helpers.String("instanceID", scan.InstanceID.GetStringFormatted()))
					// no continue, storing the SBOM' is not critical
				}
			}
		}

		// with SBOM' we can scan for CVE'
		if sbomp.Content != nil {
			// scan for CVE' unless it was scanned along with CVE above; if it was not, CVE is without
			// external VEX, and so must CVE' be
			if cvepVEXOutcome == "" {
				cvep, cvepErr = s.cveScanner.ScanSBOM(ctx, sbomp)
				if vexOutcome != "" {
					metrics.RecordExternalVEXScan(ctx, vexOutcome)
				}
			}
			if cvepErr != nil {
				publishImageFallback()
				logger.L().Ctx(ctx).Error("scanning filtered SBOM, skipping scan", helpers.Error(cvepErr),
					helpers.String("instanceID", scan.InstanceID.GetStringFormatted()))
				failed++
				lastFailure = &domain.ScanError{Reason: scanfailure.ReasonCVEMatchingFailed, Err: fmt.Errorf("scanning filtered SBOM: %w", cvepErr)}
				cleanupVEX()
				continue // we need the CVE'
			}

			// apply security exceptions for storage (copy — original stays intact for SubmitCVE)
			filteredCvep := s.filterManifest(ctx, cvep, exceptions.policies)

			if s.storage && resultErr == nil {
				filteredCvep.Wlid = scan.Wlid
				filteredCvep.CreateOnly = !exceptions.complete || filteredCvep.Content == nil
				filteredCvep.CVEScannerVersion = s.cveCacheVersion()
				if err := s.storeCVEManifest(ctx, filteredCvep, true); err != nil {
					publishImageFallback()
					resultErr = err
				} else {
					resultErr = s.storeCVESummary(ctx, filteredCve, filteredCvep, true)
				}
				persistenceErr = errors.Join(persistenceErr, resultErr)
				// no rememberOversizedCVE here: this manifest is the per-instance filtered one,
				// so a 413 says nothing about the image-wide full manifest. Marking the image
				// would skip every other workload of the same image, whose filtered manifests
				// can still fit. Only the full-manifest store above sets the marker.
				if resultErr == nil && !filteredCvep.CreateOnly {
					s.storeVEX(ctx, filteredCve, filteredCvep, true, slug)
				}
			}
		}
		// submit CVE manifest to platform
		domain.UpdateScanPhase(mainCtx, "result_upload")
		err = s.platform.SubmitCVE(ctx, cve, cvep)
		if err != nil {
			// The upload is the point of the pass: if it did not land, the marker set from
			// the storage rejection above would suppress the retry for as long as the key
			// lives, so drop it and let the next pass rescan and upload again. The storage
			// rejection simply repeats, which costs the same as it did before the marker.
			s.oversizedCVE.Delete(s.oversizedCVEKey(slug, dbVersion))
			logger.L().Ctx(ctx).Warning("submitting CVEs", helpers.Error(err),
				helpers.String("instanceID", scan.InstanceID.GetStringFormatted()))
			_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureBackendPost,
				scanfailure.ReasonResultUploadFailed, err)
			failed++
			lastFailure = &domain.ScanError{Reason: scanfailure.ReasonResultUploadFailed, Err: fmt.Errorf("submitting CVEs: %w", err)}
			cleanupVEX()
			continue // we need to submit the CVE
		}
		cleanupVEX()
	}

	if failed > 0 || persistenceErr != nil {
		return errors.Join(resultStorageError(persistenceErr), lastFailure)
	}
	logger.L().Info("scan complete",
		helpers.String("name", name),
		helpers.String("namespace", namespace),
		helpers.String("jobID", workload.JobID))
	return nil
}

// ScanCVE implements the "Scanning for CVEs flow"
func (s *ScanService) ScanCVE(ctx context.Context) error {
	ctx, span := otel.Tracer("").Start(ctx, "ScanService.ScanCVE")
	defer span.End()

	ctx = addTimestamp(ctx)

	// retrieve workload from context
	workload, ok := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	if !ok {
		return domain.ErrCastingWorkload
	}
	logger.L().Info("scan started",
		helpers.String("imageSlug", workload.ImageSlug),
		helpers.String("jobID", workload.JobID))
	domain.UpdateScanPhase(ctx, "cve_lookup")

	// check if CVE manifest is already available
	var err error
	cve := domain.CVEManifest{}
	if s.storage && !s.hasExternalVEXSources() {
		cve, err = s.cveRepository.GetCVE(ctx, workload.ImageSlug, s.sbomCreator.Version(), s.cveCacheVersion(), s.cveScanner.DBVersion(ctx))
		if err != nil {
			logger.L().Ctx(ctx).Warning("getting CVE", helpers.Error(err),
				helpers.String("imageSlug", workload.ImageSlug))
		}
	}

	sbom := domain.SBOM{}
	// check if we need SBOM
	if cve.Content == nil {
		domain.UpdateScanPhase(ctx, "sbom_generation")
		var sbomErr error
		sbom, _, sbomErr = s.getOrCreateSBOM(ctx, workload)
		if sbomErr != nil {
			var scanErr *domain.ScanError
			if errors.As(sbomErr, &scanErr) {
				return &domain.ScanError{Reason: scanErr.Reason, Err: fmt.Errorf("creating SBOM: %w", scanErr.Err)}
			}
			reason := classifySBOMError(sbomErr)
			return &domain.ScanError{Reason: reason, Err: fmt.Errorf("creating SBOM: %w", sbomErr)}
		}
		if !s.sbomGeneration && sbom.Content == nil {
			logger.L().Ctx(ctx).Warning("missing SBOM",
				helpers.String("imageSlug", workload.ImageSlug))
			return &domain.ScanError{Reason: scanfailure.ReasonUnexpected, Err: domain.ErrMissingSBOM}
		}

		// do not process timed out SBOM
		if sbom.Status == helpersv1.Incomplete || sbom.Status == helpersv1.TooLarge {
			reason := classifySBOMStatusWithAnnotation(sbom.Status, sbom.Annotations)
			_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, reason, nil)
			return &domain.ScanError{Reason: reason, Err: domain.ErrIncompleteSBOM}
		}
	}

	var persistenceErr error
	// if CVE manifest is not available, create it
	if cve.Content == nil {
		domain.UpdateScanPhase(ctx, "cve_matching")
		// scan for CVE
		cve, err = s.scanSBOM(ctx, sbom)
		if err != nil {
			_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureCVE,
				scanfailure.ReasonCVEMatchingFailed, err)
			return &domain.ScanError{Reason: scanfailure.ReasonCVEMatchingFailed, Err: fmt.Errorf("scanning SBOM: %w", err)}
		}

		persistenceErr = s.storeFilteredCVE(ctx, cve, workload.ImageSlug)
	} else {
		cve, _, _, _, persistenceErr = s.reconcileCachedCVE(ctx, cve, workload.ImageSlug, true)
	}

	// submit CVE manifest to platform, only if we have a wlid
	if workload.Wlid != "" {
		domain.UpdateScanPhase(ctx, "result_upload")
		err = s.platform.SubmitCVE(ctx, cve, domain.CVEManifest{})
		if err != nil {
			_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureBackendPost,
				scanfailure.ReasonResultUploadFailed, err)
			return errors.Join(resultStorageError(persistenceErr), &domain.ScanError{Reason: scanfailure.ReasonResultUploadFailed, Err: fmt.Errorf("submitting CVEs: %w", err)})
		}
	}

	if persistenceErr != nil {
		return resultStorageError(persistenceErr)
	}
	logger.L().Info("scan complete",
		helpers.String("imageSlug", workload.ImageSlug),
		helpers.String("instanceID", workload.InstanceID),
		helpers.String("jobID", workload.JobID))
	return nil
}

// ScanRegistry implements the "Scanning for CVEs" flow triggered by a manual/registry scan request.
func (s *ScanService) ScanRegistry(ctx context.Context) error {
	ctx, span := otel.Tracer("").Start(ctx, "ScanService.ScanRegistry")
	defer span.End()

	ctx = addTimestamp(ctx)

	// retrieve workload from context
	workload, ok := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
	if !ok {
		return domain.ErrCastingWorkload
	}
	logger.L().Info("registry scan started",
		helpers.String("imageSlug", workload.ImageSlug),
		helpers.String("jobID", workload.JobID))
	domain.UpdateScanPhase(ctx, "scan_started")

	// report to platform
	err := s.platform.SendStatus(ctx, domain.Started)
	if err != nil {
		logger.L().Ctx(ctx).Warning("telemetry error", helpers.Error(err),
			helpers.String("imageSlug", workload.ImageSlug))
	}

	// check if CVE manifest is already available
	cve := domain.CVEManifest{}
	if s.storage && !s.hasExternalVEXSources() {
		domain.UpdateScanPhase(ctx, "cve_lookup")
		cve, err = s.cveRepository.GetCVE(ctx, workload.ImageSlug, s.sbomCreator.Version(), s.cveCacheVersion(), s.cveScanner.DBVersion(ctx))
		if err != nil {
			logger.L().Ctx(ctx).Warning("getting CVE", helpers.Error(err),
				helpers.String("imageSlug", workload.ImageSlug))
		}
	}

	var persistenceErr error
	sbom := domain.SBOM{}
	if cve.Content == nil {
		domain.UpdateScanPhase(ctx, "sbom_generation")
		var sbomErr error
		sbom, _, sbomErr = s.getOrCreateSBOM(ctx, workload)
		if sbomErr != nil {
			repErr := s.platform.ReportError(ctx, sbomErr)
			if repErr != nil {
				logger.L().Ctx(ctx).Warning("telemetry error", helpers.Error(repErr),
					helpers.String("imageSlug", workload.ImageSlug))
			}
			var scanErr *domain.ScanError
			if errors.As(sbomErr, &scanErr) {
				return scanErr
			}
			reason := classifySBOMError(sbomErr)
			return &domain.ScanError{Reason: reason, Err: sbomErr}
		}

		// Without generation or stored inventory, getOrCreateSBOM returns a zero SBOM and nil error, so
		// nothing about err says the SBOM is missing and only Content does. ScanCVE and
		// ScanCP each stop here for the same reason: the CVE scanner dereferences
		// sbom.Content, so handing it a zero SBOM is a nil dereference, on a worker-pool
		// goroutine that does not recover. See #846.
		if !s.sbomGeneration && sbom.Content == nil {
			logger.L().Ctx(ctx).Warning("missing SBOM",
				helpers.String("imageSlug", workload.ImageSlug))
			return &domain.ScanError{Reason: scanfailure.ReasonUnexpected, Err: domain.ErrMissingSBOM}
		}

		// do not process timed out SBOM
		if sbom.Status == helpersv1.Incomplete || sbom.Status == helpersv1.TooLarge {
			reason := classifySBOMStatusWithAnnotation(sbom.Status, sbom.Annotations)
			_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, reason, nil)
			return &domain.ScanError{Reason: reason, Err: domain.ErrIncompleteSBOM}
		}

		// scan for CVE
		domain.UpdateScanPhase(ctx, "cve_matching")
		cve, err = s.scanSBOM(ctx, sbom)
		if err != nil {
			repErr := s.platform.ReportError(ctx, err)
			if repErr != nil {
				logger.L().Ctx(ctx).Warning("telemetry error", helpers.Error(repErr),
					helpers.String("imageSlug", workload.ImageSlug))
			}
			_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureCVE,
				scanfailure.ReasonCVEMatchingFailed, err)
			return &domain.ScanError{Reason: scanfailure.ReasonCVEMatchingFailed, Err: err}
		}

		persistenceErr = s.storeFilteredCVE(ctx, cve, workload.ImageSlug)
	} else {
		cve, _, _, _, persistenceErr = s.reconcileCachedCVE(ctx, cve, workload.ImageSlug, true)
	}

	// report scan success to platform
	domain.UpdateScanPhase(ctx, "result_upload")
	if persistenceErr == nil {
		if err = s.platform.SendStatus(ctx, domain.Success); err != nil {
			logger.L().Ctx(ctx).Warning("telemetry error", helpers.Error(err),
				helpers.String("imageSlug", workload.ImageSlug))
		}
	}
	// submit CVE manifest to platform
	err = s.platform.SubmitCVE(ctx, cve, domain.CVEManifest{})
	if err != nil {
		_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureBackendPost,
			scanfailure.ReasonResultUploadFailed, err)
		return errors.Join(resultStorageError(persistenceErr), &domain.ScanError{Reason: scanfailure.ReasonResultUploadFailed, Err: err})
	}
	if persistenceErr != nil {
		return resultStorageError(persistenceErr)
	}
	// report submit success to platform
	err = s.platform.SendStatus(ctx, domain.Done)
	if err != nil {
		logger.L().Ctx(ctx).Warning("telemetry error", helpers.Error(err),
			helpers.String("imageID", workload.ImageSlug))
	}

	logger.L().Info("registry scan complete",
		helpers.String("imageSlug", workload.ImageSlug),
		helpers.String("jobID", workload.JobID))
	return nil
}

// storeFilteredCVE applies the current exception set to cve and stores what comes out: the
// filtered manifest, its summary, and, when that exception set was complete, the VEX document
// built from it. ScanCVE and ScanRegistry both do exactly this once matching is done. ScanCP
// has its own variant, which carries the relevancy manifest alongside the full one.
//
// The exceptions are applied whether or not storage is on, since that call is also what
// reports the degraded, expired and active exception counts for the scan.
//
// Required writes return errors to the scan; cloud upload is attempted independently.
func (s *ScanService) storeFilteredCVE(ctx context.Context, cve domain.CVEManifest, imageSlug string) error {
	filteredCve, exceptionsComplete := s.applyExceptionsToManifest(ctx, cve)
	if !s.storage {
		return nil
	}
	// A cache miss can mean a version change. The previous report may
	// contain active suppressions that a partial lookup did not return.
	filteredCve.CreateOnly = !exceptionsComplete
	filteredCve.CVEScannerVersion = s.cveCacheVersion()
	if err := s.storeCVEManifest(ctx, filteredCve, false); err != nil {
		return err
	}
	if err := s.storeCVESummary(ctx, filteredCve, domain.CVEManifest{}, false); err != nil {
		return err
	}
	if exceptionsComplete {
		s.storeVEX(ctx, filteredCve, filteredCve, false, imageSlug)
	}
	return nil
}

// Publish a summary only after its referenced manifests are saved.
func (s *ScanService) storeCVESummary(ctx context.Context, cve, cvep domain.CVEManifest, withRelevancy bool) error {
	if err := s.cveRepository.StoreCVESummary(ctx, cve, cvep, withRelevancy); err != nil {
		return fmt.Errorf("storing CVE summary for %q: %w", cve.Name, err)
	}
	return nil
}

// A cache hit can refer to a new image manifest whose summary was
// protected on a previous pass. Keep that distinction across retries.
const incompleteExceptions = "kubescape.io/incomplete-exceptions"

func markExceptionLookup(cve domain.CVEManifest, incomplete bool) domain.CVEManifest {
	// Storage merges annotations. A fresh complete scan must explicitly
	// replace a previous partial marker even if the new payload lacks it.
	annotations := make(map[string]string, len(cve.Annotations)+1)
	maps.Copy(annotations, cve.Annotations)
	annotations[incompleteExceptions] = strconv.FormatBool(incomplete)
	cve.Annotations = annotations
	return cve
}

func (s *ScanService) storeCVEManifest(ctx context.Context, manifest domain.CVEManifest, withRelevancy bool) error {
	domain.UpdateScanPhase(ctx, "result_storage")
	manifest = markExceptionLookup(manifest, manifest.CreateOnly)
	if err := s.cveRepository.StoreCVE(ctx, manifest, withRelevancy); err != nil {
		err = fmt.Errorf("storing CVE %q: %w", manifest.Name, err)
		if !withRelevancy {
			return &manifestStoreError{err: err}
		}
		return err
	}
	return nil
}

func resultStorageError(err error) error {
	if err == nil {
		return nil
	}
	reason := ReasonResultStorageFailed
	if isResultTooLargeError(err) {
		reason = ReasonResultTooLarge
	}
	return &domain.ScanError{Reason: reason, Err: err}
}

// storeVEX writes the VEX document for a scanned image when VEX generation is enabled,
// and is a no-op otherwise. Every CVE-scan flow stores VEX the same way, so they share
// this rather than each carrying its own copy: the reason ScanCVE ended up with none at
// all was that the call had to be ported to each flow by hand.
//
// A failure is logged rather than returned. The CVE manifest is already stored at every
// call site, so the scan result stands without the VEX document.
func (s *ScanService) storeVEX(ctx context.Context, cve, cvep domain.CVEManifest, withRelevancy bool, imageSlug string) {
	if !s.vexGeneration {
		return
	}
	if err := s.cveRepository.StoreVEX(ctx, cve, cvep, withRelevancy); err != nil {
		logger.L().Ctx(ctx).Warning("storing VEX", helpers.Error(err),
			helpers.String("imageSlug", imageSlug))
	}
}

// reconcileCachedCVE re-evaluates a CVE manifest retrieved from the cache (cve.Content
// non-nil) against the CURRENT SecurityException set, since it was filtered against
// whatever set was active when it was originally stored: a deleted exception or an
// ExpiredOnFix transition since then must still un-suppress findings on a cache hit,
// the same as it would on a fresh scan.
//
// ScanCP, ScanCVE, and ScanRegistry each used to carry their own copy of this
// sequence, and that duplication is exactly why the same class of bug (#469, #501,
// #557) kept resurfacing in one flow after being fixed in another — see #638.
//
// Returns the input cve with suppressed matches restored (so SubmitCVE/StoreVEX
// receive the same unfiltered data a cache miss would produce, matching every
// caller's existing use of the mutated cve.Content after this call), the freshly
// storage-safe filtered copy, the exception snapshot, and whether the stored
// runtime result can be reused. Compute that decision on the version we actually
// reconciled, which may be newer than the first cache read after a conflict.
// A partial exception fetch cannot remove suppressions from that filtered copy.
//
// Persist changed suppressions and confirmation of a partial lookup when
// storage is enabled, subject to the removal-safety rule below.
// Image-only scans refresh the summary even if another workload already
// populated the image cache. ScanCP publishes the summary and VEX itself
// once the relevancy result is known.
func (s *ScanService) reconcileCachedCVE(ctx context.Context, cve domain.CVEManifest, imageSlug string, publishImageResult bool) (restoredCve, filteredCve domain.CVEManifest, exceptions exceptionSnapshot, preserveRelevancy bool, err error) {
	restoredCve, filteredCve, exceptions, preserveRelevancy, err = s.reconcileCachedCVEOnce(ctx, cve, imageSlug, publishImageResult)
	if !apierrors.IsConflict(err) || cve.CachedResourceVersion == "" {
		return restoredCve, filteredCve, exceptions, preserveRelevancy, err
	}
	// Re-evaluate once if a concurrent scan replaced the cached report.
	// A version miss or a second conflict must go through a later scan.
	latest, readErr := s.cveRepository.GetCVE(ctx, cve.Name, cve.SBOMCreatorVersion, cve.CVEScannerVersion, cve.CVEDBVersion)
	if readErr != nil || latest.Content == nil || latest.CachedResourceVersion == cve.CachedResourceVersion {
		return restoredCve, filteredCve, exceptions, preserveRelevancy, errors.Join(err, readErr)
	}
	return s.reconcileCachedCVEOnce(ctx, latest, imageSlug, publishImageResult)
}

func (s *ScanService) reconcileCachedCVEOnce(ctx context.Context, cve domain.CVEManifest, imageSlug string, publishImageResult bool) (restoredCve, filteredCve domain.CVEManifest, exceptions exceptionSnapshot, preserveRelevancy bool, err error) {
	cachedCve := cve
	prevIgnored := v1.IgnoredMatchKeys(cve.Content)
	cve.Content = v1.RestoreSuppressedMatches(cve.Content)
	exceptions = s.lookupExceptions(ctx)
	filteredCve = s.filterManifest(ctx, cve, exceptions.policies)

	if s.storage {
		curIgnored := v1.IgnoredMatchKeys(filteredCve.Content)
		preserveRelevancy = maps.Equal(prevIgnored, curIgnored)
		previouslyIncomplete := cachedCve.Annotations[incompleteExceptions] == "true"
		// A successful retry may confirm the very same suppressions as the
		// partial lookup. Persist that confirmation even when the set is unchanged.
		confirmed := exceptions.complete && previouslyIncomplete
		if !preserveRelevancy || confirmed {
			// Persist additions freely, but never persist removals when the
			// exception set is incomplete: a transient SecurityException CRD
			// list failure must not look like a deletion and wipe suppression
			// from the stored manifest.
			hasRemovals := false
			for k := range prevIgnored {
				if _, ok := curIgnored[k]; !ok {
					hasRemovals = true
					break
				}
			}
			if exceptions.complete || !hasRemovals {
				if err := s.cveRepository.StoreCVE(ctx, markExceptionLookup(filteredCve, !exceptions.complete), false); err != nil {
					// not tagged as manifestStoreError: the image's manifest is already stored,
					// only stale. Marking it would skip the image on every later pass and a
					// removed exception would never reach the stored manifest.
					return cve, filteredCve, exceptions, false, fmt.Errorf("storing cached CVE %q: %w", cve.Name, err)
				}
				// The stored manifest just changed, so the VEX document describing it is
				// now stale. Republish it, but only from a known-complete exception set,
				// the same rule the cache-miss path follows.
				//
				// The manifest is persisted on the looser `exceptions.complete ||
				// !hasRemovals` condition because a partial set can only under-suppress,
				// never wrongly un-suppress, so additions are safe to keep. A VEX document
				// is a published assertion about which CVEs are suppressed, and one built
				// from a partial set understates that. Leaving the previous document in
				// place, written when the set was complete, beats replacing it with a
				// weaker claim, so the two can briefly disagree until a complete scan.
				if publishImageResult && exceptions.complete {
					s.storeVEX(ctx, filteredCve, filteredCve, false, imageSlug)
				}
			} else {
				// Summaries must describe the suppressions we retained in storage,
				// including ScanCP's later summary with freshly computed relevancy.
				filteredCve = cachedCve
				preserveRelevancy = true
			}
		}
		// A previous pass may have saved this image but protected an
		// existing summary. A cache hit must keep that protection on retry.
		// Only a refresh from unchanged, previously complete suppressions can
		// repair references without publishing a partially filtered result.
		refreshFromCache := publishImageResult && preserveRelevancy && !previouslyIncomplete
		if !exceptions.complete && refreshFromCache {
			filteredCve = cachedCve
		}
		filteredCve.CreateOnly = !exceptions.complete && !refreshFromCache
		if publishImageResult {
			err = s.refreshCachedCVESummary(ctx, filteredCve, preserveRelevancy, exceptions)
		}
	}

	return cve, filteredCve, exceptions, preserveRelevancy, err
}

// refreshCachedCVESummary updates the workload's reference and counts without
// discarding valid runtime findings from an earlier scan of the same image.
func (s *ScanService) refreshCachedCVESummary(ctx context.Context, cve domain.CVEManifest, preserveRelevancy bool, exceptions exceptionSnapshot) error {
	var cvep domain.CVEManifest
	if preserveRelevancy {
		summary, err := s.cveRepository.GetCVESummary(ctx)
		if err != nil {
			return fmt.Errorf("getting cached CVE summary: %w", err)
		}
		workload, _ := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
		if summary != nil && summary.Spec.Vulnerabilities.ImageVulnerabilitiesObj.Name == cve.Name && isSummaryOf(summary, workload) {
			if name := summary.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj.Name; name != "" {
				// GetCVE checks scanner/database versions and uses the configured
				// storage namespace, repairing legacy workload-namespace references.
				cvep, err = s.cveRepository.GetCVE(ctx, name, cve.SBOMCreatorVersion, cve.CVEScannerVersion, cve.CVEDBVersion)
				if err != nil {
					return fmt.Errorf("getting cached relevancy CVE %q: %w", name, err)
				}
			}
		}
	}
	// Another workload may already have refreshed the shared image. Apply
	// the same complete snapshot to this workload's runtime report and save
	// any changes before publishing counts that reference it. On a degraded
	// lookup, count only the matches actually stored.
	if cvep.Content != nil && exceptions.complete {
		previous := cvep.Content.IgnoredMatches
		cvep.Content = v1.RestoreSuppressedMatches(cvep.Content)
		cvep = s.filterManifest(ctx, cvep, exceptions.policies)
		if cvep.Annotations[incompleteExceptions] == "true" || !reflect.DeepEqual(previous, cvep.Content.IgnoredMatches) {
			if err := s.storeCVEManifest(ctx, cvep, true); err != nil {
				return fmt.Errorf("refreshing cached relevancy: %w", err)
			}
		}
	}
	if err := s.cveRepository.StoreCVESummary(ctx, cve, cvep, cvep.Content != nil); err != nil {
		return fmt.Errorf("storing cached CVE summary for %q: %w", cve.Name, err)
	}
	return nil
}

// isSummaryOf reports whether the summary was stored for this workload and container. The name it
// was found by does not tell: pod "a-b" with container "c" and pod "a" with container "b-c" share
// one. StoreCVESummary always writes both annotations, so a summary without them does not count.
func isSummaryOf(summary *v1beta1.VulnerabilityManifestSummary, workload domain.ScanCommand) bool {
	stored := summary.Annotations[helpersv1.WlidMetadataKey]
	return strings.EqualFold(wlidpkg.GetKindFromWlid(stored), wlidpkg.GetKindFromWlid(workload.Wlid)) &&
		strings.EqualFold(wlidpkg.GetNameFromWlid(stored), wlidpkg.GetNameFromWlid(workload.Wlid)) &&
		strings.EqualFold(summary.Annotations[helpersv1.ContainerNameMetadataKey], workload.ContainerName)
}

// applyExceptionsToManifest returns a filtered copy of the CVE manifest with
// SecurityException policies applied. The original manifest is not mutated,
// so callers can still use it for SubmitCVE (cloud reporting). The returned
// bool reports whether the current exception set is known complete. A hard
// fetch failure returns the manifest unfiltered with complete=false; a degraded
// fetch (ErrExceptionsDegraded) still applies the partial set but reports
// complete=false, so callers never persist "removals" computed from an
// incomplete set.
func (s *ScanService) applyExceptionsToManifest(ctx context.Context, cve domain.CVEManifest) (domain.CVEManifest, bool) {
	if cve.Content == nil {
		return cve, false
	}
	set := s.lookupExceptions(ctx)
	return s.filterManifest(ctx, cve, set.policies), set.complete
}

type exceptionSnapshot struct {
	policies domain.CVEExceptions
	complete bool
}

func (s *ScanService) lookupExceptions(ctx context.Context) exceptionSnapshot {
	exceptions, stats, err := s.platform.GetCVEExceptions(ctx)
	degraded := errors.Is(err, domain.ErrExceptionsDegraded)
	if degraded && s.metrics != nil {
		s.metrics.ExceptionsDegradedCounter.Add(ctx, 1)
	}
	s.recordExceptionsExpired(ctx, stats)
	if err != nil && !degraded {
		logger.L().Ctx(ctx).Warning("failed to get CVE exceptions for filtering", helpers.Error(err))
		return exceptionSnapshot{}
	}
	if s.metrics != nil {
		s.metrics.ExceptionsActiveGauge.Record(ctx, int64(len(exceptions)))
	}
	return exceptionSnapshot{policies: exceptions, complete: !degraded}
}

func (s *ScanService) filterManifest(ctx context.Context, cve domain.CVEManifest, exceptions domain.CVEExceptions) domain.CVEManifest {
	if cve.Content == nil || len(exceptions) == 0 {
		return cve
	}
	filtered := cve
	if cve.Labels != nil {
		filtered.Labels = maps.Clone(cve.Labels)
	}
	if cve.Annotations != nil {
		filtered.Annotations = maps.Clone(cve.Annotations)
	}
	docCopy := cve.Content.DeepCopy()
	matchedBySource := v1.ApplySecurityExceptions(docCopy, exceptions, s.eventRecorder)
	s.recordExceptionsMatched(ctx, matchedBySource)
	filtered.Content = docCopy
	return filtered
}

// recordExceptionsExpired reports, per SecurityException/ClusterSecurityException sourceKind,
// how many exceptions applyExceptionsToManifest's GetCVEExceptions call skipped this scan
// because their expiresAt had passed (see domain.ExceptionStats). No-op when metrics aren't
// configured or nothing expired this call.
func (s *ScanService) recordExceptionsExpired(ctx context.Context, stats domain.ExceptionStats) {
	if s.metrics == nil {
		return
	}
	for source, count := range stats.ExpiredBySource {
		if count == 0 {
			continue
		}
		s.metrics.ExceptionsExpiredCounter.Add(ctx, int64(count),
			metric.WithAttributes(attribute.String("sourceKind", metricSourceKind(source))))
	}
}

// recordExceptionsMatched reports, per SecurityException/ClusterSecurityException sourceKind,
// how many CVE matches ApplySecurityExceptions suppressed this scan. No-op when metrics
// aren't configured or nothing was suppressed this call.
func (s *ScanService) recordExceptionsMatched(ctx context.Context, matchedBySource map[string]int) {
	if s.metrics == nil {
		return
	}
	for source, count := range matchedBySource {
		if count == 0 {
			continue
		}
		s.metrics.ExceptionsMatchedCounter.Add(ctx, int64(count),
			metric.WithAttributes(attribute.String("sourceKind", metricSourceKind(source))))
	}
}

// metricSourceKind bounds externally supplied policy metadata at the metric boundary.
// Source attributes remain available to the local audit path but cannot become
// unrestricted OTLP/Prometheus label values.
func metricSourceKind(source string) string {
	switch source {
	case "SecurityException", "ClusterSecurityException":
		return source
	default:
		return "unknown"
	}
}

// addTimestamp attaches the current timestamp to the context.
func addTimestamp(ctx context.Context) context.Context {
	return context.WithValue(ctx, domain.TimestampKey{}, time.Now().Unix())
}

// enrichContext populates the context with scan command metadata and tracing attributes.
func enrichContext(ctx context.Context, workload domain.ScanCommand, scannerVersion string) context.Context {
	// generate unique scanID and add to context

	scanID := generateScanID(workload, scannerVersion)
	ctx = context.WithValue(ctx, domain.ScanIDKey{}, scanID)
	// add workload to context
	ctx = context.WithValue(ctx, domain.WorkloadKey{}, workload)
	return ctx
}

// generateScanID computes a unique hash ID for a scan execution.
func generateScanID(workload domain.ScanCommand, scannerVersion string) string {

	scannerVersion = strings.ReplaceAll(scannerVersion, ".", "-")
	if workload.InstanceID != "" && armotypes.ValidateContainerScanID(workload.InstanceID) {
		if scannerVersion == "" {
			return workload.InstanceID
		}
		return fmt.Sprintf("%s-%s", workload.InstanceID, scannerVersion)
	}

	if workload.ImageTagNormalized != "" && workload.ImageHash != "" {
		sum := sha256.Sum256([]byte(workload.ImageTagNormalized + workload.ImageHash + scannerVersion))
		if scanID := fmt.Sprintf("%x", sum); armotypes.ValidateContainerScanID(scanID) {
			return scanID
		}
	}
	return uuid.New().String()
}

// optionsFromWorkload converts scan command credentials into domain.RegistryOptions.
func optionsFromWorkload(ctx context.Context, workload domain.ScanCommand) domain.RegistryOptions {
	options := domain.RegistryOptions{}
	options.Credentials = registryCredentialsFromCredentialsList(workload.CredentialsList)

	if useHTTP, ok := workload.Args[domain.AttributeUseHTTP]; ok {
		if b, isBool := useHTTP.(bool); isBool {
			options.InsecureUseHTTP = b
		} else {
			logger.L().Ctx(ctx).Warning("ignoring non-boolean value for registry option",
				helpers.String("key", domain.AttributeUseHTTP),
				helpers.String("type", fmt.Sprintf("%T", useHTTP)),
				helpers.String("imageSlug", workload.ImageSlug))
		}
	}
	if skipTLSVerify, ok := workload.Args[domain.AttributeSkipTLSVerify]; ok {
		if b, isBool := skipTLSVerify.(bool); isBool {
			options.InsecureSkipTLSVerify = b
		} else {
			logger.L().Ctx(ctx).Warning("ignoring non-boolean value for registry option",
				helpers.String("key", domain.AttributeSkipTLSVerify),
				helpers.String("type", fmt.Sprintf("%T", skipTLSVerify)),
				helpers.String("imageSlug", workload.ImageSlug))
		}
	}
	if platform, ok := workload.Args[domain.ArgsPlatform]; ok {
		if p, isString := platform.(string); isString {
			options.Platform = p
		} else {
			logger.L().Ctx(ctx).Warning("ignoring non-string value for registry option",
				helpers.String("key", domain.ArgsPlatform),
				helpers.String("type", fmt.Sprintf("%T", platform)),
				helpers.String("imageSlug", workload.ImageSlug))
		}
	}

	logger.L().Debug("created registryOptions from workload",
		helpers.String("imageTagNormalized", workload.ImageTagNormalized),
		helpers.String("credentials", credentialsLog(options.Credentials)))
	return options
}

// credentialsLog returns a string representation of the credentials without the password and token
func credentialsLog(credentials []domain.RegistryCredentials) string {
	var sb strings.Builder
	for _, rc := range credentials {
		sb.WriteString(fmt.Sprintf("[Authority: %s, Username: %s, Password: *** (%d), Token: *** (%d), IdentityToken: *** (%d)]", rc.Authority, rc.Username, len(rc.Password), len(rc.Token), len(rc.IdentityToken)))
	}

	return sb.String()
}

// registryCredentialsFromCredentialsList converts auth configurations into domain registry credentials.
func registryCredentialsFromCredentialsList(credentials []registry.AuthConfig) []domain.RegistryCredentials {
	registryCredentials := make([]domain.RegistryCredentials, 0, len(credentials))
	for i, cred := range credentials {
		rc := domain.RegistryCredentials{}
		if cred.ServerAddress != "" {
			rc.Authority = parseAuthorityFromServerAddress(cred.ServerAddress)
			// An empty Authority means "use for every registry". That is intended for an
			// entry with no server address, but an address that was supplied and yields no
			// host (whitespace-only, or a bare path) must not widen into wildcard
			// credentials sent to unrelated registries, so the entry is dropped instead.
			if rc.Authority == "" {
				logger.L().Warning("dropping registry credentials whose server address has no host",
					helpers.Int("index", i))
				continue
			}
		}
		if cred.RegistryToken != "" {
			rc.Token = cred.RegistryToken
		}
		rc.IdentityToken = cred.IdentityToken
		username, password := cred.Username, cred.Password
		// Consulted whenever the pair is incomplete, not only when both halves are
		// missing: an entry carrying a username but no password is still an entry whose
		// credentials live in auth, and requiring both to be empty dropped it entirely
		// rather than falling back. Only a complete decoded pair is taken, so a
		// malformed auth cannot overwrite a username that was set.
		if (username == "" || password == "") && cred.Auth != "" {
			if u, p := credentialsFromAuth(cred.Auth); u != "" && p != "" {
				username, password = u, p
			}
		}
		if username != "" && password != "" {
			rc.Username = username
			rc.Password = password
		}

		registryCredentials = append(registryCredentials, rc)
	}
	return registryCredentials
}

// credentialsFromAuth decodes the standard Docker "auth" field: base64 of "username:password".
// It's the canonical field in a .dockerconfigjson pull secret; username/password are only
// supplementary and are often absent. Kubernetes' documented way to reuse an existing docker
// login (kubectl create secret generic --from-file=.dockerconfigjson=~/.docker/config.json)
// produces entries where only auth is set, so falling back to it here is required for those
// credentials to reach the registry pull at all, rather than being silently dropped.
func credentialsFromAuth(auth string) (username, password string) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth))
	if err != nil {
		return "", ""
	}
	username, password, found := strings.Cut(string(decoded), ":")
	if !found {
		return "", ""
	}
	return username, password
}

// parseAuthorityFromServerAddress extracts the authority host:port from a server address.
func parseAuthorityFromServerAddress(serverAddress string) string {
	serverAddress = strings.TrimSpace(serverAddress)
	if serverAddress == "" {
		return ""
	}

	// A scheme is "http://" or "https://", not a host that merely starts with those
	// letters. Treating http-registry.internal as a URL sends it to url.Parse, which
	// returns an empty Host for a string with no scheme, so the whole thing came back
	// as the authority with its path still attached and matched no registry.
	lower := strings.ToLower(serverAddress)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		res, _, _ := strings.Cut(serverAddress, "/")
		return res
	}
	parsedURL, err := url.Parse(serverAddress)
	if err != nil || parsedURL.Host == "" {
		return serverAddress
	}

	return parsedURL.Host
}

// filterSBOM filters the SBOM package tree based on container profile relevancy information.
func filterSBOM(sbom domain.SBOM, instanceID instanceidhandler.IInstanceID, wlid string, relevantFiles mapset.Set[string], labels map[string]string, completion string) (domain.SBOM, error) {
	name, err := instanceID.GetSlug(false)
	if err != nil {
		return domain.SBOM{}, fmt.Errorf("getting slug from instance id: %w", err)
	}
	filteredSBOM := domain.SBOM{
		Name: name,
		Annotations: map[string]string{
			helpersv1.CompletionMetadataKey:    completion,
			helpersv1.ToolVersionMetadataKey:   sbom.SBOMCreatorVersion,
			helpersv1.ContainerNameMetadataKey: labels[helpersv1.ContainerNameMetadataKey],
			helpersv1.ImageIDMetadataKey:       sbom.Annotations[helpersv1.ImageIDMetadataKey],
			helpersv1.ImageTagMetadataKey:      sbom.Annotations[helpersv1.ImageTagMetadataKey],
			helpersv1.InstanceIDMetadataKey:    instanceID.GetStringFormatted(),
			helpersv1.StatusMetadataKey:        sbom.Annotations[helpersv1.StatusMetadataKey],
			helpersv1.WlidMetadataKey:          wlid,
		},
		Labels:             labels,
		SBOMCreatorName:    sbom.SBOMCreatorName,
		SBOMCreatorVersion: sbom.SBOMCreatorVersion,
		Status:             sbom.Status,
		Content: &v1beta1.SyftDocument{
			SyftSource:     sbom.Content.SyftSource,
			Distro:         sbom.Content.Distro,
			SyftDescriptor: sbom.Content.SyftDescriptor,
			Schema:         sbom.Content.Schema,
		},
	}
	filteredSBOM.Labels[helpersv1.ArtifactTypeMetadataKey] = helpersv1.ContainerArtifactType
	addedArtifactIDs := mapset.NewSet[string]()
	addedFileIDs := mapset.NewSet[string]()
	addedRelationshipIDs := mapset.NewSet[string]()

	// Split the relevant files that carry a placeholder, because the two kinds behave
	// differently. DynamicIdentifier ("⋯") stands for exactly one segment, so such a path
	// can only ever match one with the same number of segments and is indexed by that count
	// (see #448). WildcardIdentifier ("*") stands for zero or more segments: the detector
	// produces it by collapsing runs of "⋯" (so "/a/⋯/⋯/b" is stored as "/a/*/b"),
	// and it can match a path with any number of segments, so no bucket holds it and it has
	// to be compared against every file.
	dynamicPathsBySegmentCount := make(map[int][]string)
	var wildcardPaths []string
	relevantFiles.Each(func(file string) bool {
		switch {
		case strings.Contains(file, dynamicpathdetector.WildcardIdentifier):
			wildcardPaths = append(wildcardPaths, file)
		case strings.Contains(file, dynamicpathdetector.DynamicIdentifier):
			segmentCount := strings.Count(file, "/")
			dynamicPathsBySegmentCount[segmentCount] = append(dynamicPathsBySegmentCount[segmentCount], file)
		}
		return false
	})

	// filter relevant file list
	for _, f := range sbom.Content.Files {
		// the .location.realPath is not the ID of the file, that's why the map identifier is the ID and not the path
		if !addedFileIDs.Contains(f.ID) {
			// try direct match first
			if relevantFiles.Contains(f.Location.RealPath) {
				addedFileIDs.Add(f.ID)
				filteredSBOM.Content.Files = append(filteredSBOM.Content.Files, f)
				continue
			}
			// then try dynamic match (expensive lookup): the one bucket a fixed-width
			// placeholder path could be in, plus the wildcard paths, which fit no bucket
			realPath := f.Location.RealPath
			if matchesAnyDynamicPath(realPath, dynamicPathsBySegmentCount[strings.Count(realPath, "/")]) ||
				matchesAnyDynamicPath(realPath, wildcardPaths) {
				addedFileIDs.Add(f.ID)
				filteredSBOM.Content.Files = append(filteredSBOM.Content.Files, f)
			}
		}
	}

	// filter relevant relationships and their transitively-relevant ancestor artifacts. A
	// relationship is relevant if its child is a relevant file, or transitively, if its child
	// is an artifact already known to be relevant (e.g. a package nested inside another
	// package's archive). This walks the relationship graph to a fixed point instead of a
	// fixed number of passes: Syft does not document or guarantee any particular relationship
	// ordering, and a fixed number of passes can silently drop artifacts nested more than one
	// level below the direct file owner depending on that order (see #514).
	childToRelationships := make(map[string][]v1beta1.SyftRelationship, len(sbom.Content.ArtifactRelationships))
	for _, relationship := range sbom.Content.ArtifactRelationships {
		childToRelationships[relationship.Child] = append(childToRelationships[relationship.Child], relationship)
	}

	// Compute the closure first (which relationships/artifacts are relevant) without emitting
	// anything: addedFileIDs.ToSlice() has no stable order, so a traversal that appends
	// relationships as it discovers them would make the output order vary between calls on
	// the same input whenever there's more than one relevant file. Emitting afterward, in a
	// single pass over sbom.Content.ArtifactRelationships, keeps the output in the same
	// deterministic source order the pre-fix code always had.
	relationshipsArtifacts := mapset.NewSet[string]()
	frontier := addedFileIDs.ToSlice()
	for len(frontier) > 0 {
		var next []string
		for _, childID := range frontier {
			for _, relationship := range childToRelationships[childID] {
				relationshipID := getRelationshipID(relationship)
				if addedRelationshipIDs.Contains(relationshipID) {
					continue
				}
				addedRelationshipIDs.Add(relationshipID)
				if relationshipsArtifacts.Add(relationship.Parent) {
					next = append(next, relationship.Parent)
				}
			}
		}
		frontier = next
	}

	for _, relationship := range sbom.Content.ArtifactRelationships {
		if addedRelationshipIDs.Contains(getRelationshipID(relationship)) {
			filteredSBOM.Content.ArtifactRelationships = append(filteredSBOM.Content.ArtifactRelationships, relationship)
		}
	}

	// filter relevant artifacts. An artifact is relevant if it is in the relevant relationships
	for _, artifact := range sbom.Content.Artifacts {
		if relationshipsArtifacts.Contains(artifact.ID) && !addedArtifactIDs.Contains(artifact.ID) {
			addedArtifactIDs.Add(artifact.ID)
			filteredSBOM.Content.Artifacts = append(filteredSBOM.Content.Artifacts, artifact)
		}
	}

	return filteredSBOM, nil
}

// matchesAnyDynamicPath reports whether path is matched by any of the placeholder-carrying
// relevant-file paths in candidates.
func matchesAnyDynamicPath(path string, candidates []string) bool {
	for _, candidate := range candidates {
		if dynamicpathdetector.CompareDynamic(candidate, path) {
			return true
		}
	}
	return false
}

// getRelationshipID returns a unique string identifier for a Syft relationship.
func getRelationshipID(relationship v1beta1.SyftRelationship) string {
	return fmt.Sprintf("%s/%s/%s", relationship.Parent, relationship.Child, relationship.Type)
}

// ValidateGenerateSBOM validates the workload for the GenerateSBOM flow and enriches the context.
func (s *ScanService) ValidateGenerateSBOM(ctx context.Context, workload domain.ScanCommand) (context.Context, error) {
	_, span := otel.Tracer("").Start(ctx, "ScanService.ValidateGenerateSBOM")
	defer span.End()

	ctx = enrichContext(ctx, workload, s.Version())
	// validate inputs
	if workload.ImageHash == "" || workload.ImageSlug == "" {
		return ctx, domain.ErrMissingImageInfo
	}
	// add imageSlug to parent span
	if parentSpan := trace.SpanFromContext(ctx); parentSpan != nil {
		parentSpan.SetAttributes(attribute.String("imageSlug", workload.ImageSlug))
		parentSpan.SetAttributes(attribute.String("version", os.Getenv("RELEASE")))
		ctx = trace.ContextWithSpan(ctx, parentSpan)
	}
	// check if previous image pull resulted in TOOMANYREQUESTS error
	if _, ok := s.tooManyRequests.Get(rateLimitCacheKey(workload)); ok {
		return ctx, domain.ErrTooManyRequests
	}
	return ctx, nil
}

// ValidateScanCP validates the workload for the ScanCP flow and enriches the context.
func (s *ScanService) ValidateScanCP(ctx context.Context, workload domain.ScanCommand) (context.Context, error) {
	_, span := otel.Tracer("").Start(ctx, "ScanService.ValidateScanCP")
	defer span.End()
	ctx = enrichContext(ctx, workload, s.Version())
	// validate inputs
	name, _ := workload.Args[domain.ArgsName].(string)
	namespace, _ := workload.Args[domain.ArgsNamespace].(string)
	if name == "" || namespace == "" {
		return ctx, domain.ErrMissingCpInfo
	}
	// add instanceID and imageSlug to parent span
	if parentSpan := trace.SpanFromContext(ctx); parentSpan != nil {
		parentSpan.SetAttributes(attribute.String("name", name))
		parentSpan.SetAttributes(attribute.String("namespace", namespace))
		parentSpan.SetAttributes(attribute.String("version", os.Getenv("RELEASE")))
		parentSpan.SetAttributes(attribute.String("wlid", workload.Wlid))
		ctx = trace.ContextWithSpan(ctx, parentSpan)
	}
	return ctx, nil
}

// ValidateScanCVE validates the workload for the ScanCVE flow and enriches the context.
func (s *ScanService) ValidateScanCVE(ctx context.Context, workload domain.ScanCommand) (context.Context, error) {
	_, span := otel.Tracer("").Start(ctx, "ScanService.ValidateScanCVE")
	defer span.End()

	ctx = enrichContext(ctx, workload, s.Version())
	// validate inputs
	if workload.ImageHash == "" || workload.ImageSlug == "" {
		return ctx, domain.ErrMissingImageInfo
	}
	// add instanceID and imageSlug to parent span
	if parentSpan := trace.SpanFromContext(ctx); parentSpan != nil {
		if workload.InstanceID != "" {
			parentSpan.SetAttributes(attribute.String("instanceID", workload.InstanceID))
		}
		parentSpan.SetAttributes(attribute.String("imageSlug", workload.ImageSlug))
		parentSpan.SetAttributes(attribute.String("version", os.Getenv("RELEASE")))
		parentSpan.SetAttributes(attribute.String("wlid", workload.Wlid))
		ctx = trace.ContextWithSpan(ctx, parentSpan)
	}
	// check if previous image pull resulted in TOOMANYREQUESTS error
	if _, ok := s.tooManyRequests.Get(rateLimitCacheKey(workload)); ok {
		return ctx, domain.ErrTooManyRequests
	}
	return ctx, nil
}

// ValidateScanRegistry validates the workload for the ScanRegistry flow and enriches the context.
func (s *ScanService) ValidateScanRegistry(ctx context.Context, workload domain.ScanCommand) (context.Context, error) {
	_, span := otel.Tracer("").Start(ctx, "ScanService.ValidateScanRegistry")
	defer span.End()

	ctx = enrichContext(ctx, workload, s.Version())
	// validate inputs
	if workload.ImageTagNormalized == "" || workload.ImageSlug == "" {
		return ctx, domain.ErrMissingImageInfo
	}
	// The platform decides which SBOM and CVE manifest the slug names, so one that does
	// not parse is refused here, before any lookup, and never served from a cache entry
	// it could not have produced.
	if platform, ok := workload.Args[domain.ArgsPlatform]; ok {
		requested, isString := platform.(string)
		if !isString {
			return ctx, fmt.Errorf("%w: %T is not a platform", domain.ErrInvalidPlatform, platform)
		}
		if _, err := syftsource.PlatformSlugSuffix(requested); err != nil {
			return ctx, fmt.Errorf("%w: %v", domain.ErrInvalidPlatform, err)
		}
	}
	// add imageSlug to parent span
	if parentSpan := trace.SpanFromContext(ctx); parentSpan != nil {
		parentSpan.SetAttributes(attribute.String("imageSlug", workload.ImageSlug))
		parentSpan.SetAttributes(attribute.String("version", os.Getenv("RELEASE")))
		parentSpan.SetAttributes(attribute.String("wlid", workload.Wlid))
		ctx = trace.ContextWithSpan(ctx, parentSpan)
	}
	// check if previous image pull resulted in TOOMANYREQUESTS error
	if _, ok := s.tooManyRequests.Get(rateLimitCacheKey(workload)); ok {
		return ctx, domain.ErrTooManyRequests
	}
	return ctx, nil
}

// Version returns the combined SBOM creator and CVE scanner version string.
func (s *ScanService) Version() string {
	return s.sbomCreator.Version() + "-" + s.cveScanner.Version()
}

// getSBOM retrieves a stored SBOM, deleting and returning empty if it is outdated or stale due to changed size/memory limits.
func (s *ScanService) getSBOM(ctx context.Context, name string, creatorVersion string) (domain.SBOM, error) {
	sbom, err := s.sbomRepository.GetSBOM(ctx, name, creatorVersion)
	if sbom.Imported() {
		validator, ok := s.sbomCreator.(ports.SBOMCacheValidator)
		if s.sbomGeneration && ok && (err == nil || errors.Is(err, domain.ErrOutdatedSBOM)) && validator.ValidateCachedSBOM(ctx, sbom) {
			return sbom, nil
		}
		// A status-only local write preserves the old imported document and its
		// provenance. Workload scans can reuse the size verdict, subject to the
		// usual limit checks below, but must never receive that document.
		workload, _ := ctx.Value(domain.WorkloadKey{}).(domain.ScanCommand)
		canTryImport := ok && workload.Wlid == "" && workload.InstanceID == ""
		if !s.sbomGeneration || canTryImport || sbom.Status != helpersv1.TooLarge {
			return domain.SBOM{}, nil
		}
		sbom.Content = nil
		if errors.Is(err, domain.ErrOutdatedSBOM) {
			// Storage always reports imported documents as outdated.
			err = nil
		}
	}
	if !s.sbomGeneration {
		return nodeAgentSBOM(sbom, err)
	}
	if err != nil {
		if errors.Is(err, domain.ErrOutdatedSBOM) {
			if sbom.Status == helpersv1.TooLarge {
				logger.L().Ctx(ctx).Info("SBOM is outdated and too large, deleting to trigger a fresh scan",
					helpers.String("name", name))
				// Delete both unfiltered and filtered SBOMs
				if delErr := s.sbomRepository.DeleteSBOM(ctx, name); delErr != nil {
					logger.L().Ctx(ctx).Warning("failed to delete outdated SBOM", helpers.Error(delErr), helpers.String("name", name))
					return domain.SBOM{}, nil
				}
			}
			return domain.SBOM{}, nil
		}
		return sbom, err
	}
	if sbom.Status == helpersv1.TooLarge {
		reason := sbom.Annotations[domain.StatusReasonAnnotationKey]
		stale := false

		switch reason {
		case domain.ReasonImageTooLarge:
			limitStr, ok := sbom.Annotations[domain.MaxImageSizeAnnotationKey]
			if !ok {
				stale = true
			} else {
				currentLimit := s.sbomCreator.GetMaxImageSize()
				if limitStr != fmt.Sprintf("%d", currentLimit) {
					stale = true
				}
			}
		case domain.ReasonSBOMTooLarge:
			limitStr, ok := sbom.Annotations[domain.MaxSBOMSizeAnnotationKey]
			if !ok {
				stale = true
			} else {
				currentLimit := s.sbomCreator.GetMaxSBOMSize()
				if limitStr != fmt.Sprintf("%d", currentLimit) {
					stale = true
				}
			}
		case domain.ReasonScannerOOM:
			limitStr, ok := sbom.Annotations[domain.ScannerMemoryLimitAnnotationKey]
			if !ok {
				stale = true
			} else {
				currentLimit := s.sbomCreator.GetMemoryLimit()
				if limitStr != currentLimit {
					stale = true
				}
			}
		default:
			// No status reason annotation or unrecognized reason.
			// Treat as stale to ensure retroactive cleanup.
			stale = true
		}

		if stale {
			logger.L().Ctx(ctx).Info("SBOM is stale/frozen due to changed limits, deleting to trigger a fresh scan",
				helpers.String("name", name),
				helpers.String("reason", reason))
			// Delete both unfiltered and filtered SBOMs
			if delErr := s.sbomRepository.DeleteSBOM(ctx, name); delErr != nil {
				logger.L().Ctx(ctx).Warning("failed to delete stale SBOM", helpers.Error(delErr), helpers.String("name", name))
				return sbom, nil
			}
			// Return empty domain.SBOM to trigger a fresh scan
			return domain.SBOM{}, nil
		}
	}

	if sbom.Content == nil {
		return sbom, nil
	}

	return sbom, nil
}

// nodeAgentSBOM is getSBOM for the mode where node-agent generates SBOMs. kubevuln cannot
// regenerate them, so it never deletes one: the stale and outdated checks above delete an
// SBOM to trigger a fresh scan here, which node-agent's TooLarge SBOMs always fail, since
// they carry no kubescape.io/status-reason and no spec tool version. Deleting one undoes
// node-agent's pin and it scans the image again on the next container start.
//
// TooLarge and Incomplete SBOMs carry no content for the version check to protect, so they
// are returned as stored and the caller reports their status instead of a missing SBOM.
func nodeAgentSBOM(sbom domain.SBOM, err error) (domain.SBOM, error) {
	if errors.Is(err, domain.ErrOutdatedSBOM) {
		if sbom.Status == helpersv1.TooLarge || sbom.Status == helpersv1.Incomplete {
			return sbom, nil
		}
		return domain.SBOM{}, nil
	}
	return sbom, err
}

// getOrCreateSBOM retrieves an existing SBOM from storage, or creates and stores one via singleflight
// deduplication if multiple goroutines race to build an SBOM for the same image.
// sbomCreation is what the singleflight worker hands back: the SBOM, plus whether storing
// it failed. Every caller racing a key gets the same one, so a waiter learns the outcome of
// the shared store rather than repeating it.
type sbomCreation struct {
	sbom     domain.SBOM
	storeErr error
}

// getOrCreateSBOM returns the SBOM for workload and the error from storing it, if it was
// created and stored here. A non-nil store error is not fatal on its own: the SBOM is still
// usable, and only GenerateSBOM, which exists to store it, treats it as a failure.
func (s *ScanService) getOrCreateSBOM(ctx context.Context, workload domain.ScanCommand) (domain.SBOM, error, error) {
	if !s.sbomGeneration {
		// Node-agent owns generation in this mode; existing inventory is still usable.
		if s.storage {
			sbom, err := s.getSBOM(ctx, workload.ImageSlug, s.sbomCreator.Version())
			return sbom, nil, err
		}
		return domain.SBOM{}, nil, nil
	}

	opts := optionsFromWorkload(ctx, workload)
	key := sbomSingleflightKey(workload, opts)

	// Detach workerCtx from caller cancellation so the singleflight worker job completes for all waiters even if the leader cancels early
	workerCtx := context.WithoutCancel(ctx)

	// ran reports whether this caller's own closure was the one singleflight executed.
	// singleflight's res.Shared cannot answer that: it means the result was handed to more
	// than one caller, so it is true for the leader too, and counting on it would report the
	// caller that did the work as one of the callers that were spared it. Only read in the
	// res branch below, where receiving happens-after the closure returns.
	ran := false
	ch := s.sfGroup.DoChan(key, func() (interface{}, error) {
		ran = true
		// Re-check storage inside singleflight worker in case another worker stored it while we waited
		if s.storage {
			if sbom, err := s.getSBOM(workerCtx, workload.ImageSlug, s.sbomCreator.Version()); err == nil && (sbom.Content != nil || sbom.Status == helpersv1.TooLarge) {
				return sbomCreation{sbom: sbom}, nil
			}
		}

		if _, ok := s.tooManyRequests.Get(rateLimitCacheKey(workload)); ok {
			logger.L().Ctx(workerCtx).Warning("skipping SBOM creation, image pull previously rate limited",
				helpers.String("imageSlug", workload.ImageSlug))
			_ = s.platform.ReportScanFailure(workerCtx, scanfailure.ScanFailureSBOMGeneration,
				ReasonRateLimitExceeded, domain.ErrTooManyRequests)
			return domain.SBOM{}, &domain.ScanError{Reason: ReasonRateLimitExceeded, Err: domain.ErrTooManyRequests}
		}

		// create SBOM, retrying on 429 rate-limit errors before activating the circuit-breaker.
		sbom, err := tools.RetryWithBackoff(workerCtx, "sbom_generation", tools.Default429RetryConfig(), tools.IsRateLimitError, func(ctx context.Context) (domain.SBOM, error) {
			return s.sbomCreator.CreateSBOM(ctx, workload.ImageSlug, workload.ImageHash, workload.ImageTagNormalized, opts)
		})
		s.checkCreateSBOM(err, rateLimitCacheKey(workload))
		if err != nil {
			reason := classifySBOMError(err)
			_ = s.platform.ReportScanFailure(workerCtx, scanfailure.ScanFailureSBOMGeneration,
				reason, err)
			if s.storage &&
				workload.Wlid != "" &&
				workload.ContainerName != "" &&
				reason == scanfailure.ReasonImageSchemaUnsupported {
				if stubErr := s.cveRepository.StoreCVESummaryStub(workerCtx, helpersv1.UnsupportedSchema); stubErr != nil {
					logger.L().Ctx(workerCtx).Warning("storing schema-unsupported summary stub", helpers.Error(stubErr),
						helpers.String("imageSlug", workload.ImageSlug))
				}
			}
			return domain.SBOM{}, &domain.ScanError{Reason: reason, Err: err}
		}

		// store SBOM in storage before completing so all waiting callers share the stored
		// result.
		//
		// TooLarge is stored despite having no document. StoreSBOM keeps it as a status-only
		// marker, and getSBOM re-checks that marker against the current maxImageSize and
		// maxSBOMSize, so it stops applying once the limits are raised. Persisting it is what
		// saves pulling a known-oversized image again to reach the answer already on record.
		//
		// Incomplete is deliberately not stored. It means the scan timed out, which is
		// transient, and getSBOM has no staleness rule for it, so a stored one would read
		// back as a cache hit forever and block regeneration until the object was deleted by
		// hand or the scanner version moved.
		var storeErr error
		if s.storage && (sbom.Content != nil || sbom.Status == helpersv1.TooLarge) {
			if storeErr = s.sbomRepository.StoreSBOM(workerCtx, sbom, false); storeErr != nil {
				logger.L().Ctx(workerCtx).Warning("storing singleflight deduplicated SBOM", helpers.Error(storeErr),
					helpers.String("imageSlug", workload.ImageSlug))
			}
		}

		return sbomCreation{sbom: sbom, storeErr: storeErr}, nil
	})

	select {
	case res := <-ch:
		if !ran {
			// Counted before the error is handled: a caller that waited on a shared creation
			// was spared the work whether or not that creation succeeded, and a failing
			// image is the one a burst of scans keeps arriving for, so leaving those out
			// hides the deduplication where there is most of it.
			metrics.RecordSingleflightHit(ctx, "sbom_generation")
		}
		if res.Err != nil {
			// The leader already reported this failure with its own workload identity
			// from inside the closure. Every other caller sharing the same result would
			// otherwise go completely unreported to the backend under its own JobID/Wlid
			// -- singleflight only executes one closure per key, so this is the only
			// place a waiter's own failure report can still be sent. See #642.
			if !ran {
				s.reportWaiterSBOMFailure(workerCtx, res.Err)
			}
			return domain.SBOM{}, nil, res.Err
		}
		// Every caller sharing the creation gets maps of its own: the document is read
		// downstream, the metadata is stamped per scan.
		created := res.Val.(sbomCreation)
		sbom := created.sbom
		sbom.Annotations = maps.Clone(sbom.Annotations)
		sbom.Labels = maps.Clone(sbom.Labels)
		return sbom, created.storeErr, nil
	case <-ctx.Done():
		return domain.SBOM{}, nil, ctx.Err()
	}
}

// reportWaiterSBOMFailure re-emits ReportScanFailure for a singleflight caller whose own
// closure never ran (a "waiter"), using the same reason/error the leader already reported
// with its own workload identity. err is always the *domain.ScanError the closure in
// getOrCreateSBOM returns on failure; the classifySBOMError fallback only guards against
// that invariant changing.
func (s *ScanService) reportWaiterSBOMFailure(ctx context.Context, err error) {
	reason := classifySBOMError(err)
	reportErr := err
	var scanErr *domain.ScanError
	if errors.As(err, &scanErr) {
		reason = scanErr.Reason
		reportErr = scanErr.Err
	}
	_ = s.platform.ReportScanFailure(ctx, scanfailure.ScanFailureSBOMGeneration, reason, reportErr)
}
