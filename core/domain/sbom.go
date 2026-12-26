package domain

import (
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
)

const (
	// APKOwnershipAnnotation describes the inventory before file lists and
	// installed sizes are stripped. It belongs to the payload, not the image.
	// Use the inventory provenance prefix that earlier writers already clear
	// on content replacement, including a rollback or a mixed-version rollout.
	APKOwnershipAnnotation  = SBOMImportPrefix + "apk-ownership"
	APKOwnershipSizeChecked = "size-checked-v1"
	// APKOwnershipUnknown marks an adaptive report that could not verify APK ownership.
	APKOwnershipUnknown = "unknown"

	StatusReasonAnnotationKey       = "kubescape.io/status-reason"
	MaxImageSizeAnnotationKey       = "kubescape.io/max-image-size"
	MaxSBOMSizeAnnotationKey        = "kubescape.io/max-sbom-size"
	ScannerMemoryLimitAnnotationKey = "kubescape.io/scanner-memory-limit"
	// ResolvedPlatformAnnotationKey records the OCI platform ("os/arch[/variant]") that was
	// actually used to resolve the scanned image, regardless of whether the caller requested
	// one explicitly (RegistryOptions.Platform) or left it empty. Left empty against a
	// single-arch image, resolution reflects the manifest; against a genuine multi-arch
	// manifest list, it instead resolves to the scanning process's own architecture, silently
	// (#966). Set by both SBOM adapters on success so a silently-wrong-arch SBOM is
	// inspectable after the fact (see #512).
	ResolvedPlatformAnnotationKey = "kubescape.io/resolved-platform"

	ReasonImageTooLarge    = "image-too-large"
	ReasonSBOMTooLarge     = "sbom-too-large"
	ReasonScannerOOM       = "scanner-oom"
	ReasonTooManyRequests  = "too-many-requests"
	ReasonPlatformNotFound = "platform-not-found"
)

// SBOM contains an syft SBOM in JSON format with some metadata
type SBOM struct {
	// Runtime scans use the original image for ownership checks only.
	// Never persist it with the filtered document.
	FullInventory      *SBOM `json:"-"`
	Content            *v1beta1.SyftDocument
	Annotations        map[string]string
	Labels             map[string]string
	Name               string
	SBOMCreatorName    string
	SBOMCreatorVersion string
	Status             string
}

// RegistryCredentials contains OCI registry credentials required for connection
// it is closely related to the Stereoscope image.RegistryCredentials struct
type RegistryCredentials struct {
	Authority string
	Username  string
	Password  string
	Token     string
	// IdentityToken is an OAuth2 refresh token. Unlike Token, it is not a bearer
	// credential: it must be exchanged at the registry's token endpoint first.
	IdentityToken string
}

// RegistryOptions contains OCI registry configuration parameters required for connection
// it is closely related to the Stereoscope image.RegistryOptions struct used by Grype
type RegistryOptions struct {
	Platform              string
	Credentials           []RegistryCredentials
	InsecureSkipTLSVerify bool
	InsecureUseHTTP       bool
}
