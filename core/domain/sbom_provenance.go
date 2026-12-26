package domain

const (
	SBOMImportPrefix     = "kubescape.io/sbom-import-"
	SBOMImportSource     = SBOMImportPrefix + "source"
	SBOMImportPolicy     = SBOMImportPrefix + "policy"
	SBOMImportSigner     = SBOMImportPrefix + "signer"
	SBOMImportArtifact   = SBOMImportPrefix + "artifact"
	SBOMImportSubject    = SBOMImportPrefix + "subject"
	SBOMImportRequest    = SBOMImportPrefix + "request"
	SBOMImportContent    = SBOMImportPrefix + "content"
	SBOMImportVerifiedAt = SBOMImportPrefix + "verified-at"
	SBOMImportSchema     = SBOMImportPrefix + "schema"
)

func (s SBOM) Imported() bool { return s.Annotations[SBOMImportSource] != "" }

// MatchesAPKOwnership compares the report with the current inventory.
// An unchecked SBOM has no marker and produces an "unknown" adaptive report.
func MatchesAPKOwnership(report, inventory map[string]string) bool {
	marker := report[APKOwnershipAnnotation]
	if marker == "" {
		return inventory[APKOwnershipAnnotation] == ""
	}
	if inventory[SBOMImportSource] != "" {
		return false
	}
	if inventory[APKOwnershipAnnotation] == APKOwnershipSizeChecked {
		return marker == APKOwnershipSizeChecked
	}
	return marker == APKOwnershipUnknown
}
