package vexvalidate

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

const validDocument = `{
	"@context": "https://openvex.dev/ns/v0.2.0",
	"@id": "https://example.com/vex-1",
	"author": "test",
	"timestamp": "2026-01-01T00:00:00Z",
	"version": 1,
	"statements": [
		{
			"vulnerability": {"name": "CVE-2024-0001"},
			"products": [{"@id": "pkg:oci/test-image"}],
			"status": "not_affected",
			"justification": "vulnerable_code_not_present"
		}
	]
}`

func TestValidate_RealDocument_Passes(t *testing.T) {
	if err := Validate([]byte(validDocument)); err != nil {
		t.Fatalf("expected a real, well-formed document to pass, got: %v", err)
	}
}

func TestValidate_MultipleValidStatements_Passes(t *testing.T) {
	doc := `{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"author": "test",
		"statements": [
			{"vulnerability": {"name": "CVE-2024-0001"}, "products": [{"@id": "pkg:oci/a"}], "status": "not_affected", "justification": "vulnerable_code_not_present"},
			{"vulnerability": {"name": "CVE-2024-0002"}, "products": [{"@id": "pkg:oci/b"}], "status": "fixed"}
		]
	}`
	if err := Validate([]byte(doc)); err != nil {
		t.Fatalf("expected multiple valid statements to pass, got: %v", err)
	}
}

func TestValidate_BareContext_Passes(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed"}]}`
	if err := Validate([]byte(doc)); err != nil {
		t.Fatalf("expected the bare, unversioned context to be valid, got: %v", err)
	}
}

func TestValidate_ProductIdentifiedByHashOnly_Passes(t *testing.T) {
	// A product with no @id but a real hash still identifies something real -
	// go-vex's own Component type allows this, so Validate must too.
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"hashes": {"sha256": "abc123"}}], "status": "fixed"}]}`
	if err := Validate([]byte(doc)); err != nil {
		t.Fatalf("expected a hash-identified product to be valid, got: %v", err)
	}
}

func TestValidate_ProductIdentifiedByIdentifierOnly_Passes(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"identifiers": {"purl": "pkg:oci/a"}}], "status": "fixed"}]}`
	if err := Validate([]byte(doc)); err != nil {
		t.Fatalf("expected an identifier-identified product to be valid, got: %v", err)
	}
}

func TestValidate_NilInput_Rejected(t *testing.T) {
	if err := Validate(nil); err == nil {
		t.Fatal("expected nil input to be rejected")
	}
}

func TestValidate_EmptyInput_Rejected(t *testing.T) {
	if err := Validate([]byte{}); err == nil {
		t.Fatal("expected empty input to be rejected")
	}
}

func TestValidate_InvalidJSON_Rejected(t *testing.T) {
	if err := Validate([]byte(`not json at all`)); err == nil {
		t.Fatal("expected invalid JSON to be rejected")
	}
}

func TestValidate_TruncatedJSON_Rejected(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vuln`
	if err := Validate([]byte(doc)); err == nil {
		t.Fatal("expected truncated JSON to be rejected")
	}
}

func TestValidate_EmptyDocument_RejectedForContext(t *testing.T) {
	err := Validate([]byte(`{}`))
	if !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("expected ErrInvalidContext for an empty document, got: %v", err)
	}
}

func TestValidate_MissingContext_Rejected(t *testing.T) {
	doc := `{"author": "test", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("expected ErrInvalidContext, got: %v", err)
	}
}

func TestValidate_WrongContext_Rejected(t *testing.T) {
	doc := `{"@context": "https://example.com/not-openvex", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("expected ErrInvalidContext for a non-OpenVEX context, got: %v", err)
	}
}

func TestValidate_LookalikeContext_Rejected(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/nsfoobar.evil.com", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("expected ErrInvalidContext for a lookalike context, got: %v", err)
	}
}

// A document with no statements is accepted: kubevuln publishes one for every
// image that scans clean, and those documents are fetched back once external VEX
// sources are consumed. The three spellings an empty document can take all have
// to pass, since the shape depends on who serialised it.
func TestValidate_ZeroStatements_Accepted(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{
			name: "empty array",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "author": "test", "statements": []}`,
		},
		{
			name: "field absent entirely",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "author": "test"}`,
		},
		{
			name: "explicit null",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": null}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := Validate([]byte(tt.doc)); err != nil {
				t.Fatalf("a zero-statement document must be accepted, got: %v", err)
			}
		})
	}
}

// TestValidate_CleanImageDocument is the case from #923: the document kubevuln
// publishes for an image that scans clean, exactly as createVEX emits it, has to
// pass the validator that decides whether a fetched document is trustworthy.
func TestValidate_CleanImageDocument(t *testing.T) {
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://openvex.dev/docs/public/vex-14e85ecc",` +
		`"author":"kubescape.io","timestamp":"2026-09-29T00:00:00Z","last_updated":"2026-09-29T00:00:00Z",` +
		`"version":0,"tooling":"kubescape-vulnerability-analyzer","statements":[]}`

	if err := Validate([]byte(doc)); err != nil {
		t.Fatalf("kubevuln must not publish a document its own validator rejects, got: %v", err)
	}
}

func TestValidate_InvalidStatus_Rejected(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "totally_fine_probably"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidStatement) {
		t.Fatalf("expected ErrInvalidStatement, got: %v", err)
	}
}

func TestValidate_EmptyStatus_Rejected(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}]}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidStatement) {
		t.Fatalf("expected ErrInvalidStatement for a missing status, got: %v", err)
	}
}

func TestValidate_NotAffectedWithNoJustificationOrImpact_Rejected(t *testing.T) {
	// This is exactly matthyx's second point: go-vex's own Statement.Validate()
	// requires a justification or impact statement for not_affected, which our
	// old plain Status.Valid() check never caught.
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "not_affected"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidStatement) {
		t.Fatalf("expected ErrInvalidStatement for not_affected with no justification/impact, got: %v", err)
	}
}

func TestValidate_AffectedWithNoActionStatement_Rejected(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "affected"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidStatement) {
		t.Fatalf("expected ErrInvalidStatement for affected with no action statement, got: %v", err)
	}
}

func TestValidate_AffectedWithActionStatement_Passes(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "affected", "action_statement": "update to 1.2.4"}]}`
	if err := Validate([]byte(doc)); err != nil {
		t.Fatalf("expected affected with an action statement to be valid, got: %v", err)
	}
}

func TestValidate_FixedWithIrrelevantFieldSet_Rejected(t *testing.T) {
	// go-vex's Statement.Validate() also rejects the opposite mistake: a
	// field set on a status that must not carry it.
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed", "justification": "vulnerable_code_not_present"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrInvalidStatement) {
		t.Fatalf("expected ErrInvalidStatement for fixed with a justification set, got: %v", err)
	}
}

func TestValidate_NoProducts_Rejected(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [], "status": "fixed"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrNoProducts) {
		t.Fatalf("expected ErrNoProducts, got: %v", err)
	}
}

func TestValidate_MissingProductsField_Rejected(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "fixed"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrNoProducts) {
		t.Fatalf("expected ErrNoProducts when the field is absent entirely, got: %v", err)
	}
}

func TestValidate_EmptyPlaceholderProduct_Rejected(t *testing.T) {
	// This is matthyx's first point: a product with no @id, no hashes, and no
	// identifiers passed the old check, since it only looked at slice length.
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{}], "status": "fixed"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrEmptyProduct) {
		t.Fatalf("expected ErrEmptyProduct for a placeholder product, got: %v", err)
	}
}

func TestValidate_OneRealProductAmongEmptyOnes_Rejected(t *testing.T) {
	// Every product in the list must identify something - one real product
	// alongside a placeholder must not let the placeholder slide through.
	doc := `{"@context": "https://openvex.dev/ns", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}, {}], "status": "fixed"}]}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrEmptyProduct) {
		t.Fatalf("expected ErrEmptyProduct when any product in the list is a placeholder, got: %v", err)
	}
}

func TestValidate_SecondStatementInvalid_Rejected(t *testing.T) {
	doc := `{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"statements": [
			{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed"},
			{"vulnerability": {"name": "CVE-2"}, "products": [], "status": "fixed"}
		]
	}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrNoProducts) {
		t.Fatalf("expected ErrNoProducts for the second, broken statement, got: %v", err)
	}
}

func TestValidate_FirstStatementInvalid_Rejected(t *testing.T) {
	doc := `{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"statements": [
			{"vulnerability": {"name": "CVE-1"}, "products": [], "status": "fixed"},
			{"vulnerability": {"name": "CVE-2"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed"}
		]
	}`
	err := Validate([]byte(doc))
	if !errors.Is(err, ErrNoProducts) {
		t.Fatalf("expected ErrNoProducts for the first, broken statement, got: %v", err)
	}
}

func TestValidate_AllOpenVEXStatuses_WithRequiredFields_Accepted(t *testing.T) {
	cases := []struct {
		name string
		doc  string
	}{
		{"not_affected", `{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "not_affected", "justification": "vulnerable_code_not_present"}`},
		{"affected", `{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "affected", "action_statement": "update to 1.2.4"}`},
		{"fixed", `{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "fixed"}`},
		{"under_investigation", `{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/a"}], "status": "under_investigation"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := `{"@context": "https://openvex.dev/ns", "statements": [` + c.doc + `]}`
			if err := Validate([]byte(doc)); err != nil {
				t.Fatalf("expected status %q with its required fields to be valid, got: %v", c.name, err)
			}
		})
	}
}

// A statement that never says which vulnerability it is about passes every other check:
// go-vex's Statement.Validate checks the status and the fields each status may carry, but
// not this. Matching keys on the vulnerability name, so an unnamed statement keys on the
// empty string and collides with every other unnamed one.
func TestValidate_StatementWithoutVulnerability_Fails(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"status": "fixed", "products": [{"@id": "pkg:oci/x"}]}]}`
	if err := Validate([]byte(doc)); !errors.Is(err, ErrNoVulnerability) {
		t.Fatalf("expected ErrNoVulnerability, got: %v", err)
	}
}

func TestValidate_VulnerabilityIdentifiedByEitherField(t *testing.T) {
	byName := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-2024-0001"}, "products": [{"@id": "pkg:oci/x"}], "status": "fixed"}]}`
	if err := Validate([]byte(byName)); err != nil {
		t.Fatalf("a name identifies the vulnerability, got: %v", err)
	}

	byID := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"@id": "https://example.test/CVE-2024-0001"}, "products": [{"@id": "pkg:oci/x"}], "status": "fixed"}]}`
	if err := Validate([]byte(byID)); err != nil {
		t.Fatalf("an @id alone identifies the vulnerability, got: %v", err)
	}

	whitespace := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "   "}, "products": [{"@id": "pkg:oci/x"}], "status": "fixed"}]}`
	if err := Validate([]byte(whitespace)); !errors.Is(err, ErrNoVulnerability) {
		t.Fatalf("expected ErrNoVulnerability for a whitespace-only name, got: %v", err)
	}
}

// The same emptiness test a product already gets, one level down. Subcomponents are what
// scope a statement to a package, which is the granularity suppression matches on.
func TestValidate_EmptySubcomponent_Fails(t *testing.T) {
	only := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{}]}], "status": "fixed"}]}`
	if err := Validate([]byte(only)); !errors.Is(err, ErrEmptySubcomponent) {
		t.Fatalf("expected ErrEmptySubcomponent, got: %v", err)
	}

	second := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{"@id": "pkg:deb/a"}, {}]}], "status": "fixed"}]}`
	if err := Validate([]byte(second)); !errors.Is(err, ErrEmptySubcomponent) {
		t.Fatalf("a later empty subcomponent counts too, got: %v", err)
	}
}

func TestValidate_PopulatedSubcomponents_Pass(t *testing.T) {
	byID := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{"@id": "pkg:deb/a"}, {"@id": "pkg:deb/b"}]}], "status": "fixed"}]}`
	if err := Validate([]byte(byID)); err != nil {
		t.Fatalf("populated subcomponents should pass, got: %v", err)
	}

	byHash := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{"hashes": {"sha256": "abc"}}]}], "status": "fixed"}]}`
	if err := Validate([]byte(byHash)); err != nil {
		t.Fatalf("hashes identify a subcomponent, same as a product, got: %v", err)
	}
}

// No subcomponents at all is product scope, which is legitimate and must stay so.
func TestValidate_NoSubcomponents_Passes(t *testing.T) {
	doc := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x"}], "status": "fixed"}]}`
	if err := Validate([]byte(doc)); err != nil {
		t.Fatalf("product-scope statements must still pass, got: %v", err)
	}
}

// TestValidate_BlankComponentIdentity_Fails covers the placeholder shape a length check
// misses: the key is present, every value under it is blank. Such a document parses, carries
// a hashes or identifiers map, and still identifies nothing.
func TestValidate_BlankComponentIdentity_Fails(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want error
	}{
		{
			name: "product with a whitespace-only id",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "   "}], "status": "fixed"}]}`,
			want: ErrEmptyProduct,
		},
		{
			name: "product identified only by a blank hash",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"hashes": {"sha256": "   "}}], "status": "fixed"}]}`,
			want: ErrEmptyProduct,
		},
		{
			name: "product identified only by a blank purl",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"identifiers": {"purl": "   "}}], "status": "fixed"}]}`,
			want: ErrEmptyProduct,
		},
		{
			name: "subcomponent with a whitespace-only id",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{"@id": "   "}]}], "status": "fixed"}]}`,
			want: ErrEmptySubcomponent,
		},
		{
			name: "subcomponent identified only by a blank hash",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{"hashes": {"sha256": "   "}}]}], "status": "fixed"}]}`,
			want: ErrEmptySubcomponent,
		},
		{
			name: "subcomponent identified only by a blank purl",
			doc:  `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{"identifiers": {"purl": "   "}}]}], "status": "fixed"}]}`,
			want: ErrEmptySubcomponent,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := Validate([]byte(tt.doc)); !errors.Is(err, tt.want) {
				t.Fatalf("expected %v, got: %v", tt.want, err)
			}
		})
	}
}

// One real value is enough to identify a component, so a map holding a blank alongside it
// must still pass. The check is for at least one value that identifies something, not for
// the absence of blank ones.
func TestValidate_IdentityAlongsideABlankValue_Passes(t *testing.T) {
	product := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"hashes": {"md5": "   ", "sha256": "abc"}}], "status": "fixed"}]}`
	if err := Validate([]byte(product)); err != nil {
		t.Fatalf("a real hash alongside a blank one identifies the product, got: %v", err)
	}

	sub := `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:oci/x", "subcomponents": [{"identifiers": {"cpe22": "   ", "purl": "pkg:deb/a"}}]}], "status": "fixed"}]}`
	if err := Validate([]byte(sub)); err != nil {
		t.Fatalf("a real purl alongside a blank one identifies the subcomponent, got: %v", err)
	}
}

func loadValidCSAFDocument(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../csafresolve/testdata/redhat-cve-2024-3094.json")
	if err != nil {
		t.Fatalf("reading CSAF test fixture: %v", err)
	}
	return data
}

func mutateCSAFDocument(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	data := loadValidCSAFDocument(t)
	var envelope map[string]any
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatalf("unmarshaling CSAF test fixture: %v", err)
	}
	mutate(envelope)
	out, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshaling mutated CSAF document: %v", err)
	}
	return out
}

func TestValidateCSAF_ValidDocument_Passes(t *testing.T) {
	data := loadValidCSAFDocument(t)
	if err := ValidateCSAF(data); err != nil {
		t.Fatalf("expected valid CSAF 2.0 advisory to pass, got: %v", err)
	}
}

func TestValidateCSAF_InvalidInputs_Rejected(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "nil input",
			data: nil,
			want: "parsing JSON",
		},
		{
			name: "empty input",
			data: []byte{},
			want: "parsing JSON",
		},
		{
			name: "non-JSON input",
			data: []byte(`not json at all`),
			want: "parsing JSON",
		},
		{
			name: "truncated JSON",
			data: []byte(`{"document": {"tracking":`),
			want: "parsing JSON",
		},
		{
			name: "empty JSON object",
			data: []byte(`{}`),
			want: "invalid CSAF document",
		},
		{
			name: "invalid CSAF category",
			data: []byte(`{"document":{"category":"not-csaf"}}`),
			want: "invalid CSAF document",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateCSAF(tt.data)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tt.name)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got: %v", tt.want, err)
			}
		})
	}
}

func TestValidateCSAF_MalformedArrays_Rejected(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "null entry in revision_history",
			mutate: func(envelope map[string]any) {
				doc := envelope["document"].(map[string]any)
				tracking := doc["tracking"].(map[string]any)
				tracking["revision_history"] = []any{nil}
			},
			want: "tracking.revision_history contains null entry",
		},
		{
			name: "null entry alongside valid revision_history entry",
			mutate: func(envelope map[string]any) {
				doc := envelope["document"].(map[string]any)
				tracking := doc["tracking"].(map[string]any)
				existing := tracking["revision_history"].([]any)
				tracking["revision_history"] = append(existing, nil)
			},
			want: "tracking.revision_history contains null entry",
		},
		{
			name: "null entry in vulnerabilities",
			mutate: func(envelope map[string]any) {
				envelope["vulnerabilities"] = []any{nil}
			},
			want: "vulnerabilities contains null entry",
		},
		{
			name: "null entry alongside valid vulnerability",
			mutate: func(envelope map[string]any) {
				existing := envelope["vulnerabilities"].([]any)
				envelope["vulnerabilities"] = append(existing, nil)
			},
			want: "vulnerabilities contains null entry",
		},
		{
			name: "non-array revision_history",
			mutate: func(envelope map[string]any) {
				doc := envelope["document"].(map[string]any)
				tracking := doc["tracking"].(map[string]any)
				tracking["revision_history"] = "not-an-array"
			},
			want: "parsing JSON",
		},
		{
			name: "non-array vulnerabilities",
			mutate: func(envelope map[string]any) {
				envelope["vulnerabilities"] = map[string]any{"cve": "CVE-2024-3094"}
			},
			want: "parsing JSON",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := mutateCSAFDocument(t, tt.mutate)
			err := ValidateCSAF(doc)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tt.name)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got: %v", tt.want, err)
			}
		})
	}
}
