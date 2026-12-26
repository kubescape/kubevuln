package vexbatch

import (
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	grypevex "github.com/anchore/grype/grype/vex/openvex"
	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/openvex/go-vex/pkg/vex"
)

// Use a content address plus a JSON pointer even when a statement has no
// @id. Never publish a feed URL (which can carry query parameters) or a
// scanner-local file name.
func (d Document) reference() (string, error) {
	digest := d.Digest
	if digest == "" {
		data, err := os.ReadFile(d.Path)
		if err != nil {
			return "", err
		}
		digest = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	prefix := ""
	if d.SourceName != "" {
		prefix = d.SourceNamespace + "/" + d.SourceName + "@"
	}
	return prefix + "sha256:" + digest, nil
}

// Grype returns a status and justification, but drops the identity of the
// statement it used. Attribute only new suppressions from this format. A
// later format may have restored some of the previous group's findings.
func attribute(group []Document, ctx *pkg.Context, ignored []match.IgnoredMatch, prior map[match.Fingerprint]bool) error {
	pending := match.NewMatches()
	rules := map[match.Fingerprint]*match.IgnoreRule{}
	for _, m := range ignored {
		if prior[m.Fingerprint()] {
			continue
		}
		for i := range m.AppliedIgnoreRules {
			rule := &m.AppliedIgnoreRules[i]
			if rule.Namespace == "vex" && rule.VexStatus != "" && rule.Reason == "" {
				pending.Add(m.Match)
				rules[m.Fingerprint()] = rule
			}
		}
	}
	if len(rules) == 0 {
		return nil
	}
	if group[0].Format == FormatOpenVEX {
		return attributeOpenVEX(group, ctx, &pending, rules)
	}
	return attributeCSAF(group, &pending, rules)
}

// Run Grype's own product, subcomponent and timestamp selection on a separate
// in-memory copy of just the ignored findings. Without custom ignore rules,
// Grype echoes the justification verbatim. Using a locator there on the copy
// lets us identify the winning statement without changing the real assessment.
func attributeOpenVEX(group []Document, ctx *pkg.Context, pending *match.Matches, rules map[match.Fingerprint]*match.IgnoreRule) error {
	var docs []*vex.VEX
	for _, d := range group {
		doc, err := vex.Open(d.Path)
		if err != nil {
			return err
		}
		ref, err := d.reference()
		if err != nil {
			return err
		}
		for i := range doc.Statements {
			doc.Statements[i].Justification = vex.Justification(fmt.Sprintf("%s#/statements/%d", ref, i))
		}
		docs = append(docs, doc)
	}
	merged, err := vex.MergeDocuments(docs)
	if err != nil {
		return err
	}
	_, traced, err := grypevex.New().FilterMatches(merged, nil, ctx, pending, nil)
	if err != nil {
		return err
	}
	for _, m := range traced {
		rule := rules[m.Fingerprint()]
		if rule != nil && len(m.AppliedIgnoreRules) == 1 && m.AppliedIgnoreRules[0].VexStatus == rule.VexStatus {
			rule.Reason = m.AppliedIgnoreRules[0].VexJustification
			delete(rules, m.Fingerprint())
		}
	}
	if len(rules) != 0 {
		return fmt.Errorf("could not attribute %d OpenVEX matches", len(rules))
	}
	return nil
}

// Grype orders CSAF advisories by descending current_release_date, keeping
// input order for ties. Its product comparison is exact package URL equality.
func attributeCSAF(group []Document, pending *match.Matches, rules map[match.Fingerprint]*match.IgnoreRule) error {
	type advisory struct {
		doc      *csaf.Advisory
		released time.Time
		ref      string
	}
	var docs []advisory
	for _, d := range group {
		doc, err := csaf.LoadAdvisory(d.Path)
		if err != nil {
			return err
		}
		ref, err := d.reference()
		if err != nil {
			return err
		}
		var released time.Time
		if date := doc.Document.Tracking.CurrentReleaseDate; date != nil {
			released, _ = time.Parse(time.RFC3339, *date)
		}
		docs = append(docs, advisory{doc, released, ref})
	}
	slices.SortStableFunc(docs, func(a, b advisory) int { return b.released.Compare(a.released) })
	for _, m := range pending.Sorted() {
		rule := rules[m.Fingerprint()]
		for _, doc := range docs {
			if index := csafStatement(doc.doc, m, rule.VexStatus); index >= 0 {
				rule.Reason = fmt.Sprintf("%s#/vulnerabilities/%d", doc.ref, index)
				break
			}
		}
		if rule.Reason == "" {
			return fmt.Errorf("could not attribute CSAF match for %s", m.Vulnerability.ID)
		}
	}
	return nil
}

func csafStatement(doc *csaf.Advisory, m match.Match, status string) int {
	for i, v := range doc.Vulnerabilities {
		if v == nil || v.CVE == nil || string(*v.CVE) != m.Vulnerability.ID || v.ProductStatus == nil {
			continue
		}
		candidates := []*csaf.Products{v.ProductStatus.KnownNotAffected}
		if status == "fixed" {
			candidates = []*csaf.Products{v.ProductStatus.Fixed, v.ProductStatus.FirstFixed}
		}
		for _, products := range candidates {
			if products == nil {
				continue
			}
			for _, id := range *products {
				if id == nil {
					continue
				}
				for _, h := range doc.ProductTree.CollectProductIdentificationHelpers(*id) {
					if h != nil && h.PURL != nil && string(*h.PURL) == m.Package.PURL {
						return i
					}
				}
			}
		}
	}
	return -1
}
