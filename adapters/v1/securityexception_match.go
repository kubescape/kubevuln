package v1

import (
	"context"
	"path"
	"strings"

	wlidpkg "github.com/armosec/utils-k8s-go/wlid"
	"github.com/distribution/reference"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubevuln/core/domain"
	"github.com/kubescape/kubevuln/core/ports"
	"github.com/kubescape/kubevuln/internal/tools"
	sev1beta1 "github.com/kubescape/kubevuln/pkg/securityexception/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// ExceptionTarget describes the workload/image currently being scanned. It is
// evaluated against a SecurityException's spec.match to decide whether the
// exception applies to this scan.
type ExceptionTarget struct {
	Namespace string
	Kind      string
	Name      string
	// APIGroup is the target's resolved API group. A nil pointer means the group
	// is unknown (the kind could not be resolved); an empty string "" is the core
	// group. These must stay distinct so a group-scoped exception never matches a
	// core resource or an unverified one.
	APIGroup *string
	// Image is the fully-qualified, normalized image reference (as produced by
	// tools.NormalizeReference), e.g. "docker.io/library/nginx:latest".
	Image string
	// WorkloadLabels are the labels of the workload being scanned, resolved
	// lazily and only when an exception uses match.objectSelector.
	WorkloadLabels map[string]string
	// NamespaceLabels are the labels of the workload's namespace, resolved
	// lazily and only when a ClusterSecurityException uses match.namespaceSelector.
	NamespaceLabels map[string]string
	// WorkloadLabelsResolved reports whether WorkloadLabels reflect a successful
	// lookup. When an objectSelector is in play but resolution failed (missing
	// workload, nil repo, lookup error), this stays false and matching fails
	// closed — a negative selector (DoesNotExist/NotIn) would otherwise match an
	// empty label set and wrongly suppress findings.
	WorkloadLabelsResolved bool
	// NamespaceLabelsResolved is the namespaceSelector equivalent.
	NamespaceLabelsResolved bool
}

// matchExceptionTarget reports whether spec.match applies to the given target.
//
// Semantics (per the SecurityException design doc):
//   - all specified selector types (resources, images, objectSelector,
//     namespaceSelector) must match (AND);
//   - within resources / images the entries are OR-ed;
//   - an omitted/nil selector matches everything;
//   - namespaceSelector is only meaningful on a ClusterSecurityException
//     (clusterScoped=true); on a namespaced SecurityException it is ignored,
//     since the exception is already scoped to its own namespace.
func matchExceptionTarget(match sev1beta1.ExceptionMatch, target ExceptionTarget, clusterScoped bool) bool {
	if !matchResources(match.Resources, target) {
		return false
	}
	if !matchImages(match.Images, target.Image) {
		return false
	}
	// objectSelector: when a selector is set but the workload's labels could not
	// be resolved, fail closed rather than evaluate against an empty label set.
	if match.ObjectSelector != nil {
		if !target.WorkloadLabelsResolved || !labelSelectorMatches(match.ObjectSelector, target.WorkloadLabels) {
			return false
		}
	}
	if clusterScoped && match.NamespaceSelector != nil {
		if !target.NamespaceLabelsResolved || !labelSelectorMatches(match.NamespaceSelector, target.NamespaceLabels) {
			return false
		}
	}
	return true
}

// matchResources returns true if the target matches any of the resource
// entries (OR). An empty list matches everything.
func matchResources(resources []sev1beta1.ResourceMatch, target ExceptionTarget) bool {
	if len(resources) == 0 {
		return true
	}
	for _, r := range resources {
		// An entry that constrains nothing would match every workload, defeating
		// the point of listing resources at all. CRD validation requires kind, but
		// an explicit empty kind still satisfies that, so reject it here too.
		if r.Kind == "" && r.Name == "" && r.APIGroup == "" {
			continue
		}
		if r.Kind != "" && !strings.EqualFold(r.Kind, target.Kind) {
			continue
		}
		if r.Name != "" && r.Name != target.Name {
			continue
		}
		// apiGroup is optional. When the exception pins a group, the target's
		// resolved group must equal it; if the target group is unknown (nil), the
		// exception does not apply — fail closed rather than match a resource whose
		// group was never verified. A non-nil "" is the core group and only matches
		// an exception that pins "" (or none).
		if r.APIGroup != "" && (target.APIGroup == nil || !strings.EqualFold(r.APIGroup, *target.APIGroup)) {
			continue
		}
		return true
	}
	return false
}

// matchImages returns true if the image matches any of the glob patterns (OR).
// Patterns use path.Match syntax ('*' does not cross '/'). An empty list
// matches everything; a non-empty list never matches an empty image.
//
// path.Match is a full-string match, so each pattern is tried against every
// equivalent form of the reference (see tools.ReferenceMatchForms): a pattern
// pinning a tag ("docker.io/library/nginx:1.25" or short "nginx:1.25") must still match a workload
// deployed with a digest ("docker.io/library/nginx:1.25@sha256:..."), and a
// pattern naming the bare repository ("docker.io/library/nginx" or "nginx") matches that
// repository at any tag or digest.
func matchImages(patterns []string, image string) bool {
	if len(patterns) == 0 {
		return true
	}
	if image == "" {
		return false
	}
	forms := tools.ReferenceMatchForms(image)
	for _, p := range patterns {
		pForms := expandPatternForms(p)
		for _, pf := range pForms {
			// Fail-closed on invalid path.Match patterns (e.g. malformed classes like [:-] or [bad)
			if _, err := path.Match(pf, ""); err != nil {
				continue
			}
			for _, form := range forms {
				if ok, err := path.Match(pf, form); err == nil && ok {
					return true
				}
				repo, _, _ := splitCandidateForm(form)
				if matchImagePattern(pf, form, len(repo)) {
					return true
				}
			}
		}
	}
	return false
}

// splitCandidateForm decomposes a concrete image reference form into its
// repository, tag, and digest components.
func splitCandidateForm(form string) (repo, tag, digest string) {
	if form == "" {
		return "", "", ""
	}
	repo = form
	if atIdx := strings.LastIndexByte(form, '@'); atIdx != -1 {
		afterAt := form[atIdx+1:]
		if colonIdx := strings.IndexByte(afterAt, ':'); colonIdx != -1 && len(afterAt[colonIdx+1:]) >= 32 {
			repo = form[:atIdx]
			digest = afterAt
		}
	}
	lastSlash := strings.LastIndexByte(repo, '/')
	searchStart := 0
	if lastSlash != -1 {
		searchStart = lastSlash + 1
	}
	if tagIdx := strings.IndexByte(repo[searchStart:], ':'); tagIdx != -1 {
		tagIdx += searchStart
		tag = repo[tagIdx+1:]
		repo = repo[:tagIdx]
	}
	return repo, tag, digest
}

// matchImagePattern matches pattern against candidate form following path.Match
// rules, treating repository characters (indices < repoLen in candidate)
// case-insensitively, while strictly preserving case sensitivity on tag and digest
// characters (indices >= repoLen in candidate) and preserving standard character-class semantics.
func matchImagePattern(pattern, candidate string, repoLen int) bool {
	origCandidate := candidate
Pattern:
	for len(pattern) > 0 {
		var star bool
		var chunk string
		star, chunk, pattern = scanChunk(pattern)
		if star && chunk == "" {
			// Trailing * matches the rest of the string unless it has a /.
			return !strings.Contains(candidate, "/")
		}
		// Look for match at current position.
		t, ok, err := matchChunkAt(chunk, candidate, len(origCandidate)-len(candidate), repoLen)
		if ok && (len(t) == 0 || len(pattern) > 0) {
			candidate = t
			continue
		}
		if err != nil {
			return false
		}
		if star {
			// Look for match skipping i characters.
			// Cannot skip /.
			for i := 0; i < len(candidate) && candidate[i] != '/'; i++ {
				t, ok, err := matchChunkAt(chunk, candidate[i+1:], len(origCandidate)-len(candidate[i+1:]), repoLen)
				if ok {
					if len(pattern) == 0 && len(t) > 0 {
						continue
					}
					candidate = t
					continue Pattern
				}
				if err != nil {
					return false
				}
			}
		}
		return false
	}
	return len(candidate) == 0
}

func scanChunk(pattern string) (star bool, chunk, rest string) {
	for len(pattern) > 0 && pattern[0] == '*' {
		pattern = pattern[1:]
		star = true
	}
	inrange := false
	var i int
Scan:
	for i = 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if i+1 < len(pattern) {
				i++
			}
		case '[':
			inrange = true
		case ']':
			inrange = false
		case '*':
			if !inrange {
				break Scan
			}
		}
	}
	return star, pattern[0:i], pattern[i:]
}

func matchChunkAt(chunk, s string, startPos, repoLen int) (rest string, ok bool, err error) {
	origLenS := len(s)
	for len(chunk) > 0 {
		if len(s) == 0 {
			return "", false, nil
		}
		curPos := startPos + (origLenS - len(s))
		inRepo := curPos < repoLen

		switch chunk[0] {
		case '[':
			// character class
			r := s[0]
			s = s[1:]
			chunk = chunk[1:]
			// possible negation: only '^' is negation in path.Match
			negated := false
			if len(chunk) > 0 && chunk[0] == '^' {
				negated = true
				chunk = chunk[1:]
			}
			// parse class
			match := false
			nrange := 0
			for {
				if len(chunk) > 0 && chunk[0] == ']' && nrange > 0 {
					chunk = chunk[1:]
					break
				}
				var lo, hi byte
				if len(chunk) == 0 {
					return "", false, path.ErrBadPattern
				}
				if chunk[0] == '\\' {
					chunk = chunk[1:]
					if len(chunk) == 0 {
						return "", false, path.ErrBadPattern
					}
				}
				lo = chunk[0]
				chunk = chunk[1:]
				hi = lo
				if len(chunk) >= 2 && chunk[0] == '-' && chunk[1] != ']' {
					chunk = chunk[1:]
					if chunk[0] == '\\' {
						chunk = chunk[1:]
						if len(chunk) == 0 {
							return "", false, path.ErrBadPattern
						}
					}
					hi = chunk[0]
					chunk = chunk[1:]
				}
				if lo <= r && r <= hi {
					match = true
				}
				nrange++
			}
			if match == negated {
				return "", false, nil
			}

		case '?':
			if s[0] == '/' {
				return "", false, nil
			}
			s = s[1:]
			chunk = chunk[1:]

		case '\\':
			chunk = chunk[1:]
			if len(chunk) == 0 {
				return "", false, path.ErrBadPattern
			}
			fallthrough

		default:
			c1 := chunk[0]
			c2 := s[0]
			if inRepo {
				if c1 >= 'A' && c1 <= 'Z' {
					c1 += 'a' - 'A'
				}
				if c2 >= 'A' && c2 <= 'Z' {
					c2 += 'a' - 'A'
				}
			}
			if c1 != c2 {
				return "", false, nil
			}
			s = s[1:]
			chunk = chunk[1:]
		}
	}
	return s, true, nil
}

func expandPatternForms(p string) []string {
	patterns := []string{p}
	if p == "" {
		return patterns
	}

	if !strings.Contains(p, "/") {
		repoName, _, _ := strings.Cut(p, ":")
		if repoName == "*" {
			return patterns
		}
		patterns = append(patterns, "docker.io/library/"+p)
		return appendNormalizedPattern(patterns, p)
	}

	firstSeg, _, _ := strings.Cut(p, "/")
	if !hasDomainOrWildcard(firstSeg) {
		patterns = append(patterns, "docker.io/"+p)
	}

	return appendNormalizedPattern(patterns, p)
}

func hasDomainOrWildcard(firstSeg string) bool {
	if strings.EqualFold(firstSeg, "localhost") {
		return true
	}
	for i := 0; i < len(firstSeg); i++ {
		escaped := isEscaped(firstSeg, i)
		switch firstSeg[i] {
		case '.', ':':
			// Literal domain punctuation (even if escaped like quay\.io) marks a registry domain
			return true
		case '*', '?', '[':
			// Glob wildcards only qualify as domain wildcards if unescaped
			if !escaped {
				return true
			}
		}
	}
	return false
}

func isEscaped(s string, i int) bool {
	count := 0
	for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
		count++
	}
	return count%2 != 0
}

// appendNormalizedPattern adds p's canonical reference form to patterns, when p is a
// concrete reference rather than a glob.
//
// tools.ReferenceMatchForms normalizes the scanned image but patterns were only ever
// matched literally, so a pattern naming Docker Hub in any spelling other than the
// canonical docker.io/library/... one silently matched nothing: "docker.io/nginx:1.25",
// "index.docker.io/library/nginx:1.25" and "docker.io/nginx" are all valid ways to write
// the official nginx image, and none of them matched it. The expansions above only cover
// patterns with no registry at all, which is the opposite case.
//
// A pattern containing a wildcard is not a parseable reference, so it fails here and keeps
// only the literal forms, leaving glob behaviour untouched. Nothing widens either: the
// canonical form carries the same tag and digest as p and pins the registry p named, so a
// pattern still only matches the registry it asked for (#834). See #863.
func appendNormalizedPattern(patterns []string, p string) []string {
	named, err := reference.ParseNormalizedNamed(p)
	if err != nil {
		return patterns
	}
	canonical := named.String()
	for _, existing := range patterns {
		if existing == canonical {
			return patterns
		}
	}
	return append(patterns, canonical)
}

// labelSelectorMatches evaluates a standard Kubernetes label selector against a
// label set. A nil selector matches everything; an invalid selector matches
// nothing (fail-closed, so a malformed exception never silently suppresses
// findings).
func labelSelectorMatches(sel *metav1.LabelSelector, lbls map[string]string) bool {
	if sel == nil {
		return true
	}
	selector, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return false
	}
	return selector.Matches(labels.Set(lbls))
}

// rawNameFromWlid extracts the resource name segment from a wlid without wlidpkg.GetNameFromWlid's
// unwanted transform: in the pinned utils-k8s-go v0.0.35, that helper runs the name segment
// through GetK8SKindFronList (meant for the kind segment), which title-cases any segment that
// happens to match a known Kubernetes kind list entry — so a Deployment literally named "service"
// comes back as "Service". Exception matching (and the label lookups fed by this target) need the
// exact name Kubernetes has, so this reads the same wlid segment RestoreMicroserviceIDs already
// parses without running it through that transform.
func rawNameFromWlid(wlid string) string {
	r := wlidpkg.RestoreMicroserviceIDs(wlid)
	if len(r) >= 4 {
		return r[3]
	}
	return ""
}

// ExceptionNamespace returns the namespace whose SecurityExceptions apply to workload.
func ExceptionNamespace(workload domain.ScanCommand) string {
	namespace := wlidpkg.GetNamespaceFromWlid(workload.Wlid)
	if namespace == "host" && strings.EqualFold(wlidpkg.GetKindFromWlid(workload.Wlid), "host") && wlidpkg.IsWlidValid(workload.Wlid) == nil {
		// Host WLIDs have a synthetic namespace; namespaced policies live
		// alongside the ContainerProfile in its actual namespace.
		if profileNamespace, ok := workload.Args[domain.ArgsNamespace].(string); ok && profileNamespace != "" {
			return profileNamespace
		}
	}
	return namespace
}

// BuildExceptionTarget assembles the ExceptionTarget for the workload in the
// scan context. Workload and namespace labels are resolved through repo only
// when at least one exception actually uses objectSelector/namespaceSelector,
// to avoid extra API calls on the common path.
func BuildExceptionTarget(ctx context.Context, workload domain.ScanCommand, exceptions []sev1beta1.SecurityException, clusterExceptions []sev1beta1.ClusterSecurityException, repo ports.SecurityExceptionRepository) ExceptionTarget {
	namespace := ExceptionNamespace(workload)
	kind := wlidpkg.GetKindFromWlid(workload.Wlid)
	name := rawNameFromWlid(workload.Wlid)

	target := ExceptionTarget{
		Namespace: namespace,
		Kind:      kind,
		Name:      name,
		Image:     workload.ImageTagNormalized,
	}

	// Best-effort resolution of the workload's API group for apiGroup matching.
	// If the resource map is not initialized (e.g. offline), apiGroup matching
	// is simply skipped.
	if kind != "" {
		if gvr, err := k8sinterface.GetGroupVersionResource(kind); err == nil {
			group := gvr.Group
			target.APIGroup = &group
		}
	}

	if repo == nil {
		return target
	}

	// Labels are resolved only when a selector actually needs them. A failed
	// resolution leaves the corresponding *Resolved flag false so the selector
	// fails closed in matchExceptionTarget.
	if UsesObjectSelector(exceptions, clusterExceptions) && namespace != "" && kind != "" && name != "" {
		labelNamespace, labelKind := namespace, kind
		profileNamespace, _ := workload.Args[domain.ArgsNamespace].(string)
		if profileNamespace != "" && strings.EqualFold(kind, "host") &&
			wlidpkg.IsWlidValid(workload.Wlid) == nil &&
			workload.Wlid == "wlid://cluster-"+wlidpkg.GetClusterFromWlid(workload.Wlid)+"/namespace-host/host-"+name {
			// The host identity refers to a real cluster-scoped Node. The
			// profile's labels are metadata, not the Node's objectSelector labels.
			labelNamespace, labelKind = "", "Node"
		}
		if lbls, err := repo.GetWorkloadLabels(ctx, labelNamespace, labelKind, name); err != nil {
			logger.L().Ctx(ctx).Warning("failed to resolve workload labels for SecurityException objectSelector; exception will not apply to this workload",
				helpers.Error(err), helpers.String("namespace", namespace), helpers.String("kind", kind), helpers.String("name", name))
		} else {
			target.WorkloadLabels = lbls
			target.WorkloadLabelsResolved = true
		}
	}

	if UsesNamespaceSelector(clusterExceptions) && namespace != "" {
		if lbls, err := repo.GetNamespaceLabels(ctx, namespace); err != nil {
			logger.L().Ctx(ctx).Warning("failed to resolve namespace labels for ClusterSecurityException namespaceSelector; exception will not apply to this namespace",
				helpers.Error(err), helpers.String("namespace", namespace))
		} else {
			target.NamespaceLabels = lbls
			target.NamespaceLabelsResolved = true
		}
	}

	return target
}

// UsesObjectSelector reports whether any of the given exceptions targets workloads by
// objectSelector. Such exceptions fail closed when the workload's labels cannot be
// resolved, making the merged exception set incomplete.
func UsesObjectSelector(exceptions []sev1beta1.SecurityException, clusterExceptions []sev1beta1.ClusterSecurityException) bool {
	for i := range exceptions {
		if exceptions[i].Spec.Match.ObjectSelector != nil {
			return true
		}
	}
	for i := range clusterExceptions {
		if clusterExceptions[i].Spec.Match.ObjectSelector != nil {
			return true
		}
	}
	return false
}

// UsesNamespaceSelector reports whether any of the given cluster exceptions targets
// namespaces by namespaceSelector. Such exceptions fail closed when the namespace's
// labels cannot be resolved, making the merged exception set incomplete.
func UsesNamespaceSelector(clusterExceptions []sev1beta1.ClusterSecurityException) bool {
	for i := range clusterExceptions {
		if clusterExceptions[i].Spec.Match.NamespaceSelector != nil {
			return true
		}
	}
	return false
}
