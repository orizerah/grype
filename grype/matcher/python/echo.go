package python

import (
	"fmt"
	"regexp"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/internal"
	"github.com/anchore/grype/grype/matcher/internal/result"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
)

// echoPatchedVersionMarker matches the PEP 440 local-version segment Echo adds
// to its patched python packages (e.g. "5.2.1+echo.1"). When this marker is
// present on an installed package, the python matcher also searches the
// "Echo:PyPi" ecosystem so Echo's vulnerability records are considered, and
// uses Echo's records to suppress upstream CVEs/GHSAs Echo has backported.
// Non-Echo Python installs are unaffected: no marker, no extra work.
var echoPatchedVersionMarker = regexp.MustCompile(`\+echo\.\d+`)

const echoPythonEcosystem = "Echo:PyPi"

func hasEchoPatchMarker(v string) bool {
	return echoPatchedVersionMarker.MatchString(v)
}

// matchEchoPython surfaces Echo vulnerability records that affect the installed
// version (i.e., installed < Echo fix).
func matchEchoPython(store vulnerability.Provider, p pkg.Package, matcherType match.MatcherType) ([]match.Match, []match.IgnoreFilter, error) {
	var matches []match.Match
	var ignored []match.IgnoreFilter

	for _, packageName := range store.PackageSearchNames(p) {
		nameMatches, nameIgnores, err := matchEchoByName(store, p, packageName, matcherType)
		if err != nil {
			return nil, nil, err
		}
		matches = append(matches, nameMatches...)
		ignored = append(ignored, nameIgnores...)
	}
	return matches, ignored, nil
}

func matchEchoByName(vp vulnerability.Provider, p pkg.Package, packageName string, matcherType match.MatcherType) ([]match.Match, []match.IgnoreFilter, error) {
	provider := result.NewProvider(vp, p, matcherType)
	criteria := []vulnerability.Criteria{
		search.ByExactEcosystem(echoPythonEcosystem),
		search.ByPackageName(packageName),
		internal.OnlyQualifiedPackages(p),
		internal.OnlyVulnerableVersions(version.New(p.Version, pkg.VersionFormat(p))),
		internal.OnlyNonWithdrawnVulnerabilities(),
	}
	disclosures, err := provider.FindResults(criteria...)
	if err != nil {
		return nil, nil, fmt.Errorf("echo matcher failed to fetch disclosures for %q: %w", p.Name, err)
	}
	return disclosures.ToMatches(), nil, nil
}

// echoSuppressionIDs returns the set of upstream CVE/GHSA identifiers that
// Echo has backported a fix for AND the installed version is at-or-above the
// Echo fix. Callers use this to drop upstream matches that Echo has already
// patched on this system.
//
// We query every Echo:PyPi record for the package — not just versions matching
// the installed package — then keep those whose fix version is <= installed.
// Each such record's aliases (originally Echo's `upstream` field) are added to
// the suppression set.
func echoSuppressionIDs(store vulnerability.Provider, p pkg.Package) (*strset.Set, error) {
	installed := version.New(p.Version, pkg.VersionFormat(p))
	suppressed := strset.New()

	for _, packageName := range store.PackageSearchNames(p) {
		records, err := findAllEchoRecords(store, p, packageName)
		if err != nil {
			return nil, err
		}
		for _, v := range records {
			if !echoFixApplied(v, installed) {
				continue
			}
			for _, related := range v.RelatedVulnerabilities {
				if related.ID == "" {
					continue
				}
				suppressed.Add(related.ID)
			}
		}
	}
	return suppressed, nil
}

func findAllEchoRecords(vp vulnerability.Provider, p pkg.Package, packageName string) ([]vulnerability.Vulnerability, error) {
	criteria := []vulnerability.Criteria{
		search.ByExactEcosystem(echoPythonEcosystem),
		search.ByPackageName(packageName),
		internal.OnlyQualifiedPackages(p),
		internal.OnlyNonWithdrawnVulnerabilities(),
	}
	vulns, err := vp.FindVulnerabilities(criteria...)
	if err != nil {
		return nil, fmt.Errorf("echo matcher failed to enumerate records for %q: %w", p.Name, err)
	}
	return vulns, nil
}

// echoFixApplied reports whether the installed package version is at or above
// the Echo record's fix version. An Echo record with no fix version is not
// usable as a suppression source.
func echoFixApplied(v vulnerability.Vulnerability, installed *version.Version) bool {
	fixVersions := v.Fix.Versions
	if len(fixVersions) == 0 {
		return false
	}
	for _, fixRaw := range fixVersions {
		if fixRaw == "" {
			continue
		}
		fixVer := version.New(fixRaw, installed.Format)
		cmp, err := installed.Compare(fixVer)
		if err != nil {
			continue
		}
		if cmp >= 0 {
			return true
		}
	}
	return false
}

// dropSuppressedMatches removes any match whose primary ID is in the
// suppression set.
func dropSuppressedMatches(matches []match.Match, suppressed *strset.Set) []match.Match {
	if suppressed == nil || suppressed.Size() == 0 {
		return matches
	}
	out := matches[:0]
	for _, m := range matches {
		if suppressed.Has(m.Vulnerability.ID) {
			continue
		}
		out = append(out, m)
	}
	return out
}
