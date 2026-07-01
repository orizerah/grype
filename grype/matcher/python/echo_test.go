package python

import (
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Echo distributes patched rebuilds of upstream PyPI packages (e.g. pip at
// 25.2+echo.1) and publishes ECHO-* OSV advisories declaring the echo-patched
// build unaffected. grype's OSV echoStrategy ingests these as
// UnaffectedPackageHandle rows (state "fixed", exact "= 25.2+echo.1" match,
// upstream CVE/GHSA as aliases) in the "echo-osv:language:python" namespace.
//
// The python matcher's NAK path (search.ForUnaffected) then intersects them
// with regular disclosures by alias, so an echo-patched build has the upstream
// advisory overridden - removed from matches and surfaced as an
// "UnaffectedPackageEntry" ignore instead.
//
// The "echo-vex" fixture pairs:
//
//	github:python/GHSA-6vgw-5pg2-w6jp  pip < 25.3 (CVE-2026-1703) - upstream disclosure
//	echo-osv/ECHO-7db2-03aa-5591       pip = 25.2+echo.1 fixed     - echo NAK, aliases the GHSA/CVE
//
// The echo record is the real record from the echo-osv vunnel cache; the github
// disclosure is a fabricated upstream advisory whose range is wide enough that
// 25.2+echo.1 would be a false positive without the override.
const (
	echoUpstreamGHSA   = "GHSA-6vgw-5pg2-w6jp"
	echoUpstreamCVE    = "CVE-2026-1703"
	echoAdvisoryID     = "ECHO-7db2-03aa-5591"
	echoPatchedVersion = "25.2+echo.1"
	unaffectedRule     = "UnaffectedPackageEntry"
)

// TestEchoOverride_UnpatchedStillFlagged confirms the override is scoped: a
// plain pip below the upstream fix (no echo rebuild) still matches the upstream
// GHSA. The echo NAK's exact "= 25.2+echo.1" constraint does not cover 25.1, so
// nothing is suppressed.
func TestEchoOverride_UnpatchedStillFlagged(t *testing.T) {
	dbtest.DBs(t, "echo-vex").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := NewPythonMatcher(MatcherConfig{})
		p := dbtest.NewPackage("pip", "25.1", syftPkg.PythonPkg).
			WithLanguage(syftPkg.Python).
			WithPURL("pkg:pypi/pip@25.1").
			Build()

		findings := db.Match(t, matcher, p)
		findings.SelectMatch(echoUpstreamGHSA).
			InNamespace("github:language:python").
			SelectDetailByType(match.ExactDirectMatch).
			AsEcosystemSearch("<25.3 (python)")
	})
}

// TestEchoOverride_PatchedBuildSuppressed is the core case: the echo-patched
// pip 25.2+echo.1 has the upstream GHSA overridden - zero matches, and the
// echo NAK emits one UnaffectedPackageEntry ignore per alias (the echo advisory
// ID, the upstream CVE, and the upstream GHSA), all keyed to the scanned
// package coordinates so VEX consumers can carry the suppression forward.
func TestEchoOverride_PatchedBuildSuppressed(t *testing.T) {
	dbtest.DBs(t, "echo-vex").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := NewPythonMatcher(MatcherConfig{})
		p := dbtest.NewPackage("pip", echoPatchedVersion, syftPkg.PythonPkg).
			WithLanguage(syftPkg.Python).
			WithPURL("pkg:pypi/pip@" + echoPatchedVersion).
			Build()

		findings := db.Match(t, matcher, p)
		ignores := findings.Ignores()
		// the echo advisory's own ID
		ignores.SelectIgnoreRule(unaffectedRule, echoAdvisoryID).
			ForPackage("pip", echoPatchedVersion).
			IncludesAliases()
		// fanned-out alias entries that override the upstream disclosure
		ignores.SelectIgnoreRule(unaffectedRule, echoUpstreamCVE).
			ForPackage("pip", echoPatchedVersion).
			IncludesAliases()
		ignores.SelectIgnoreRule(unaffectedRule, echoUpstreamGHSA).
			ForPackage("pip", echoPatchedVersion).
			IncludesAliases()
	})
}
