package osv

import (
	"testing"

	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/syft/syft/pkg"
)

// TestEchoTransform exercises the echo strategy end-to-end against a real
// echo-osv record (pip patched at 25.2+echo.1). Echo language records are
// *unaffected* (NAK/VEX) statements: the strategy emits an
// UnaffectedPackageHandle keyed to the exact echo fix version (state "fixed",
// upstream CVE/GHSA as aliases), in the canonicalized "python" ecosystem, so
// the python matcher's NAK path can override the upstream disclosure on the
// echo-patched build.
func TestEchoTransform(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-PyPi-pip-CVE-2026-1703.json")
	require.Len(t, vulns, 1, "fixture should contain exactly one vulnerability")

	vuln := vulns[0]
	require.True(t, echoStrategy{}.Matches(vuln.ID), "ID prefix should match the echo strategy")

	entries, err := Transform(vuln, inputProviderState())
	require.NoError(t, err)
	require.Len(t, entries, 1, "one RelatedEntries wrapping the vuln + unaffected handle")

	rel, ok := entries[0].Data.(transformers.RelatedEntries)
	require.True(t, ok, "entry data should be RelatedEntries")

	require.NotNil(t, rel.VulnerabilityHandle)
	require.Equal(t, "ECHO-7db2-03aa-5591", rel.VulnerabilityHandle.Name)
	require.NotNil(t, rel.VulnerabilityHandle.BlobValue)
	require.Equal(t, []string{"CVE-2026-1703", "GHSA-6vgw-5pg2-w6jp"}, rel.VulnerabilityHandle.BlobValue.Aliases)

	require.Len(t, rel.Related, 1, "echo emits exactly one unaffected package handle for this fixture")
	uph, ok := rel.Related[0].(db.UnaffectedPackageHandle)
	require.True(t, ok, "related entry must be UnaffectedPackageHandle (NAK/VEX override), not AffectedPackageHandle")

	require.NotNil(t, uph.Package)
	require.Equal(t, "pip", uph.Package.Name)
	require.Equal(t, "python", uph.Package.Ecosystem,
		"ecosystem must canonicalize from Echo:PyPi to the python package-type string so the python matcher finds it")

	require.NotNil(t, uph.BlobValue)
	require.Contains(t, uph.BlobValue.CVEs, "CVE-2026-1703",
		"unaffected CVEs must include the upstream CVE so the NAK intersection overrides the upstream disclosure")
	require.Contains(t, uph.BlobValue.CVEs, "GHSA-6vgw-5pg2-w6jp")

	require.Len(t, uph.BlobValue.Ranges, 1)
	r := uph.BlobValue.Ranges[0]
	require.Equal(t, ">= 25.2+echo.1", r.Version.Constraint,
		"unaffected range must cover the echo-patched build and later (versions at or above the echo fix are patched)")
	require.NotNil(t, r.Fix)
	require.Equal(t, db.FixedStatus, r.Fix.State)
	require.Equal(t, "25.2+echo.1", r.Fix.Version)
	require.NotNil(t, r.Fix.Detail, "fix availability date from database_specific should be carried through")
	require.NotNil(t, r.Fix.Detail.Available)
}

// TestEchoStrategy_Matches pins the ID-prefix dispatch. Echo record IDs are
// "ECHO-*"; the match is case-insensitive because provider workspace
// identifiers are lower-cased. Other providers' prefixes must not match.
func TestEchoStrategy_Matches(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{"ECHO-7db2-03aa-5591", true},
		{"echo-7db2-03aa-5591", true},
		{"ALSA-2025:7467", false},
		{"BIT-apache-2020-11984", false},
		{"ROOT-APP-PYPI-CVE-2025-30473", false},
		{"CVE-2026-1703", false},
		{"GHSA-6vgw-5pg2-w6jp", false},
		{"nonsense", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			require.Equal(t, tt.want, echoStrategy{}.Matches(tt.id))
		})
	}
}

// TestEchoPackageType pins the ecosystem → grype package-type mapping. Echo
// language ecosystems are "Echo:<lang>"; unknown or unprefixed ecosystems
// return the empty type so the caller skips them with a warning rather than
// silently coercing upstream drift.
func TestEchoPackageType(t *testing.T) {
	tests := []struct {
		ecosystem string
		want      pkg.Type
	}{
		{"Echo:PyPi", pkg.PythonPkg},
		{"Echo:pypi", pkg.PythonPkg},
		{"Echo:python", pkg.PythonPkg},
		{"Echo:Npm", pkg.NpmPkg},
		{"Echo:npm", pkg.NpmPkg},
		{"Echo:Maven", ""}, // not yet supported
		{"Echo", ""},       // distro ecosystem, no language suffix
		{"PyPI", ""},       // missing Echo: prefix
		{"", ""},           // empty
	}
	for _, tt := range tests {
		t.Run(tt.ecosystem, func(t *testing.T) {
			require.Equal(t, tt.want, echoPackageType(tt.ecosystem))
		})
	}
}
