package osv

import (
	"fmt"
	"sort"
	"strings"

	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/osvmodel"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/db/v6/name"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/syft/syft/pkg"
)

// echoStrategy handles ECHO-* records from Echo's OSV advisory feed. Echo ships
// patched rebuilds of upstream language packages (e.g. pip at 25.2+echo.1) and
// publishes ECHO-* records describing the version where the backported fix
// lands. These are *advisories* (NAK semantics): they suppress the upstream
// disclosure on packages where the echo fix has landed, so an echo-patched
// build isn't reported as a false positive.
//
// Echo-specific decisions:
//   - The ID prefix is "ECHO-" (matched case-insensitively, since provider
//     workspace identifiers are lower-cased).
//   - CVEs are in `aliases` directly (the upstream CVE plus its GHSA); no
//     `related` augmentation. The same alias set rides on both the vulnerability
//     blob and each UnaffectedPackageHandle so the language matcher's NAK
//     intersection works across the CVE and GHSA identities.
//   - Ecosystem is "Echo:<lang>" (e.g. "Echo:PyPi", "Echo:Npm"); the language
//     suffix selects the grype package type, and the stored ecosystem is
//     canonicalized to that type's string ("python", "npm") so the language
//     matchers find these records. PURLs are present but the ecosystem suffix is
//     the authoritative type signal, mirroring rootio.
//   - Unaffected ranges come from the shared OSV inversion (">= <fix>"), so a
//     build at or above the echo fix version is treated as patched.
//   - Ecosystems the transformer hasn't been taught about are skipped with a
//     warning rather than coerced, so upstream drift stays visible.
//   - ADVISORY-type references get their refID set to the record ID.
type echoStrategy struct{}

func (echoStrategy) Matches(id string) bool {
	return strings.HasPrefix(strings.ToUpper(id), "ECHO-")
}

func (echoStrategy) Transform(vuln unmarshal.OSVVulnerability, state provider.State) ([]data.Entry, error) {
	severities, err := getSeverities(vuln)
	if err != nil {
		return nil, fmt.Errorf("unable to obtain severities: %w", err)
	}

	in := []any{
		db.VulnerabilityHandle{
			Name:          vuln.ID,
			ProviderID:    state.Provider,
			Provider:      provider.Model(state),
			Status:        db.VulnerabilityActive,
			ModifiedDate:  &vuln.Modified,
			PublishedDate: &vuln.Published,
			BlobValue: &db.VulnerabilityBlob{
				ID:          vuln.ID,
				Description: vuln.Details,
				References:  echoReferences(vuln),
				Aliases:     vuln.Aliases,
				Severities:  severities,
			},
		},
	}

	for _, uph := range echoUnaffectedPackages(vuln) {
		in = append(in, uph)
	}
	return transformers.NewEntries(in...), nil
}

func echoReferences(vuln unmarshal.OSVVulnerability) []db.Reference {
	var refs []db.Reference
	for _, ref := range vuln.References {
		refID := ""
		if ref.Type == osvmodel.ReferenceAdvisory {
			refID = vuln.ID
		}
		refs = append(refs, db.Reference{
			ID:   refID,
			URL:  ref.URL,
			Tags: []string{string(ref.Type)},
		})
	}
	return refs
}

func echoUnaffectedPackages(vuln unmarshal.OSVVulnerability) []db.UnaffectedPackageHandle {
	if len(vuln.Affected) == 0 {
		return nil
	}
	var uphs []db.UnaffectedPackageHandle
	for _, affected := range vuln.Affected {
		ecosystem := affected.Package.Ecosystem
		pkgType := echoPackageType(ecosystem)
		if pkgType == "" {
			// Echo ships occasional records for ecosystems the transformer
			// hasn't been taught about. Storing them would emit DB entries the
			// matcher can't use; skip with a warning so the drift is visible.
			log.WithFields("id", vuln.ID, "ecosystem", ecosystem, "package", affected.Package.Name).
				Warn("echo record uses an unsupported ecosystem; skipping (add a case to echoPackageType to enable)")
			continue
		}

		var ranges []db.Range
		for _, r := range affected.Ranges {
			ranges = append(ranges, getGrypeUnaffectedRangesFromRange(r, defaultRangeType(r.Type))...)
		}
		if len(ranges) == 0 {
			// No fixed version means there is no echo-patched build to mark
			// unaffected; a rangeless handle would suppress the upstream
			// disclosure on every version, so skip with a warning instead.
			log.WithFields("id", vuln.ID, "ecosystem", ecosystem, "package", affected.Package.Name).
				Warn("echo record has no fixed version; skipping (nothing to mark unaffected)")
			continue
		}

		uphs = append(uphs, db.UnaffectedPackageHandle{
			Package: echoPackage(affected.Package, pkgType),
			BlobValue: &db.PackageBlob{
				CVEs:   vuln.Aliases,
				Ranges: ranges,
			},
		})
	}
	sort.Sort(internal.ByUnaffectedPackage(uphs))
	return uphs
}

// echoPackageType resolves the grype package type from the OSV ecosystem
// string. Echo language ecosystems are prefixed with `Echo:`:
//
//   - "Echo:PyPi"  → python
//   - "Echo:Npm"   → npm
//
// Inputs without the `Echo:` prefix (or with a language the transformer hasn't
// been taught about) return empty; the caller skips them with a warning.
func echoPackageType(ecosystem string) pkg.Type {
	rest, ok := strings.CutPrefix(ecosystem, "Echo:")
	if !ok || rest == "" {
		return ""
	}
	switch strings.ToLower(rest) {
	case "pypi", "python", "pip":
		return pkg.PythonPkg
	case "npm":
		return pkg.NpmPkg
	}
	return ""
}

// echoPackage builds the db.Package, canonicalizing the ecosystem to the grype
// package-type string (e.g. "Echo:PyPi" → "python") so the language matchers
// query it, and normalizing the name per the package type (PEP 503 for python).
func echoPackage(p osvmodel.Package, pkgType pkg.Type) *db.Package {
	return &db.Package{
		Ecosystem: pkgType.String(),
		Name:      name.Normalize(p.Name, pkgType),
	}
}
