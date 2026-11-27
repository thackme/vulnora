// advisoryaudit creates an auditable offline PHP CVE applicability report.
// It never asserts exploitation from version ranges or from a catalog timestamp.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
)

type versionAudit struct {
	PHPVersion string                `json:"php_version"`
	Advisories []advisory.Assessment `json:"advisories"`
}
type result struct {
	CatalogPath           string              `json:"catalog_path"`
	CatalogSHA256         string              `json:"catalog_sha256"`
	Curated               int                 `json:"curated"`
	Discovered            int                 `json:"discovered"`
	Rejected              int                 `json:"rejected"`
	LastSuccessfulRefresh string              `json:"last_successful_refresh,omitempty"`
	RefreshStatus         string              `json:"refresh_status"`
	CatalogProvenance     string              `json:"catalog_provenance"`
	VendorPatchStatus     string              `json:"vendor_patch_status"`
	Exploitability        string              `json:"exploitability"`
	Assessments           []versionAudit      `json:"assessments"`
	UpstreamFixReviews    []UpstreamFixReview `json:"upstream_fix_reviews"`
}

func evaluate(path, versions string, maxAge time.Duration, now time.Time) (result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return result{}, err
	}
	db, err := advisory.Load(path)
	if err != nil {
		return result{}, err
	}
	reviews, err := reviewUpstreamReleases(db)
	if err != nil {
		return result{}, err
	}
	hash := sha256.Sum256(data)
	snap := db.Snapshot(now)
	status := "unknown"
	if last, e := time.Parse(time.RFC3339, db.LastSuccessfulRefresh); e == nil && !last.After(now) {
		status = "stale"
		if now.Sub(last) <= maxAge {
			status = "recent_recorded"
		}
	}
	out := result{CatalogPath: path, CatalogSHA256: hex.EncodeToString(hash[:]), Curated: snap.Curated, Discovered: snap.Discovered, Rejected: snap.Rejected, LastSuccessfulRefresh: db.LastSuccessfulRefresh, RefreshStatus: status,
		CatalogProvenance: "NVD refresh timestamp is local catalog metadata, not independently authenticated remote retrieval. Review vendor and distribution security notices.", VendorPatchStatus: "unverified", Exploitability: "not_established", UpstreamFixReviews: reviews}
	for _, raw := range strings.Split(versions, ",") {
		v := strings.TrimSpace(raw)
		if _, err = advisory.ParseVersion(v); err != nil {
			return result{}, fmt.Errorf("version %q: %w", v, err)
		}
		out.Assessments = append(out.Assessments, versionAudit{PHPVersion: v, Advisories: advisory.Evaluate(db, v, "offline catalog / operator-declared exact version")})
	}
	return out, nil
}
func main() {
	path := flag.String("catalog", "intelligence/php-advisories.json", "local PHP advisory catalog")
	versions := flag.String("php-versions", "8.5.4,8.5.12", "comma-separated exact PHP versions")
	output := flag.String("output", "p390-advisory-audit.json", "JSON audit output")
	age := flag.Duration("max-age", 24*time.Hour, "maximum acceptable recorded refresh age")
	requireRecent := flag.Bool("require-recent", false, "fail when local catalog has no recent recorded refresh; metadata freshness is not remote source verification")
	flag.Parse()
	if *age <= 0 {
		fmt.Fprintln(os.Stderr, "max-age must be positive")
		os.Exit(2)
	}
	res, err := evaluate(*path, *versions, *age, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *requireRecent && res.RefreshStatus != "recent_recorded" {
		fmt.Fprintln(os.Stderr, "advisory audit rejected: recorded catalog refresh is missing or stale; refresh and verify authoritative sources")
		os.Exit(1)
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err = os.WriteFile(*output, append(b, '\n'), 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Advisory audit: %d curated, %d discovered; refresh=%s; versions=%d; CVE exploitability=not_established; %s\n", res.Curated, res.Discovered, res.RefreshStatus, len(res.Assessments), *output)
}
