package scanner

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/thackme/vulnora/internal/advisory"
	"github.com/thackme/vulnora/internal/assessment"
)

// This file holds DETECTION-ONLY checks for two critical, PHP-specific CVEs:
//
//   - CVE-2024-4577  PHP-CGI argument injection on Windows (CWE-78)
//   - CVE-2017-9841  PHPUnit eval-stdin.php code injection   (CWE-94)
//
// Both checks read evidence the scan already holds (version banners, server
// headers, phpinfo SAPI rows, crawled URLs) plus, for PHPUnit, two static
// Composer metadata files. They never send a crafted argument, never send a
// request body to eval-stdin.php, and never try to execute anything. Their
// findings are therefore "potential": the affected version or reachable path
// was detected, but live exploitation was NOT confirmed by the tool.

const (
	cve20244577ID      = "CVE-2024-4577"
	cve20244577VulnID  = "php.cve_2024_4577_php_cgi_argument_injection"
	cve20179841ID      = "CVE-2017-9841"
	cve20179841VulnID  = "php.cve_2017_9841_phpunit_eval_stdin"
	notConfirmedStatus = "detected_not_exploitation_confirmed"
)

// detectionOnlyNote is appended to every finding description so the report
// can never be read as a confirmed exploit.
const detectionOnlyNote = "Detected by version/path evidence only; Vulnora does not attempt or confirm live exploitation of this CVE."

func publishedCritical(id string) *assessment.CVSSRating {
	return &assessment.CVSSRating{
		Version:    "3.1",
		Vector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Score:      9.8,
		Source:     "https://nvd.nist.gov/vuln/detail/" + id,
		RatingType: "published_advisory_reference",
		Assumptions: "Published NVD base score for the CVE. It describes the vulnerability, " +
			"not a verified impact on this target; exploitation was not attempted.",
	}
}

// ---------------------------------------------------------------------------
// CVE-2024-4577: affected PHP version + Windows host (+ CGI SAPI if disclosed)
// ---------------------------------------------------------------------------

var (
	windowsServerToken = regexp.MustCompile(`(?i)\b(win32|win64|windows|microsoft-iis)\b`)
	phpinfoSystemRow   = regexp.MustCompile(`(?is)<td class="e">\s*System\s*</td>\s*<td class="v">\s*Windows NT\b`)
	windowsDrivePath   = regexp.MustCompile(`(?i)\bin\s+[a-z]:\\[^\r\n<>]{1,240}\.php\s+on line\s+[0-9]+\b`)
)

// windowsHostSignals lists passive indications that the target runs on
// Windows. Values are described, never copied, so banners stay out of evidence.
func windowsHostSignals(responses map[string]Response) []string {
	found := map[string]bool{}
	for _, r := range responses {
		for _, v := range r.Header.Values("Server") {
			if windowsServerToken.MatchString(v) {
				found["Server header names a Windows platform or IIS"] = true
			}
		}
		if phpinfoSystemRow.MatchString(r.Body) && len(verifyPHPInfo(r)) != 0 {
			found["phpinfo System row reports Windows NT"] = true
		}
		if windowsDrivePath.MatchString(phpDiagnosticTags.ReplaceAllString(r.Body, "")) {
			found["PHP diagnostic disclosed a Windows drive-letter path (value redacted)"] = true
		}
	}
	out := make([]string, 0, len(found))
	for s := range found {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// cve20244577VersionAffected reports whether an exact observed PHP version is
// in the upstream affected range. Branches older than 8.1 are end-of-life,
// were never fixed upstream and are treated as affected; 8.4+ is not.
func cve20244577VersionAffected(version string, assessments []advisory.Assessment) (bool, string) {
	v, err := advisory.ParseVersion(version)
	if err != nil {
		return false, ""
	}
	for _, a := range assessments {
		if a.ID == cve20244577ID && a.VersionStatus == "upstream_affected_range" {
			return true, "PHP " + version + " predates the upstream CVE-2024-4577 fix for its branch"
		}
	}
	if v[0] < 8 || (v[0] == 8 && v[1] == 0) {
		return true, "PHP " + version + " is on an end-of-life branch that never received an upstream CVE-2024-4577 fix"
	}
	return false, ""
}

// phpCGIArgumentInjectionFindings combines the version evaluation with passive
// host and SAPI evidence. Nothing here sends a request.
func phpCGIArgumentInjectionFindings(target string, version VersionEvidence, assessments []advisory.Assessment, runtime []RuntimeEvidence, responses map[string]Response) []Finding {
	if version.Status != "observed" {
		return nil
	}
	affected, versionReason := cve20244577VersionAffected(version.Version, assessments)
	if !affected {
		return nil
	}
	windows := windowsHostSignals(responses)
	if len(windows) == 0 {
		// Version alone is already reported by the advisory review; without a
		// Windows signal there is no basis for a CVE-specific finding.
		return nil
	}
	cgi := "not disclosed"
	unverified := []string{
		"Whether the query string reaches php-cgi as command-line arguments (direct CGI mode)",
		"Whether the Windows system code page applies the Best-Fit hyphen mapping",
		"Whether the vendor build includes a backported fix",
	}
	for _, rt := range runtime {
		if rt.SAPI == "cgi/fastcgi" {
			cgi = "phpinfo disclosed Server API cgi/fastcgi (php-cgi binary in use)"
		}
	}
	if cgi == "not disclosed" {
		unverified = append([]string{"Whether PHP runs through php-cgi at all (Server API not disclosed)"}, unverified...)
	}
	evidence := fmt.Sprintf("%s; Windows host signals: %s; CGI evidence: %s. Unverified: %s. Live exploitation not attempted.",
		versionReason, strings.Join(windows, "; "), cgi, strings.Join(unverified, "; "))
	return []Finding{{
		RuleID:               "php-cve-2024-4577-detection",
		VulnerabilityID:      cve20244577VulnID,
		Name:                 "CVE-2024-4577 PHP-CGI argument injection exposure (detected, not exploited)",
		Severity:             "critical",
		Status:               "potential",
		URL:                  redactedURL(target),
		Area:                 "R5 Command execution (CVE-2024-4577)",
		Evidence:             evidence,
		ExploitabilityStatus: notConfirmedStatus,
		CVSS:                 publishedCritical(cve20244577ID),
		Description: "The observed PHP version is affected by CVE-2024-4577 and the host shows Windows signals. On Windows with PHP in CGI mode, " +
			"Best-Fit character conversion can let request data be read as php-cgi options, leading to remote code execution. " + detectionOnlyNote,
		Remediation: "Upgrade PHP to 8.1.29, 8.2.20, 8.3.8 or later (replace end-of-life 8.0 and older). Do not expose php-cgi.exe through CGI; use PHP-FPM, mod_php or a FastCGI handler that does not pass the query string as arguments.",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
			"https://github.com/advisories/GHSA-vxpp-6299-mxw3",
		},
	}}
}

// ---------------------------------------------------------------------------
// CVE-2017-9841: PHPUnit eval-stdin.php reachable and/or affected version
// ---------------------------------------------------------------------------

// phpunitManifestPaths are static Composer metadata files, relative to the
// scan base. Fetching them is a plain GET of JSON; nothing is executed.
var phpunitManifestPaths = []string{"vendor/composer/installed.json", "composer.lock"}

var evalStdinPath = regexp.MustCompile(`(?i)/phpunit/(?:phpunit/)?(?:src/)?Util/PHP/eval-stdin\.php$`)

type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// phpunitVersionFromManifest extracts phpunit/phpunit's version from a Composer
// installed.json (v1 array or v2 object) or composer.lock body.
func phpunitVersionFromManifest(body string) (string, bool) {
	var pkgs []composerPackage
	var arr []composerPackage
	if json.Unmarshal([]byte(body), &arr) == nil {
		pkgs = arr
	} else {
		var obj struct {
			Packages    []composerPackage `json:"packages"`
			PackagesDev []composerPackage `json:"packages-dev"`
		}
		if json.Unmarshal([]byte(body), &obj) != nil {
			return "", false
		}
		pkgs = append(obj.Packages, obj.PackagesDev...)
	}
	for _, p := range pkgs {
		if strings.EqualFold(p.Name, "phpunit/phpunit") {
			return strings.TrimPrefix(strings.TrimSpace(p.Version), "v"), true
		}
	}
	return "", false
}

var semverPrefix = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// phpunitAffected applies the NVD range: before 4.8.28, and 5.x before 5.6.3.
// known is false for non-release versions such as dev branches.
func phpunitAffected(version string) (affected, known bool) {
	m := semverPrefix.FindStringSubmatch(version)
	if m == nil {
		return false, false
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	less := func(a, b [3]int) bool {
		for i := range a {
			if a[i] != b[i] {
				return a[i] < b[i]
			}
		}
		return false
	}
	switch {
	case v[0] < 5:
		return less(v, [3]int{4, 8, 28}), true
	case v[0] == 5:
		return less(v, [3]int{5, 6, 3}), true
	default:
		return false, true
	}
}

// phpunitEvalStdinFindings inspects responses the scan already holds,
// including any Composer manifests fetched from phpunitManifestPaths.
func phpunitEvalStdinFindings(responses map[string]Response) []Finding {
	version, manifestURL := "", ""
	reachable := ""
	keys := make([]string, 0, len(responses))
	for k := range responses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r := responses[k]
		if r.StatusCode < 200 || r.StatusCode >= 300 {
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil {
			continue
		}
		p := strings.ToLower(u.Path)
		if version == "" && (strings.HasSuffix(p, "/vendor/composer/installed.json") || strings.HasSuffix(p, "/composer.lock")) {
			if v, ok := phpunitVersionFromManifest(r.Body); ok {
				version, manifestURL = v, redactedURL(r.URL)
			}
		}
		if reachable == "" && evalStdinPath.MatchString(u.Path) {
			reachable = redactedURL(r.URL)
		}
	}
	if version == "" && reachable == "" {
		return nil
	}
	affected, known := phpunitAffected(version)
	if version != "" && known && !affected && reachable == "" {
		// A fixed PHPUnit in a web-reachable vendor/ is a hygiene problem, not
		// this CVE. Report it as low-severity exposure.
		return []Finding{{
			RuleID:          "php-phpunit-vendor-exposure",
			VulnerabilityID: "php.dev_dependency_exposure",
			Name:            "Development dependency metadata web-reachable (PHPUnit, fixed version)",
			Severity:        "low",
			Status:          "observed",
			URL:             manifestURL,
			Area:            "R9 Configuration exposure",
			Evidence:        "Composer metadata lists phpunit/phpunit " + version + ", which is outside the CVE-2017-9841 affected range.",
			Description:     "Composer metadata and development tooling are reachable over HTTP. Not affected by CVE-2017-9841 at this version.",
			Remediation:     "Keep vendor/ and composer files outside the web root, and do not deploy development dependencies (composer install --no-dev).",
		}}
	}
	parts := []string{}
	if version != "" {
		state := "outside the published affected range"
		switch {
		case !known:
			state = "a non-release version whose fix status is unknown"
		case affected:
			state = "inside the affected range (before 4.8.28, or 5.x before 5.6.3)"
		}
		parts = append(parts, fmt.Sprintf("Web-reachable Composer metadata lists phpunit/phpunit %s, %s", version, state))
	} else {
		parts = append(parts, "PHPUnit version not disclosed; fixed releases also ship eval-stdin.php, so the path alone does not prove the vulnerable code")
	}
	where := manifestURL
	if reachable != "" {
		parts = append(parts, "eval-stdin.php returned HTTP 2xx during the crawl (no request body was sent)")
		where = reachable
	} else {
		parts = append(parts, "eval-stdin.php itself was not requested; its reachability is inferred from the exposed vendor/ metadata")
	}
	if version != "" && known && !affected {
		// Path reachable but fixed version: keep it visible, not critical.
		return []Finding{{
			RuleID:          "php-phpunit-vendor-exposure",
			VulnerabilityID: "php.dev_dependency_exposure",
			Name:            "PHPUnit eval-stdin.php web-reachable (fixed version)",
			Severity:        "low",
			Status:          "observed",
			URL:             where,
			Area:            "R9 Configuration exposure",
			Evidence:        strings.Join(parts, "; ") + ".",
			Description:     "PHPUnit is reachable over HTTP but at a version outside the CVE-2017-9841 affected range.",
			Remediation:     "Keep vendor/ outside the web root and do not deploy development dependencies (composer install --no-dev).",
		}}
	}
	return []Finding{{
		RuleID:               "php-cve-2017-9841-detection",
		VulnerabilityID:      cve20179841VulnID,
		Name:                 "CVE-2017-9841 PHPUnit eval-stdin.php exposure (detected, not exploited)",
		Severity:             "critical",
		Status:               "potential",
		URL:                  where,
		Area:                 "R5 Code execution (CVE-2017-9841)",
		Evidence:             strings.Join(parts, "; ") + ". Live exploitation not attempted.",
		ExploitabilityStatus: notConfirmedStatus,
		CVSS:                 publishedCritical(cve20179841ID),
		Description: "PHPUnit's Util/PHP/eval-stdin.php in versions before 4.8.28 and 5.x before 5.6.3 evaluates the raw HTTP request body as PHP code. " +
			"When vendor/ is web-reachable this allows unauthenticated remote code execution. " + detectionOnlyNote,
		Remediation: "Remove PHPUnit from production (composer install --no-dev), keep vendor/ outside the web root or deny HTTP access to it, and upgrade PHPUnit to 4.8.28, 5.6.3 or later.",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2017-9841",
			"https://github.com/advisories/GHSA-r7c9-c69m-rph8",
		},
	}}
}
