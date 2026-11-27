package assessment

import (
	"fmt"
	"net/url"
	"strings"
)

// CVSSFindingContext is the evidence available to the scoring policy.
// AuthStatus describes the scanner session, not production access controls.
type CVSSFindingContext struct {
	Name           string
	Status         string
	Evidence       string
	Endpoint       string
	RuleID         string
	VerifiedEffect string
	AuthStatus     string
}

// AutomaticFindingCVSS is retained for existing clients. New scanner/report
// paths pass structured context through FindingCVSSDecision instead.
func AutomaticFindingCVSS(name, status, evidence, endpoint string) *CVSSRating {
	return automaticFindingCVSS(CVSSFindingContext{
		Name: name, Status: status, Evidence: evidence, Endpoint: endpoint,
	})
}

// UsableFindingCVSS maintains the established API and its fail-closed
// regeneration of stale scanner-created conditional scores.
func UsableFindingCVSS(name, status, evidence, endpoint string, rating *CVSSRating) *CVSSRating {
	result, _ := FindingCVSSDecision(CVSSFindingContext{
		Name: name, Status: status, Evidence: evidence, Endpoint: endpoint,
	}, rating)
	return result
}

// FindingCVSSDecision returns an evidence-scoped score or a specific explanation.
// New conditional scenarios are deliberately limited to positively verified
// fixtures; source-attributed nonconditional vectors remain separately validated.
func FindingCVSSDecision(c CVSSFindingContext, source *CVSSRating) (*CVSSRating, string) {
	if source != nil && !strings.HasPrefix(source.Source, "scanner:conditional-") &&
		source.RatingType != "conditional_scenario_not_verified_impact" {
		return source, ""
	}
	if result := automaticFindingCVSS(c); result != nil {
		return result, ""
	}
	return nil, CVSSNotScoredReason(c)
}

func CVSSNotScoredReason(c CVSSFindingContext) string {
	n := strings.ToLower(strings.TrimSpace(c.Name))
	e := strings.ToLower(c.Evidence)
	if !strings.EqualFold(c.Status, "confirmed") {
		switch {
		case strings.Contains(n, "reflected") && strings.Contains(e, "escaped"):
			return "Only escaped reflection was observed; no executable XSS or measured security impact."
		case strings.Contains(n, "sql") || strings.Contains(e, "boolean differential"):
			return "A response differential alone does not verify SQL injection or confidentiality, integrity, or availability impact."
		case strings.Contains(n, "technology disclosure") || strings.Contains(n, "version disclosure"):
			return "Technology/version identification alone has no evidenced CVSS security impact."
		default:
			return "The issue remains potential or observational; verified vulnerability impact and base metrics are unavailable."
		}
	}
	switch {
	case strings.Contains(n, "file inclusion") || strings.Contains(n, "traversal"):
		return "A bounded file canary was tested; the required file-access impact, authorization conditions, or complete CVSS metrics are not established."
	case strings.Contains(n, "command"):
		return "A bounded command marker does not establish execution privileges or confidentiality, integrity, and availability impact."
	case strings.Contains(n, "deserializ"):
		return "A harmless object hook does not establish a usable gadget chain or security impact."
	case strings.Contains(n, "upload"):
		return "Upload policy or retrieval evidence does not establish execution context or confidentiality, integrity, and availability impact."
	case strings.Contains(n, "authorization") || strings.Contains(n, "session"):
		return "Authorization/session evidence lacks the prerequisites or demonstrated effect needed for a supported CVSS profile."
	default:
		return "No verified and attributable CVSS base vector is available; review access, privileges, user interaction, scope, and impact before scoring."
	}
}

// An anonymous observation is an explicit 'Anonymous GET' confirmation or
// a scan with no configured authentication. Neither proves internet exposure.
func scenarioPR(c CVSSFindingContext) (string, string) {
	e := strings.ToLower(c.Evidence)
	if strings.Contains(e, "anonymous get") {
		return "N", "PR:N (anonymous HTTP GET explicitly verified)"
	}
	if c.AuthStatus == "not-configured" {
		return "N", "PR:N (no authentication configured for the successful scan request; production controls unverified)"
	}
	return "L", "PR:L (hypothetical low-privilege scenario; actual privileges not verified)"
}

func isLoopbackCVSSFixture(endpoint string, path string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false
	}
	return strings.HasSuffix(strings.ToLower(u.Path), path)
}

func automaticFindingCVSS(c CVSSFindingContext) *CVSSRating {
	if !strings.EqualFold(c.Status, "confirmed") {
		return nil
	}
	n, e := strings.ToLower(strings.TrimSpace(c.Name)), strings.ToLower(c.Evidence)
	pr, prBasis := scenarioPR(c)
	var vector, observed, assumed string
	switch {
	case n == "exposed php configuration page" && strings.Contains(e, "http 200") &&
		strings.Contains(e, "php version") && strings.Contains(e, "phpinfo"):
		vector = fmt.Sprintf("CVSS:3.1/AV:N/AC:L/PR:%s/UI:N/S:U/C:L/I:N/A:N", pr)
		observed = "HTTP 200 returned a phpinfo page with PHP version and configuration markers; configuration exposure verified"
		assumed = "AV:N (reachable URL, not proof of public access); AC:L (repeatability outside test not proven); " + prBasis +
			"; UI:N and S:U (interaction and scope assumed); C:L (sensitivity and real-world security impact assumed)"
	case n == "php diagnostic internal path disclosure" && strings.Contains(e, "absolute internal php file path") && strings.Contains(e, "line number"):
		vector = fmt.Sprintf("CVSS:3.1/AV:N/AC:L/PR:%s/UI:N/S:U/C:L/I:N/A:N", pr)
		observed = "PHP diagnostic revealed an internal file path and line number; no file contents or credentials retained"
		assumed = "AV:N and AC:L (network reachability and reliability outside the test assumed); " + prBasis +
			"; UI:N and S:U assumed; C:L assumes sensitive impact not demonstrated by path disclosure alone"
	case n == "bounded command interpretation in explicitly authorized dvwa low lab" &&
		strings.Contains(e, "workflow matched: verified") &&
		strings.HasSuffix(strings.TrimRight(strings.ToLower(c.Endpoint), "/"), "/dvwa/vulnerabilities/exec"):
		// DVWA requires its own authenticated scenario, regardless of the
		// scanner's top-level authentication label.
		vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L"
		observed = "DVWA Low bounded workflow verified shell separator interpretation only"
		assumed = "AV:N, AC:L, PR:L, UI:N and S:U assumed; C:L/I:L/A:L hypothetical, with no measured business impact"
	case n == "controlled local file inclusion canary observed" &&
		(strings.Contains(c.RuleID, "fi-canary") || c.RuleID == "") &&
		(strings.Contains(e, "controlled canary matched") && strings.Contains(e, "marker absent")) &&
		(isLoopbackCVSSFixture(c.Endpoint, "/r1-fi-positive.php") || isLoopbackCVSSFixture(c.Endpoint, "/traversal-vulnerable.php")):
		vector = fmt.Sprintf("CVSS:3.1/AV:N/AC:L/PR:%s/UI:N/S:U/C:L/I:N/A:N", pr)
		observed = "Owned-file canary read differed from the baseline; arbitrary or sensitive file disclosure was not shown"
		assumed = "AV:N, AC:L, UI:N, S:U assumed for a deployed application; " + prBasis +
			"; C:L is a HYPOTHETICAL sensitive-file impact, not measured by the inert canary; I:N and A:N assumed"
	case n == "bounded command interpretation in owned loopback php fixture" &&
		c.RuleID == "php-controlled-command-vulnerable" &&
		isLoopbackCVSSFixture(c.Endpoint, "/command-vulnerable.php") &&
		strings.Contains(e, "workflow matched: verified") &&
		strings.Contains(strings.ToLower(c.VerifiedEffect), "bounded command separator"):
		vector = fmt.Sprintf("CVSS:3.1/AV:N/AC:L/PR:%s/UI:N/S:U/C:N/I:L/A:N", pr)
		observed = "Controlled shell-separator marker verified in an owned localhost PHP fixture"
		assumed = "AV:N, AC:L, UI:N, S:U and " + prBasis +
			"; I:L is HYPOTHETICAL unauthorized integrity change; the marker did not alter protected application data; C:N and A:N assumed"
	case n == "controlled php object instantiation during deserialization" &&
		c.RuleID == "php-controlled-deserialization-vulnerable" &&
		isLoopbackCVSSFixture(c.Endpoint, "/deser-vulnerable.php") &&
		strings.Contains(e, "workflow matched: verified") &&
		strings.Contains(strings.ToLower(c.VerifiedEffect), "__wakeup"):
		vector = fmt.Sprintf("CVSS:3.1/AV:N/AC:L/PR:%s/UI:N/S:U/C:N/I:L/A:N", pr)
		observed = "Harmless PHP __wakeup hook invoked in owned lab; no gadget-chain effect or persistent change demonstrated"
		assumed = "AV:N, AC:L, UI:N, S:U and " + prBasis +
			"; I:L is a HYPOTHETICAL unauthorized state change requiring a reachable gadget; C:N and A:N assumed"
	case n == "controlled cross-account authorization violation in owned php fixture" &&
		c.RuleID == "r8-controlled-authorization" &&
		strings.Contains(e, "isolated alice session read bob dummy marker") &&
		strings.Contains(strings.ToLower(c.VerifiedEffect), "alice lab session read bob synthetic document") &&
		isLoopbackCVSSFixture(c.Endpoint, "/r8-authorization-vulnerable.php"):
		vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
		observed = "Alice synthetic session read a Bob-owned synthetic document while matched secure fixture denied access"
		assumed = "AV:N, AC:L, UI:N and S:U assumed; PR:L (owned session required); C:L assumes private real-world object sensitivity, not measured by synthetic data; I:N/A:N assumed"
	default:
		return nil
	}
	score, ok := scoreCVSS31(vector)
	if !ok {
		return nil
	}
	return &CVSSRating{
		Version: "3.1", Vector: vector, Score: score,
		Source: "scanner:conditional-evidence-profile",
		RatingType: "conditional_scenario_not_verified_impact",
		ObservedEvidence: observed,
		Assumptions: assumed,
	}
}
