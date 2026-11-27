package assessment

import "strings"

// AutomaticFindingCVSS produces a conditional, standards-calculated CVSS v3.1
// scenario ONLY when the scanner has actually verified the relevant effect.
// Authentication requirements, real-world impact and attack complexity still
// require evidence; their assumed values are explicitly enumerated.
func AutomaticFindingCVSS(name, status, evidence, endpoint string) *CVSSRating {
	if status != "confirmed" {
		return nil
	}
	n := strings.ToLower(strings.TrimSpace(name))
	e := strings.ToLower(evidence)
	var vector, observed, assumed string
	switch {
	case n == "exposed php configuration page" && strings.Contains(e, "http 200") && strings.Contains(e, "php version") && strings.Contains(e, "phpinfo"):
		vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
		observed = "HTTP 200 returned a phpinfo page with PHP version and configuration markers; information exposure verified"
		assumed = "AV:N (reachable URL does not prove public reachability); AC:L (repeatability outside test not proven); PR:L (authenticated test does not establish required privileges); UI:N (interaction model assumed); S:U (scope assumed); C:L (sensitivity/impact assumed)"
	case n == "php diagnostic internal path disclosure" && strings.Contains(e, "absolute internal php file path") && strings.Contains(e, "line number"):
		vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
		observed = "PHP diagnostic revealed an internal server-side file path and line number; no file contents or credentials retained"
		assumed = "AV:N (network scope not proven); AC:L (repeatability assumed); PR:L (test authentication assumed); UI:N and S:U (interaction/scope assumed); C:L (security impact of path disclosure assumed)"
	case n == "bounded command interpretation in explicitly authorized dvwa low lab" && strings.Contains(e, "workflow matched: verified") && strings.HasSuffix(strings.TrimRight(strings.ToLower(endpoint), "/"), "/dvwa/vulnerabilities/exec"):
		vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L"
		observed = "DVWA Low bounded workflow verified shell separator interpretation only; no arbitrary command impact verified"
		assumed = "AV:N, AC:L, PR:L, UI:N, S:U and C:L/I:L/A:L are scenario assumptions; none of confidentiality/integrity/availability impacts were measured"
	default:
		// Unverified reflection, possible error disclosure and PHP version
		// headers have no demonstrated vulnerability impact to score.
		return nil
	}
	score, ok := scoreCVSS31(vector)
	if !ok {
		return nil
	}
	return &CVSSRating{
		Version: "3.1", Vector: vector, Score: score,
		Source:           "scanner:conditional-evidence-profile",
		RatingType:       "conditional_scenario_not_verified_impact",
		ObservedEvidence: observed,
		Assumptions:      assumed,
	}
}

// UsableFindingCVSS rejects legacy auto-scores for findings that do not
// establish an effect. Published CVE ratings and explicitly attributed
// externally scored findings are not altered by this compatibility filter.
func UsableFindingCVSS(name, status, evidence, endpoint string, rating *CVSSRating) *CVSSRating {
	if rating == nil {
		return AutomaticFindingCVSS(name, status, evidence, endpoint)
	}
	if strings.HasPrefix(rating.Source, "scanner:conditional-") || rating.RatingType == "conditional_scenario_not_verified_impact" {
		// Regenerate from actual evidence rather than trusting stale profiles
		// embedded by older scanner versions.
		return AutomaticFindingCVSS(name, status, evidence, endpoint)
	}
	return rating
}
