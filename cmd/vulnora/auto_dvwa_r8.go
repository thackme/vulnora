package main

import (
	"context"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/dwar8"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

const autoDVWAR8WeakReservedRequests = dwar8.WeakMaxRequests

func appendAutoDVWAR8NotAssessed(report *scanner.Report, reason string) {
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
		Workflow: "dvwa-automatic-r8-weak-session", Method: "POST", URL: report.Target + "vulnerabilities/weak_id/", Parameter: "dvwaSession", Outcome: "not_assessed", Reason: reason,
	})
	report.Stats.WorkflowsSkipped++
}

func runAutomaticDVWAR8WeakID(ctx context.Context, report *scanner.Report, plan autoDVWAPlan, cookieEnv string, timeout time.Duration) {
	result, err := dwar8.RunWeakID(ctx, dwar8.Config{Target: report.Target, CookieEnv: cookieEnv, Authorized: true, Active: true, Timeout: timeout})
	report.Stats.RequestsTotal += result.Requests
	report.Stats.ActiveRequests += result.Requests
	report.Stats.WorkflowRequests += result.Requests
	if result.PostRequests <= result.Requests {
		report.Stats.WorkflowHTTPGets += result.Requests - result.PostRequests
	}
	outcome := result.Outcome
	reason := result.Reason
	if err != nil {
		outcome = "inconclusive"
		reason = "DVWA R8 bounded generator preflight failed; no cookie predictability claim"
	}
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
		Workflow: "dvwa-automatic-r8-weak-session", Method: "POST", URL: report.Target + "vulnerabilities/weak_id/", Parameter: "dvwaSession", Outcome: outcome, Reason: reason,
	})
	if result.Requests > 0 {
		report.Stats.WorkflowsExecuted++
	} else {
		report.Stats.WorkflowsSkipped++
	}
	if err != nil || result.Status != "completed" || !result.SecurityVerifiedBefore || !result.SecurityVerifiedAfter || !result.AuthenticatedBefore || !result.AuthenticatedAfter || !result.Confirmed || plan.Security != "low" {
		return
	}
	report.Findings = append(report.Findings, scanner.Finding{
		Kind: "finding", RuleID: "dvwa-automatic-r8-weak-session", VulnerabilityID: "php.dvwa_predictable_auxiliary_cookie",
		Name: "Predictable auxiliary DVWA session-demo cookie in authorized Low lab", Severity: "low", Status: "confirmed",
		URL: result.Endpoint, Parameter: "dvwaSession",
		Evidence:             "Three bounded Generate POST requests emitted consecutive decimal dvwaSession cookie values, with authenticated DVWA Low pre/post checks and a no-cookie baseline GET",
		VerifiedEffect:       "The DVWA demonstration cookie dvwaSession is a predictable incrementing counter; the authentication cookie PHPSESSID was not tested or proven predictable",
		ExploitabilityStatus: "bounded_effect_verified", CVSSNotScoredReason: "No authentication bypass, session hijacking, or confidentiality/integrity/availability impact was demonstrated",
		Description: "DVWA Low uses an auxiliary training cookie, not its PHP session identifier; this finding does not establish real session hijacking",
		Remediation: "Generate security-sensitive session identifiers with a cryptographically secure random generator and secure cookie attributes; avoid predictable counters",
	})
}

func appendAutoDVWAHTMLNotAssessedR8(report *scanner.Report) {
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
		Workflow: "dvwa-automatic-html-reflection", Method: "GET", URL: report.Target + "vulnerabilities/xss_r/", Parameter: "name", Outcome: "not_assessed",
		Reason: "private-lab active-request budget prioritized DVWA Low R8 weak-session proof; the previously confirmed browser-XSS evidence remains in its separate scan report",
	})
	report.Stats.WorkflowsSkipped++
}
