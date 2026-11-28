package main

import (
	"context"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/dvwafi"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

const autoDVWAFIReservedRequests = dvwafi.MaxRequests

// One finding for the combined R1/R7 weakness. Separate parameter records
// retain the two control outcomes without double counting a single root cause.
func runAutomaticDVWAFI(ctx context.Context, report *scanner.Report, plan autoDVWAPlan, cookieEnv string, timeout time.Duration) {
	result, err := dvwafi.Run(ctx, dvwafi.Options{Target: report.Target, CookieEnv: cookieEnv, Security: plan.Security, Active: true, Authorized: true, Timeout: timeout})
	report.Stats.RequestsTotal += result.Requests
	report.Stats.ActiveRequests += result.Requests
	report.Stats.WorkflowRequests += result.Requests
	report.Stats.WorkflowHTTPGets += result.Requests
	endpoint := report.Target + "vulnerabilities/fi/"
	r1 := scanner.ParameterAssessment{Workflow: "dvwa-automatic-r1-file-inclusion", Method: "GET", URL: endpoint, Parameter: "page", Outcome: result.R1Outcome, Reason: result.Reason}
	r7 := scanner.ParameterAssessment{Workflow: "dvwa-automatic-r7-traversal", Method: "GET", URL: endpoint, Parameter: "page", Outcome: result.R7Outcome, Reason: result.Reason}
	if err != nil {
		r1.Outcome = "inconclusive"
		r7.Outcome = "inconclusive"
		r1.Reason = "DVWA R1/R7 fixed controls did not satisfy authorization or runtime preconditions"
		r7.Reason = r1.Reason
	}
	report.ParameterAssessments = append(report.ParameterAssessments, r1, r7)
	if result.Requests > 0 {
		report.Stats.WorkflowsExecuted++
	} else {
		report.Stats.WorkflowsSkipped++
	}
	if result.Status != "completed" || !result.SecurityVerifiedBefore || !result.SecurityVerifiedAfter || !result.Confirmed || !result.SelectionObserved || !result.TraversalMatched || plan.Security != "low" {
		return
	}
	report.Findings = append(report.Findings, scanner.Finding{
		Kind: "finding", RuleID: "dvwa-automatic-r1-r7", VulnerabilityID: "php.controlled_dvwa_file_inclusion_traversal",
		Name: "Controlled directory-traversal file inclusion in authorized DVWA Low lab", Severity: "medium", Status: "confirmed",
		URL: endpoint, Parameter: "page",
		Evidence:             "Two approved file selections and one fixed relative-path include of DVWA's public CSS produced independent content markers; matched missing-file and baseline controls; security level verified before and after",
		VerifiedEffect:       "Application included a public static file from a different DVWA subdirectory through a controlled relative-path parameter; no server secrets, arbitrary file reads or code execution were demonstrated",
		ExploitabilityStatus: "bounded_effect_verified",
		CVSSNotScoredReason:  "Only fixed in-application public CSS traversal was verified; confidentiality, integrity, and availability impacts were not established",
		Description:          "Approved DVWA Low-specific proof of path-controlled inclusion using only official DVWA file fixtures and publicly available CSS; not proof of system-file disclosure or code execution",
		Remediation:          "Restrict file choices to a fixed allowlist of approved identifiers; reject path separators and traversal components before file resolution",
	})
}

func appendAutoDVWAFINotAssessed(report *scanner.Report, reason string) {
	for _, wf := range []string{"dvwa-automatic-r1-file-inclusion", "dvwa-automatic-r7-traversal"} {
		report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{Workflow: wf, Method: "GET", URL: report.Target + "vulnerabilities/fi/", Parameter: "page", Outcome: "not_assessed", Reason: reason})
	}
}
