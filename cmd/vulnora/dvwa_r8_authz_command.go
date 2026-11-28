package main

// Separately approved read-only cross-role test. Requires a genuine non-admin
// account's own session in the named environment variable.
import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/dwar8"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func runDVWAR8AuthzCommand() {
	fs := flag.NewFlagSet("dvwa-r8-authz", flag.ExitOnError)
	target := fs.String("u", "", "private authorized DVWA root: http://PRIVATE_IPV4/dvwa/")
	cookieEnv := fs.String("nonadmin-cookie-env", "VULNORA_DVWA_NONADMIN_COOKIE", "environment name containing a separately authenticated non-admin PHPSESSID; security=low")
	authorized := fs.Bool("authorize-lab", false, "approve scoped read-only DVWA authorization differential")
	active := fs.Bool("active", false, "approve six bounded read-only GET requests")
	timeout := fs.Duration("timeout", 5*time.Second, "request timeout 1..15 seconds")
	output := fs.String("output", "", "redacted scanner-compatible JSON evidence output")
	fs.Parse(os.Args[2:])
	result, err := dwar8.RunAuthorization(context.Background(), dwar8.Config{Target: *target, CookieEnv: *cookieEnv, Authorized: *authorized, Active: *active, Timeout: *timeout})
	if err != nil {
		fail(err)
	}
	report := scanner.Report{Target: *target, Status: "completed", Scope: "path", AuthStatus: "nonadmin_authentication_checked", Findings: []scanner.Finding{}, Observations: []scanner.Finding{}}
	report.Stats.RequestsTotal = result.Requests
	report.Stats.ActiveRequests = result.Requests
	report.Stats.WorkflowRequests = result.Requests
	report.Stats.WorkflowHTTPGets = result.Requests
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
		Workflow: "dvwa-r8-authz-nonadmin", Method: "GET", URL: result.Endpoint, Parameter: "role", Outcome: result.Outcome, Reason: result.Reason,
	})
	if result.Requests > 0 {
		report.Stats.WorkflowsExecuted = 1
	} else {
		report.Stats.WorkflowsSkipped = 1
	}
	if result.Status == "completed" && result.Confirmed && result.SecurityVerifiedBefore && result.SecurityVerifiedAfter && result.AuthenticatedBefore && result.AuthenticatedAfter {
		report.Findings = append(report.Findings, scanner.Finding{
			Kind: "finding", RuleID: "dvwa-r8-authz-nonadmin", VulnerabilityID: "php.broken_function_level_authorization",
			Name: "Non-admin access to admin-only user listing in authorized DVWA Low lab", Severity: "medium", Status: "confirmed",
			URL: result.Endpoint, Parameter: "role", Evidence: "Same independently authenticated non-admin read structured admin-only user-list data at DVWA Low; matched High security returned Access denied; no user details exported",
			VerifiedEffect:       "Authenticated non-admin could read the admin-only user directory at Low, whereas High denied the same session; no record modifications, credential access or privilege escalation",
			ExploitabilityStatus: "bounded_effect_verified", CVSSNotScoredReason: "Only scoped DVWA training-user directory access demonstrated; real-world data impact not established",
			Description: "Read-only Low versus High DVWA authorization differential under a verified non-admin identity",
			Remediation: "Enforce explicit server-side role checks on each protected route and data API; never rely solely on client-side page permissions",
		})
	}
	fmt.Printf("DVWA R8 non-admin authorization: outcome=%s requests=%d/%d findings=%d\n", result.Outcome, result.Requests, dwar8.AuthorizationMaxRequests, len(report.Findings))
	if result.Reason != "" {
		fmt.Println("Reason:", result.Reason)
	}
	if *output != "" {
		if err := writeJSON(*output, report); err != nil {
			fail(err)
		}
		fmt.Println("Report:", *output)
	}
}
