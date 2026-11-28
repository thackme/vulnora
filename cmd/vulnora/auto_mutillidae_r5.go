package main

// Mutillidae R5 is a fixed credential-backed DNS Lookup compatibility proof.
// Automatic selection is conservative and reserves the worst-case ten HTTP
// requests from the same scanner budgets before ordinary scanning begins.
import (
	"context"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/mutr5"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

const mutR5MaxReservedRequests = mutr5.MaxRequests

type autoMutR5Options struct {
	Target, Scope, UserEnv, PasswordEnv, Profile, WorkflowIDs, SessionCookieEnv, RawCookie, SecurityLevel string
	Active, Authorized                                                                                    bool
	Timeout                                                                                               time.Duration
	MaxRequests, MaxActiveRequests                                                                        int
}
type autoMutR5Plan struct {
	Eligible, Enabled bool
	Reason            string
}

func selectAutomaticMutR5(o autoMutR5Options) autoMutR5Plan {
	u, err := url.Parse(o.Target)
	if err != nil || u == nil || u.Scheme != "http" || u.Path != "/mutillidae/" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return autoMutR5Plan{}
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return autoMutR5Plan{}
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return autoMutR5Plan{}
	}
	p := autoMutR5Plan{Eligible: true, Reason: "bounded Mutillidae DNS check requires authorized private exact-path scan with credential environment variables and no targeted workflow selection"}
	if !o.Active || !o.Authorized || o.Scope != "path" || o.UserEnv == "" || o.PasswordEnv == "" || o.Profile != "" || o.WorkflowIDs != "" || o.SessionCookieEnv != "" || o.RawCookie != "" || o.SecurityLevel == "5" {
		return p
	}
	if os.Getenv(o.UserEnv) == "" || os.Getenv(o.PasswordEnv) == "" {
		p.Reason = "Mutillidae credential environment variables are not initialized"
		return p
	}
	if o.Timeout < time.Second || o.Timeout > mutr5.MaxTimeout {
		p.Reason = "Mutillidae DNS verifier requires 1s..45s timeout"
		return p
	}
	if o.MaxRequests < mutr5.MaxRequests+20 || o.MaxActiveRequests < mutr5.MaxRequests+7 {
		p.Reason = "Mutillidae R5 requires 10 reserved HTTP/active requests plus ordinary scanner budget"
		return p
	}
	p.Enabled = true
	p.Reason = "bounded authenticated Mutillidae DNS command-output check reserved in scan budgets"
	return p
}
func runAutomaticMutR5(ctx context.Context, report *scanner.Report, p autoMutR5Plan, userEnv, passwordEnv string, timeout time.Duration) {
	endpoint := report.Target + "index.php?page=dns-lookup.php"
	if !p.Enabled || report.Status != "completed" || report.AuthStatus != "authenticated_verified_with_credentials" {
		why := p.Reason
		if p.Enabled {
			why = "primary scan incomplete or authenticated credential session unverified; no R5 probe sent"
		}
		report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{Workflow: "mutillidae-automatic-r5-command", Method: "POST", URL: endpoint, Parameter: "target_host", Outcome: "not_assessed", Reason: why})
		report.Stats.WorkflowsSkipped++
		return
	}
	result, err := mutr5.Run(ctx, mutr5.Options{Target: report.Target, Active: true, Authorized: true, Timeout: timeout,
		Login: func(c context.Context, target string, d time.Duration) (string, string, int, error) {
			return scanner.MutillidaeR5Session(c, target, os.Getenv(userEnv), os.Getenv(passwordEnv), d)
		},
	})
	report.Stats.RequestsTotal += result.Requests
	report.Stats.ActiveRequests += result.Requests
	report.Stats.WorkflowRequests += result.Requests
	if result.Requests > result.PostRequests {
		loginPOST := 0
		if result.Requests >= 3 {
			loginPOST = 1
		} // login POST is request three of verified login
		report.Stats.WorkflowHTTPGets += result.Requests - result.PostRequests - loginPOST
	}
	if result.Requests > 0 {
		report.Stats.WorkflowsExecuted++
	} else {
		report.Stats.WorkflowsSkipped++
	}
	outcome, reason := result.Assessment, result.Reason
	if err != nil {
		outcome = "inconclusive"
		reason = "Mutillidae R5 approved controls could not be completed"
	}
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{Workflow: "mutillidae-automatic-r5-command", Method: "POST", URL: endpoint, Parameter: "target_host", Outcome: outcome, Reason: reason})
	if err != nil || !result.Confirmed || !result.SecurityVerifiedBefore || !result.SecurityVerifiedAfter || result.SecurityLevel != "0" && result.SecurityLevel != "1" {
		return
	}
	report.Findings = append(report.Findings, scanner.Finding{
		Kind: "finding", RuleID: "mutillidae-automatic-r5-command", VulnerabilityID: "php.mutillidae_bounded_command_injection",
		Name: "Bounded command-output injection in authenticated Mutillidae insecure lab", Severity: "medium", Status: "confirmed",
		URL: endpoint, Parameter: "target_host",
		Evidence:             "Two independent harmless fixed echo control markers appeared as isolated full lines in DNS command-output pre blocks and were absent in two baseline controls; server-reported insecure security level verified before and after",
		VerifiedEffect:       "A fixed, non-destructive shell echo command executed after the DNS lookup command in an authenticated Mutillidae insecure lab; arbitrary system commands, sensitive data access and privilege escalation were not tested",
		ExploitabilityStatus: "bounded_effect_verified", CVSSNotScoredReason: "Only fixed harmless command interpretation in a deliberately insecure authorized training lab was established; broader impact not evaluated",
		Description: "Training-module compatibility proof; no user-controlled arbitrary command execution attempted; application level must remain insecure during test",
		Remediation: "Do not interpolate a hostname into shell command strings; use trusted DNS APIs with strict hostname validation and no shell",
	})
}
