package main

// Private-lab automatic verification reuses existing vetted DVWA checks.
// Dedicated verifier reservations are deducted from the ordinary scan budget
// before any network operation, so combined DVWA proofs stay inside user limits.
// Raw HTML reflection is deliberately NOT labelled browser-confirmed XSS.
import (
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/thackme/vulnora/internal/dvwasql"
	"github.com/thackme/vulnora/internal/dvwaxss"
	"github.com/thackme/vulnora/internal/scanner"
)

const autoDVWAReservedRequests = 18        // SQL confirmation 11 + HTML reflection 7
const autoDVWAReservedBrowserRequests = 18 // SQL confirmation 11 + seven browser navigations

type autoDVWAOptions struct {
	Target, Scope, CookieEnv, RawCookie, MutillidaeUserEnv, Profile, WorkflowIDs string
	Active, Authorized, BrowserXSS                                               bool
	MaxRequests, MaxActiveRequests                                               int
	Timeout                                                                      time.Duration
}
type autoDVWAPlan struct {
	Eligible   bool
	Enabled    bool
	BrowserXSS bool
	R8WeakID  bool
    R3Upload bool
	Security   string
	Reason     string
}

func (p autoDVWAPlan) ReservedRequests() int {
    var reserved int
    if p.BrowserXSS {
        reserved = autoDVWAReservedBrowserRequests + autoDVWAFIReservedRequests
        if p.R8WeakID { reserved += autoDVWAR8WeakReservedRequests }
    } else if p.R8WeakID {
        // Low without browser proof substitutes six R8 requests for
        // the seven-request redundant raw HTML reflection observation.
        reserved = autoDVWAReservedRequests - 7 + autoDVWAFIReservedRequests + autoDVWAR8WeakReservedRequests
    } else {
        reserved = autoDVWAReservedRequests + autoDVWAFIReservedRequests
    }
    if p.R3Upload {reserved += dvwaR3ReservedRequests}
    return reserved
}

func parseDVWASecurityCookie(raw string) (string, bool) {
	vals := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		p := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(p) != 2 || p[0] == "" || p[1] == "" || vals[p[0]] != "" {
			return "", false
		}
		vals[p[0]] = p[1]
	}
	if vals["PHPSESSID"] == "" || (vals["security"] != "low" && vals["security"] != "high") {
		return "", false
	}
	return vals["security"], true
}

func selectAutomaticDVWA(o autoDVWAOptions) autoDVWAPlan {
	u, err := url.Parse(o.Target)
	if err != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/dvwa/" {
		return autoDVWAPlan{}
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return autoDVWAPlan{}
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return autoDVWAPlan{}
	}
	p := autoDVWAPlan{Eligible: true, Reason: "automatic DVWA checks require -active -authorize-lab, exact path scope, session-cookie-env, and normal automatic workflow selection"}
	if !o.Active || !o.Authorized || o.Scope != "path" || o.CookieEnv == "" || o.RawCookie != "" || o.MutillidaeUserEnv != "" || o.Profile != "" || o.WorkflowIDs != "" {
		return p
	}
	p.Security, p.Enabled = parseDVWASecurityCookie(os.Getenv(o.CookieEnv))
	p.BrowserXSS = o.BrowserXSS
	// When the approved budget allows it, run both browser-confirmed XSS and
    // the independent Low-security R8 auxiliary-cookie proof. Never
    // reserve a verifier unless its complete fixed request budget fits
    // alongside the ordinary-scan minimum.
    p.R8WeakID = p.Security == "low" &&
        (!o.BrowserXSS ||
            (o.MaxRequests >= autoDVWAReservedBrowserRequests+autoDVWAFIReservedRequests+autoDVWAR8WeakReservedRequests+20 &&
                o.MaxActiveRequests >= autoDVWAReservedBrowserRequests+autoDVWAFIReservedRequests+autoDVWAR8WeakReservedRequests+7))
	if !p.Enabled {
		p.Reason = "DVWA session-cookie-env must contain PHPSESSID and security=low|high; effective level will also be checked on the server"
		return p
	}
	if o.Timeout < time.Second || o.Timeout > 15*time.Second {
		p.Enabled = false
		p.Reason = "DVWA verification requires per-request timeout between 1s and 15s"
		return p
	}
	// Preserve a minimum normal scan budget instead of sacrificing the entire
	// assessment for DVWA-specific checks. No hidden overruns are permitted.
	reserved := p.ReservedRequests()
	if o.MaxRequests < reserved+20 || o.MaxActiveRequests < reserved+7 {
		p.Enabled = false
		p.Reason = "DVWA automatic SQL, XSS and FI checks require room for 20 ordinary HTTP requests and seven ordinary active requests after verifier reservation"
		return p
	}
	// R3 is a separately approved write/execute verification. Only add it
    // after all prior automatic DVWA checks and the ordinary scan reserve fit.
    // Omitting this approval never changes the default read-only scan.
    if p.Security == "low" && dvwaR3Approval() &&
        o.MaxRequests >= p.ReservedRequests()+dvwaR3ReservedRequests+20 &&
        o.MaxActiveRequests >= p.ReservedRequests()+dvwaR3ReservedRequests+7 {
        p.R3Upload = true
    }
    p.Reason = "approved bounded DVWA SQL/R1/R7 verification; browser XSS, Low R8 and approved R3 may run together when individually budgeted"
	return p
}

func appendAutoDVWANotAssessed(report *scanner.Report, reason string) {
	for _, name := range []string{"dvwa-automatic-sql-confirm", "dvwa-automatic-html-reflection"} {
		report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
			Workflow: name, Method: "GET", URL: report.Target,
			Outcome: "not_assessed", Reason: reason,
		})
	}
	appendAutoDVWAFINotAssessed(report, reason)
	appendAutoDVWAR8NotAssessed(report, reason)
    appendAutoDVWAR3NotAssessed(report,reason)
}

// runAutomaticDVWA is called only after the ordinary scan completed; the
// independent preflight and postflight guards confirm effective security mode.
func runAutomaticDVWA(ctx context.Context, report *scanner.Report, plan autoDVWAPlan, cookieEnv string, timeout time.Duration) {
	if report.Status != "completed" {
		appendAutoDVWANotAssessed(report, "primary scan incomplete; no follow-up checks performed")
		if plan.BrowserXSS {
			appendAutoDVWABrowserNotAssessed(report, "primary scan incomplete; browser proof not attempted")
		}
		appendAutoDVWAFINotAssessed(report, "primary scan incomplete; bounded file inclusion not attempted")
		appendAutoDVWAR8NotAssessed(report, "primary scan incomplete; bounded R8 check not attempted")
        appendAutoDVWAR3NotAssessed(report,"primary scan incomplete; R3 upload not attempted")
		return
	}
	// R1/R7 uses its own seven-request reservation. Defer ensures it runs
	// after either the browser-XSS path (which returns) or the HTML-only path.
	defer runAutomaticDVWAFI(ctx, report, plan, cookieEnv, timeout)
    defer runAutomaticDVWAR3Upload(ctx, report, plan, cookieEnv, timeout)
	if plan.R8WeakID {
		defer runAutomaticDVWAR8WeakID(ctx, report, plan, cookieEnv, timeout)
	} else {
		reason := "DVWA R8 auxiliary-cookie proof requires Low security"
        if plan.Security == "low" {
            reason = "DVWA R8 Low proof not reserved: the combined browser XSS and R8 request budget leaves insufficient ordinary-scan allowance"
        }
        appendAutoDVWAR8NotAssessed(report, reason)
	}
	// The Low security blind SQL module receives the same 11-request
	// reservation as the previously validated ordinary SQL module. The
	// higher-level fallback remains available without changing its proof.
	sqlRunner := dvwasql.RunConfirmation
	sqlWorkflow := "dvwa-automatic-sql-confirm"
	sqlFindingName := "Bounded SQL injection verified in authorized DVWA lab"
	sqlVerifiedEffect := "Two independently verified read-only boolean predicates changed DVWA record selection with matching controls"
	if plan.Security == "low" {
		sqlRunner = dvwasql.RunBlindConfirmation
		sqlWorkflow = "dvwa-automatic-sql-blind-confirm"
		sqlFindingName = "Bounded blind SQL injection verified in authorized DVWA Low lab"
		sqlVerifiedEffect = "Two independent true/false SQL predicates changed DVWA blind exists/missing decisions; known/missing record controls and verified security pre/post checks passed"
	}
	sql, sqlErr := sqlRunner(ctx, dvwasql.Options{
		Target: report.Target, CookieEnv: cookieEnv, Security: plan.Security,
		Authorized: true, Active: true, Timeout: timeout,
	})
	report.Stats.RequestsTotal += sql.Requests
	report.Stats.ActiveRequests += sql.Requests
	report.Stats.WorkflowRequests += sql.Requests
	report.Stats.WorkflowHTTPGets += sql.Requests
	if sql.Requests > 3 {
		report.Stats.SQLControlGets += sql.Requests - 3
	}
	sqlOutcome := sql.Assessment
	sqlReason := sql.Reason
	if sqlErr != nil {
		sqlOutcome, sqlReason = "inconclusive", "DVWA SQL verification could not complete under approved preconditions"
	}
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
		Workflow: sqlWorkflow, Method: "GET", URL: sql.Endpoint,
		Parameter: "id", Outcome: sqlOutcome, Reason: sqlReason,
	})
	if sql.Requests > 0 {
		report.Stats.WorkflowsExecuted++
	} else {
		report.Stats.WorkflowsSkipped++
	}
	if sql.Status == "completed" && sql.SecurityVerifiedBefore && sql.SecurityVerifiedAfter && (sql.Assessment == "confirmed_lab_boolean_sqli" || sql.Assessment == "confirmed_lab_blind_boolean_sqli") && len(sql.Findings) > 0 {
		f := sql.Findings[0]
		report.Findings = append(report.Findings, scanner.Finding{
			Kind: "finding", RuleID: sqlWorkflow, VulnerabilityID: "php.sql_boolean_injection",
			Name: sqlFindingName, Severity: "medium", Status: "confirmed",
			URL: f.AffectedEndpoint, Parameter: f.Parameter, Evidence: f.Evidence,
			VerifiedEffect:       sqlVerifiedEffect,
			ExploitabilityStatus: "bounded_effect_verified", CVSSNotScoredReason: "Controlled DVWA SQL record selection only; broader data access and security impact not proven",
			Description: f.Limitations, Remediation: f.Remediation,
		})
	}
	if plan.BrowserXSS {
		runAutomaticDVWABrowserXSS(ctx, report, plan, cookieEnv, timeout)
		return
	}
	if plan.R8WeakID {
		appendAutoDVWAHTMLNotAssessedR8(report)
		return
	}
	reflect, reflectErr := dvwaxss.Run(ctx, dvwaxss.Options{
		Target: report.Target, CookieEnv: cookieEnv, Security: plan.Security,
		Authorized: true, Active: true, Timeout: timeout,
	})
	report.Stats.RequestsTotal += reflect.Requests
	report.Stats.ActiveRequests += reflect.Requests
	report.Stats.WorkflowRequests += reflect.Requests
	report.Stats.WorkflowHTTPGets += reflect.Requests
	reflOutcome := reflect.Assessment
	reflReason := reflect.Reason
	if reflectErr != nil {
		reflOutcome, reflReason = "inconclusive", "DVWA HTML-reflection verification could not complete under approved preconditions"
	}
	report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
		Workflow: "dvwa-automatic-html-reflection", Method: "GET", URL: report.Target + "vulnerabilities/xss_r/",
		Parameter: "name", Outcome: reflOutcome, Reason: reflReason,
	})
	if reflect.Requests > 0 {
		report.Stats.WorkflowsExecuted++
	} else {
		report.Stats.WorkflowsSkipped++
	}
	if reflect.Status == "completed" && reflect.SecurityVerifiedBefore && reflect.SecurityVerifiedAfter && reflect.Assessment == "raw_html_reflection_observed" && len(reflect.Findings) > 0 {
		f := reflect.Findings[0]
		report.Observations = append(report.Observations, scanner.Finding{
			Kind: "observation", RuleID: "dvwa-automatic-html-reflection", Name: "Raw HTML reflection in authorized DVWA lab",
			Severity: "info", Status: "observed", URL: f.Endpoint, Parameter: f.Parameter,
			Evidence:    f.Evidence + "; browser JavaScript execution not tested",
			Description: "Raw HTML reflection is not confirmation of browser-executable XSS.", Remediation: f.Remediation,
		})
	}
	if sql.Requests+reflect.Requests > autoDVWAReservedRequests {
		report.ParameterAssessments = append(report.ParameterAssessments, scanner.ParameterAssessment{
			Workflow: "dvwa-automatic-budget-check", Method: "GET", URL: report.Target,
			Outcome: "inconclusive", Reason: "DVWA module exceeded its reserved request budget; results require review",
		})
	}
}
