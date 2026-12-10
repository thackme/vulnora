package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thackme/vulnora/internal/advisory"
	"github.com/thackme/vulnora/internal/assessment"
	"github.com/thackme/vulnora/internal/authdiscovery"
	"github.com/thackme/vulnora/internal/authworkflow"
	"github.com/thackme/vulnora/internal/dvwacmd"
	"github.com/thackme/vulnora/internal/dvwasql"
	"github.com/thackme/vulnora/internal/dvwaxss"
	"github.com/thackme/vulnora/internal/inputinventory"
	"github.com/thackme/vulnora/internal/jsoninput"
	"github.com/thackme/vulnora/internal/operations"
	"github.com/thackme/vulnora/internal/profile"
	"github.com/thackme/vulnora/internal/scanner"
	"github.com/thackme/vulnora/internal/workflow"
)

// validateEvidenceReportPaths prevents the offline report command from overwriting
// its own source evidence or writing multiple formats to the same destination.
// Existing symlinks are resolved to catch alternate spellings of the same file.
func validateEvidenceReportPaths(inputs []string, manual string, outputs ...string) error {
	canonical := func(p string) (string, error) {
		path, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			path = resolved
		} else if !os.IsNotExist(err) {
			return "", err
		}
		if os.PathSeparator == '\\' {
			path = strings.ToLower(path)
		}
		return filepath.Clean(path), nil
	}
	protected := make(map[string]bool)
	for _, p := range append(append([]string{}, inputs...), manual) {
		if strings.TrimSpace(p) == "" {
			continue
		}
		path, err := canonical(p)
		if err != nil {
			return err
		}
		protected[path] = true
	}
	seen := make(map[string]bool)
	for _, p := range outputs {
		if strings.TrimSpace(p) == "" {
			continue
		}
		path, err := canonical(p)
		if err != nil {
			return err
		}
		if protected[path] {
			return fmt.Errorf("report output would overwrite input evidence: %s", p)
		}
		if seen[path] {
			return fmt.Errorf("multiple report outputs share a path: %s", p)
		}
		seen[path] = true
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}

func writePlanJSON(path string, plan profile.AssessmentPlan) error {
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}

func usage() {
	fmt.Fprintln(os.Stderr, "  vulnora version | doctor [-full] | check-update [-prerelease] | update [-prerelease] [-yes] (managed installation)")
	fmt.Fprintln(os.Stderr, "  vulnora advisory-update [-advisories FILE] [-force] (NVD metadata refresh incl. PHP version ranges; no target requests)")
	fmt.Fprintln(os.Stderr, "  vulnora operators [-json] [-class passive|build|request|active] (operator catalog for workflow authors)")
	fmt.Fprintln(os.Stderr, "  vulnora workflow-validate FILE|DIR ... (offline check of custom workflow definitions; see docs/WRITING_WORKFLOWS.md)")
	fmt.Fprintln(os.Stderr, "  vulnora dvwa-r8-authz -u HTTP_PRIVATE_DVWA_ROOT -nonadmin-cookie-env VULNORA_DVWA_NONADMIN_COOKIE -active -authorize-lab [-output r8-authz.json] (6 read-only GET requests)")
	fmt.Fprintln(os.Stderr, "Usage:\n  vulnora evidence-report -inputs REPORT1.json,REPORT2.json [-manual-xss MANUAL.json] [-output summary.json] [-markdown summary.md] (offline, no HTTP)\n  vulnora list [-rules checks]\n  vulnora dvwa-command-post -u HTTP_PRIVATE_LAB_DVWA_ROOT -expected-security low|high -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active [-output FILE] (7 bounded GET/POST requests)\n  vulnora dvwa-xss-reflect -u HTTP_PRIVATE_LAB_DVWA_ROOT -expected-security low|high -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active [-output FILE] (7 requests; raw markup only, not browser-executed XSS)\n  vulnora dvwa-sql-confirm -u HTTP_PRIVATE_LAB_DVWA_ROOT -expected-security low|high -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active [-output FILE] (11 request bounded confirmation)\n  vulnora dvwa-sql-compare -u HTTP_PRIVATE_LAB_DVWA_ROOT -expected-security low|high -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active [-output FILE]\n  vulnora auth-workflow -config FILE -authorize-lab -active [-output FILE]\n  vulnora auth-sql-check -u HTTP_PRIVATE_LAB_URL -login-url URL -verify-url URL -sql-endpoint URL -authorize-lab -active [-security-level low] [-output FILE]\n  vulnora auth-discover -u HTTP_PRIVATE_LAB_URL -login-url URL -verify-url URL -authorize-lab [-output FILE]\n  vulnora readiness -profile FILE [-u URL] [-active] [-fi-canary FILE -fi-marker MARKER]\n  vulnora preflight -profile FILE -u URL -active [-fi-canary FILE -fi-marker MARKER] [-timeout 5s]\n  vulnora binding-map -profile FILE -report REPORT.json [-output CANDIDATES.json] [-selections SELECT.json -output-profile PROFILE.json]\n  vulnora input-inventory -report SCAN.json [-output INVENTORY.json] (offline, no probes)\n  vulnora input-plan -inventory INVENTORY.json [-output PLAN.json] (offline, non-executable)\n  vulnora request-templates -inventory INVENTORY.json -plan PLAN.json [-output TEMPLATES.json] (offline, non-executable)\n  vulnora request-templates -validate TEMPLATES.json (offline only)\n  vulnora request-prepare -templates TEMPLATES.json [-output REVIEW.json] (offline only)\n  vulnora request-compose -inventory INVENTORY.json -templates TEMPLATES.json -baseline hello -changed world -out-dir DIR [-max-forms 2] [-conditional-candidates] [-report-only] (offline candidates)\n  vulnora request-workflow -config WORKFLOW.json|WORKFLOW.yaml [-plan | -authorize-lab -active] [-conditional] [-output RESULT.json] (bounded reviewed multi-operation workflow)\n  vulnora request-header-templates -templates TEMPLATES.json -form-id FORM_ID -output HEADER_TEMPLATES.json (offline)\n  vulnora request-operation -templates TEMPLATES.json -form-id FORM_ID -operation response.compare -baseline hello -changed world -authorize-lab -active [-output RESULT.json] (registered operation dispatcher)\n  vulnora request-get-compare -templates TEMPLATES.json -form-id FORM_ID -baseline hello -changed world -authorize-lab -active [-output COMPARE.json] (private lab repeatable GET comparison)\n  vulnora request-runtime-check -templates TEMPLATES.json -authorize-lab [-output RUNTIME.json] (read-only private lab GETs)\n  vulnora assessment-reconcile -plan PLAN.json -report REPORT.json [-output TRACE.json]\n  vulnora assessment-plan -profile FILE [-u URL] [-active -preflight] [-fi-canary FILE -fi-marker MARKER] [-output plan.json]\n  vulnora plan -workflows DIR [-workflow-ids id1,id2] | -profile profiles/lab-basic.json\n  vulnora advisory-check -php-version 8.2.12 [-advisories FILE] [-output results.json] (offline, no HTTP)\n  vulnora scan -u URL [-profile profiles/lab-basic.json] [-rules checks] [-workflows workflows] [-max-pages 10 (0 = unlimited)] [-max-requests 0 (0 = unlimited)] [-max-active-requests 20 (max 90; 0 = unlimited)] [-advisories intelligence/php-advisories.json] [-timeout 5s] [-scope host|path] [-cookie SESSION_COOKIE | -session-cookie-env ENV_NAME] [-session-verify-url URL -session-verify-marker TEXT] [-active] [-authorize-lab] [-auto-probes=true|false] [-fi-canary relative.txt -fi-marker UNIQUE_MARKER] [-output report.json] [-report=true|false]")
}
func main() {
	if len(os.Args) < 2 {
		err := vulnoraV1Home(os.Stdin, os.Stdout, cliTTY(), func(args []string) error {
			switch args[0] {
			case "doctor", "version", "check-update", "update":
				return managementCommand(args[0], args[1:])
			case "help":
				if len(args) > 1 && args[1] == "advanced" {
					usage()
				} else {
					cliHelp(os.Stdout)
				}
				return nil
			case "composer-review", "scan", "list", "plan", "evidence-report", "advisory-check", "advisory-update", "workflow-validate", "operators", "dvwa-r8-authz", "dvwa-command-post", "dvwa-xss-reflect", "dvwa-sql-confirm", "dvwa-sql-compare", "auth-workflow", "auth-discover", "auth-sql-check", "readiness", "preflight", "assessment-plan", "binding-map", "assessment-reconcile", "input-inventory", "input-plan", "request-templates", "request-prepare", "request-compose", "request-workflow", "request-header-templates", "request-operation", "request-get-compare", "request-runtime-check":
				executable, err := os.Executable()
				if err != nil {
					return err
				}
				cmd := exec.Command(executable, args...)
				cmd.Stdin = os.Stdin
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				// Run unchanged CLI commands in a child process. A scan or
				// report failure cannot terminate the interactive parent menu.
				return cmd.Run()
			default:
				return fmt.Errorf("unsupported interactive action: %s", args[0])
			}
		})
		if err != nil {
			fail(err)
		}
		return
	}
	switch os.Args[1] {
	case "help", "--help", "-h":
		if len(os.Args) > 2 && os.Args[2] == "advanced" {
			usage()
		} else {
			cliHelp(os.Stdout)
		}
	case "version", "doctor", "check-update", "update":
		if err := managementCommand(os.Args[1], os.Args[2:]); err != nil {
			fail(err)
		}
	case "advisory-update":
		fs := flag.NewFlagSet("advisory-update", flag.ExitOnError)
		path := fs.String("advisories", advisoryReadPath(), "existing advisory database")
		force := fs.Bool("force", false, "refresh even if cache is under 24 hours old")
		fs.Parse(os.Args[2:])
		writePath := advisoryWritePath(*path)
		db, updated, err := advisory.Refresh(context.Background(), *path, writePath, *force)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Advisory refresh: updated=%t curated=%d discovered=%d last_successful=%s database=%s\n", updated, len(db.Advisories), len(db.Discovered), db.LastSuccessfulRefresh, writePath)
	case "operators":
		fs := flag.NewFlagSet("operators", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "print JSON")
		class := fs.String("class", "", "only this safety class: passive|build|request|active")
		fs.Usage = func() { writeOperatorsUsage(fs.Output(), fs) }
		fs.Parse(os.Args[2:])
		if !validOperatorClass(*class) {
			fail(fmt.Errorf("unknown class %q (use passive|build|request|active)", *class))
		}
		cat := []operations.OperatorInfo{}
		for _, op := range operations.Catalog() {
			if *class == "" || op.Class == *class {
				cat = append(cat, op)
			}
		}
		if *asJSON {
			b, _ := json.MarshalIndent(cat, "", "  ")
			fmt.Println(string(b))
			break
		}
		for _, op := range cat {
			fmt.Printf("%-40s %-8s %s\n", op.Name, op.Class, op.Summary)
			if op.Fields != "see source" {
				fmt.Printf("%-40s %-8s fields: %s -> %s\n", "", "", op.Fields, op.Returns)
			}
		}
	case "workflow-validate":
		if len(os.Args) < 3 {
			fail(fmt.Errorf("usage: vulnora workflow-validate FILE|DIR ..."))
		}
		reg := workflow.DefaultRegistry()
		bad := 0
		for _, p := range os.Args[2:] {
			info, err := os.Stat(p)
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", p, err)
				bad++
				continue
			}
			if info.IsDir() {
				defs, err := workflow.Load(p, reg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "FAIL %v\n", err)
					bad++
					continue
				}
				for _, d := range defs {
					fmt.Printf("OK   %s (%s)\n", d.ID, d.Name)
				}
				continue
			}
			d, err := workflow.LoadFile(p, reg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL %v\n", err)
				bad++
				continue
			}
			fmt.Printf("OK   %s (%s) %s %s\n", d.ID, d.Name, d.CWE, d.Area)
		}
		if bad > 0 {
			os.Exit(1)
		}
	case "evidence-report":
		fs := flag.NewFlagSet("evidence-report", flag.ExitOnError)
		inputs := fs.String("inputs", "", "comma-separated existing JSON assessment reports")
		manual := fs.String("manual-xss", "", "optional operator-attested browser XSS evidence JSON")
		output := fs.String("output", "unified-evidence-v087.json", "output summary JSON")
		markdown := fs.String("markdown", "", "optional human-readable evidence summary Markdown")
		htmlPath := fs.String("html", "", "optional standalone HTML evidence report")
		fs.Parse(os.Args[2:])
		paths := []string{}
		for _, p := range strings.Split(*inputs, ",") {
			if strings.TrimSpace(p) != "" {
				paths = append(paths, strings.TrimSpace(p))
			}
		}
		if err := validateEvidenceReportPaths(paths, *manual, *output, *markdown, *htmlPath); err != nil {
			fail(err)
		}
		result, err := assessment.BuildUnifiedReport(paths, *manual)
		if err != nil {
			fail(err)
		}
		if err := writeJSON(*output, result); err != nil {
			fail(err)
		}
		if *markdown != "" {
			if err := assessment.WriteMarkdown(*markdown, result); err != nil {
				fail(err)
			}
		}
		if *htmlPath != "" {
			if err := assessment.WriteHTML(*htmlPath, result); err != nil {
				fail(err)
			}
		}
		fmt.Printf("Offline evidence summary: %d sources | confirmed=%d potential=%d negative=%d manual=%d | %s (no HTTP requests)\n", len(result.Sources), len(result.Confirmed), len(result.Potential), len(result.NegativeControls), len(result.ManualEvidence), *output)
	case "composer-review":
		fs := flag.NewFlagSet("composer-review", flag.ExitOnError)
		lock := fs.String("lock", "", "local Composer lockfile from an authorized deployment")
		installed := fs.String("installed", "", "local Composer installed.json metadata")
		output := fs.String("output", "", "optional JSON output")
		fs.Parse(os.Args[2:])
		if strings.TrimSpace(*lock) == "" && strings.TrimSpace(*installed) == "" {
			fail(fmt.Errorf("composer-review requires -lock or -installed"))
		}
		rows := make([]advisory.ComponentReview, 0)
		if *lock != "" {
			items, err := advisory.ReviewComposerLock(*lock)
			if err != nil {
				fail(err)
			}
			rows = append(rows, items...)
		}
		if *installed != "" {
			items, err := advisory.ReviewComposerInstalled(*installed)
			if err != nil {
				fail(err)
			}
			rows = append(rows, items...)
		}
		advisory.CorrelateComposerReviews(rows, *lock != "", *installed != "")
		fmt.Printf("Offline Composer inventory review: %d matching entries; installed deployment and exploitability not established\n", len(rows))
		for _, row := range rows {
			fmt.Printf("%s %s %s (%s): %s; exploitability=%s\n", row.Component, row.Version, row.CVE, row.InventoryKind, row.VersionStatus, row.Exploitability)
			fmt.Printf("Inventory correlation: %s\n", row.Correlation)
		}
		if *output != "" {
			if err := writeJSON(*output, rows); err != nil {
				fail(err)
			}
		}
	case "advisory-check":
		fs := flag.NewFlagSet("advisory-check", flag.ExitOnError)
		dbPath := fs.String("advisories", installedAsset(filepath.FromSlash("intelligence/php-advisories.json")), "local curated advisory database (no network)")
		version := fs.String("php-version", "", "exact observed PHP version, e.g. 8.2.12")
		output := fs.String("output", "", "optional JSON output")
		fs.Parse(os.Args[2:])
		if strings.TrimSpace(*version) == "" {
			fmt.Fprintln(os.Stderr, "Error: advisory-check requires -php-version (the exact PHP version observed on the target, e.g. -php-version 8.2.12).")
			fmt.Fprintln(os.Stderr, "Without a version, CVE applicability cannot be decided and every advisory would be reported as unknown.")
			fmt.Fprintln(os.Stderr, "Run 'vulnora advisory-check -h' for options.")
			os.Exit(2)
		}
		db, err := advisory.Load(*dbPath)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Checking PHP %s against %d curated and %d discovered advisories (offline, no HTTP)\n", strings.TrimSpace(*version), len(db.Advisories), len(db.Discovered))
		results := advisory.Evaluate(db, strings.TrimSpace(*version), "operator-supplied")
		for _, r := range results {
			fmt.Printf("%s: version=%s exposure=%s confidence=%s | %s\n", r.ID, r.VersionStatus, r.ExposureStatus, r.Confidence, r.Reason)
		}
		if *output != "" {
			if err := writeJSON(*output, results); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "list":
		fs := flag.NewFlagSet("list", flag.ExitOnError)
		dir := fs.String("rules", installedAsset("checks"), "legacy check directory")
		workflowsDir := fs.String("workflows", installedAsset("workflows"), "installed YAML/JSON workflow directory")
		legacyOnly := fs.Bool("legacy-only", false, "show only legacy checks (compatible with the former list command)")
		details := fs.Bool("details", false, "include workflow operator and prerequisite details")
		fs.Parse(os.Args[2:])
		*dir = resolvePackagedScanPath(*dir)
		rules, err := scanner.LoadRules(*dir)
		if err != nil {
			fail(err)
		}
		if *legacyOnly {
			writeLegacyRuleCatalog(os.Stdout, rules)
			break
		}
		*workflowsDir = resolvePackagedScanPath(*workflowsDir)
		defs, err := workflow.Load(*workflowsDir, workflow.DefaultRegistry())
		if err != nil {
			fail(err)
		}
		if len(defs) == 0 {
			fail(fmt.Errorf("no workflows found in %q", *workflowsDir))
		}
		writeWorkflowCatalog(os.Stdout, defs, "VULNERABILITY & WORKFLOW CATALOG", *details)
		writeLegacyRuleCatalog(os.Stdout, rules)
	case "auth-workflow":
		fs := flag.NewFlagSet("auth-workflow", flag.ExitOnError)
		path := fs.String("config", "", "strict declarative authenticated SQL observation JSON")
		planOnly := fs.Bool("plan", false, "validate declarative configuration offline; send no requests")
		authorize := fs.Bool("authorize-lab", false, "approve private-lab authentication")
		active := fs.Bool("active", false, "approve bounded SQL GET tests and DVWA security-setting POST")
		maxPages := fs.Int("max-pages", 15, "maximum authenticated HTML pages")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
		output := fs.String("output", "", "redacted JSON evidence report")
		fs.Parse(os.Args[2:])
		if *path == "" {
			fail(fmt.Errorf("auth-workflow requires -config"))
		}
		c, err := authworkflow.Load(*path)
		if err != nil {
			fail(err)
		}
		if *planOnly {
			fmt.Printf("Offline authenticated workflow: %s | operation=%s | endpoint=%s | target=%s (no network requests)\n", c.ID, c.VerificationOperation, c.SQL.Endpoint, c.Target)
			break
		}
		result, err := authworkflow.Run(context.Background(), c, *authorize, *active, *maxPages, *timeout)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Authenticated workflow: %s | auth=%s | security=%s | SQL=%s | HTTP requests=%d\n", result.WorkflowID, result.Authentication, result.Security.Outcome, result.Classification, result.RequestCount)
		if result.Assessment != nil {
			fmt.Printf("  Selected strategy: %s | SQL GET requests=%d | reason=%s\n", result.Assessment.SelectedStrategy, result.Assessment.Requests, result.Assessment.Reason)
		}
		fmt.Println("A semantic SQL differential remains an observation, not a confirmed vulnerability. No credential values or response bodies exported.")
		if *output != "" {
			if err := writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "dvwa-r8-authz":
		runDVWAR8AuthzCommand()
	case "dvwa-command-post":
		fs := flag.NewFlagSet("dvwa-command-post", flag.ExitOnError)
		target := fs.String("u", "", "private IPv4 DVWA lab root ending /dvwa/")
		security := fs.String("expected-security", "", "effective DVWA security low|high")
		cookieEnv := fs.String("cookie-env", "VULNORA_SESSION_COOKIE", "environment variable containing PHPSESSID and security cookies")
		authorize := fs.Bool("authorize-lab", false, "authorize private lab")
		active := fs.Bool("active", false, "authorize bounded harmless POST command-output controls")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout 1..15s")
		output := fs.String("output", "", "redacted JSON assessment report")
		fs.Parse(os.Args[2:])
		result, err := dvwacmd.Run(context.Background(), dvwacmd.Options{Target: *target, Security: *security, CookieEnv: *cookieEnv, Authorized: *authorize, Active: *active, Timeout: *timeout})
		if err != nil {
			fail(err)
		}
		fmt.Printf("DVWA POST command check: security=%s | outcome=%s | requests=%d/%d | findings=%d\n", result.SecurityLevel, result.Assessment, result.Requests, result.MaxRequests, len(result.Findings))
		if result.Reason != "" {
			fmt.Println("  Reason:", result.Reason)
		}
		if *output != "" {
			if err := writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "dvwa-xss-reflect":
		fs := flag.NewFlagSet("dvwa-xss-reflect", flag.ExitOnError)
		target := fs.String("u", "", "private IPv4 DVWA lab root ending /dvwa/")
		security := fs.String("expected-security", "", "expected DVWA low|high security")
		cookieEnv := fs.String("cookie-env", "VULNORA_SESSION_COOKIE", "environment variable containing PHPSESSID and security cookie")
		authorize := fs.Bool("authorize-lab", false, "authorize private laboratory target")
		active := fs.Bool("active", false, "authorize bounded inert markup reflection probes")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout 1..15s")
		output := fs.String("output", "", "redacted JSON report")
		fs.Parse(os.Args[2:])
		result, err := dvwaxss.Run(context.Background(), dvwaxss.Options{Target: *target, Security: *security, CookieEnv: *cookieEnv, Authorized: *authorize, Active: *active, Timeout: *timeout})
		if err != nil {
			fail(err)
		}
		fmt.Printf("DVWA reflected markup: level=%s | outcome=%s | requests=%d/%d | findings=%d\n", result.SecurityLevel, result.Assessment, result.Requests, result.MaxRequests, len(result.Findings))
		if result.Reason != "" {
			fmt.Println("  Reason:", result.Reason)
		}
		if *output != "" {
			if err := writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "dvwa-sql-confirm":
		fs := flag.NewFlagSet("dvwa-sql-confirm", flag.ExitOnError)
		target := fs.String("u", "", "private IPv4 DVWA lab root ending in /dvwa/")
		security := fs.String("expected-security", "", "effective DVWA level low or high")
		cookieEnv := fs.String("cookie-env", "VULNORA_SESSION_COOKIE", "environment variable containing session cookies")
		authorize := fs.Bool("authorize-lab", false, "explicit lab authorization")
		active := fs.Bool("active", false, "authorize eight controlled SQL GET requests")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout 1..15s")
		output := fs.String("output", "", "redacted JSON report")
		fs.Parse(os.Args[2:])
		result, err := dvwasql.RunConfirmation(context.Background(), dvwasql.Options{Target: *target, CookieEnv: *cookieEnv, Security: *security, Authorized: *authorize, Active: *active, Timeout: *timeout})
		if err != nil {
			fail(err)
		}
		fmt.Printf("DVWA SQL confirmation: level=%s | outcome=%s | exploitability=%s | requests=%d/%d | findings=%d\n", result.SecurityLevel, result.Assessment, result.ExploitabilityAssessment, result.Requests, result.MaxRequests, len(result.Findings))
		if result.Reason != "" {
			fmt.Println("  Reason:", result.Reason)
		}
		if *output != "" {
			if err := writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "dvwa-sql-compare":
		fs := flag.NewFlagSet("dvwa-sql-compare", flag.ExitOnError)
		target := fs.String("u", "", "private IPv4 lab DVWA root ending in /dvwa/")
		security := fs.String("expected-security", "", "effective DVWA security level: low or high")
		cookieEnv := fs.String("cookie-env", "VULNORA_SESSION_COOKIE", "env var containing PHPSESSID and security cookies")
		authorize := fs.Bool("authorize-lab", false, "explicitly approve private-lab assessment")
		active := fs.Bool("active", false, "approve four bounded SQL control GET requests")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout, 1..15s")
		output := fs.String("output", "", "redacted assessment JSON")
		fs.Parse(os.Args[2:])
		result, err := dvwasql.Run(context.Background(), dvwasql.Options{Target: *target, CookieEnv: *cookieEnv, Security: *security, Authorized: *authorize, Active: *active, Timeout: *timeout})
		if err != nil {
			fail(err)
		}
		fmt.Printf("DVWA SQL assessment: %s | security=%s | outcome=%s | requests=%d | reason=%s\n", result.Authentication, result.SecurityLevel, result.Assessment, result.Requests, result.Reason)
		if *output != "" {
			if err := writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "auth-discover":
		fs := flag.NewFlagSet("auth-discover", flag.ExitOnError)
		target := fs.String("u", "", "private IPv4 lab application URL, ending in /")
		login := fs.String("login-url", "", "full login page URL")
		verify := fs.String("verify-url", "", "full authenticated HTML verification URL")
		userEnv := fs.String("username-env", "VULNORA_USERNAME", "environment variable holding the lab username")
		passEnv := fs.String("password-env", "VULNORA_PASSWORD", "environment variable holding the lab password")
		authorize := fs.Bool("authorize-lab", false, "explicit authorization for one lab login and bounded GET crawl")
		maxPages := fs.Int("max-pages", 10, "maximum authenticated HTML pages (max 20)")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout (max 15s)")
		output := fs.String("output", "", "JSON discovery report (never includes credential or cookie values)")
		fs.Parse(os.Args[2:])
		if *target == "" || *login == "" || *verify == "" {
			fail(fmt.Errorf("auth-discover requires -u, -login-url and -verify-url"))
		}
		result, err := authdiscovery.Run(context.Background(), authdiscovery.Options{Target: *target, LoginURL: *login, VerifyURL: *verify, UsernameEnv: *userEnv, PasswordEnv: *passEnv, Authorized: *authorize, MaxPages: *maxPages, Timeout: *timeout})
		if err != nil {
			fail(err)
		}
		fmt.Printf("Authenticated discovery: %s | auth=%s | pages=%d | forms=%d | HTTP requests=%d | active vulnerability probes=0\n", result.Target, result.AuthStatus, len(result.Pages), len(result.Forms), result.Requests)
		for _, page := range result.Pages {
			fmt.Println("  HTML:", page)
		}
		for _, f := range result.Forms {
			fmt.Printf("  Form: %s | %s | fields=%s\n", f.Method, f.Action, strings.Join(f.Fields, ","))
		}
		if *output != "" {
			if err := authdiscovery.Write(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "auth-sql-check":
		fs := flag.NewFlagSet("auth-sql-check", flag.ExitOnError)
		target := fs.String("u", "", "explicit private IPv4 laboratory application root")
		login := fs.String("login-url", "", "lab login page")
		verify := fs.String("verify-url", "", "protected page used to verify login")
		sqlEndpoint := fs.String("sql-endpoint", "", "exact authenticated GET form action")
		sqlParameter := fs.String("sql-param", "id", "discovered GET form field")
		securityLevel := fs.String("security-level", "", "optional explicitly approved DVWA security level: low")
		securityVerifyURL := fs.String("security-verify-url", "", "authenticated DVWA security settings page (default /dvwa/security.php)")
		referenceID := fs.String("reference-id", "1", "known existing bounded numeric row ID")
		missingID := fs.String("missing-id", "99999", "known missing bounded numeric row ID")
		semanticRules := fs.String("sql-semantic-rules", "", "optional JSON file defining a redacted semantic result-matching rule")
		strategyFile := fs.String("sql-strategies", "", "optional JSON file of bounded predefined SQL contexts (max 4 strategies)")
		userEnv := fs.String("username-env", "VULNORA_USERNAME", "username environment variable")
		passEnv := fs.String("password-env", "VULNORA_PASSWORD", "password environment variable")
		authorize := fs.Bool("authorize-lab", false, "authorize one lab login and bounded HTML crawl")
		active := fs.Bool("active", false, "separately authorize four read-only SQL differential GET requests")
		maxPages := fs.Int("max-pages", 15, "maximum authenticated HTML pages (max 20)")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout (max 15s)")
		output := fs.String("output", "", "JSON evidence report (no credentials, cookies, bodies or payloads)")
		fs.Parse(os.Args[2:])
		if *target == "" || *login == "" || *verify == "" || *sqlEndpoint == "" {
			fail(fmt.Errorf("auth-sql-check requires -u -login-url -verify-url and -sql-endpoint"))
		}
		recordPattern := ""
		if *semanticRules != "" {
			rules, err := authdiscovery.LoadSemanticRules(*semanticRules)
			if err != nil {
				fail(err)
			}
			recordPattern = rules.RecordPattern
		}
		var strategies []authdiscovery.SQLStrategy
		if *strategyFile != "" {
			loaded, err := authdiscovery.LoadSQLStrategies(*strategyFile)
			if err != nil {
				fail(err)
			}
			strategies = loaded.Strategies
		}
		result, err := authdiscovery.Run(context.Background(), authdiscovery.Options{
			Target: *target, LoginURL: *login, VerifyURL: *verify,
			UsernameEnv: *userEnv, PasswordEnv: *passEnv,
			Authorized: *authorize, MaxPages: *maxPages, Timeout: *timeout, SecurityLevel: *securityLevel, SecurityVerifyURL: *securityVerifyURL,
			SQLCheck: &authdiscovery.SQLCheckOptions{Endpoint: *sqlEndpoint, Parameter: *sqlParameter, ReferenceID: *referenceID, MissingID: *missingID, RecordPattern: recordPattern, Strategies: strategies, Approved: *active},
		})
		if err != nil {
			fail(err)
		}
		fmt.Printf("Authenticated assessment: auth=%s | pages=%d | forms=%d | HTTP requests=%d\n", result.AuthStatus, len(result.Pages), len(result.Forms), result.Requests)
		if result.SecurityAssessment != nil {
			sec := result.SecurityAssessment
			fmt.Printf("  Security setting: requested=%s | outcome=%s | reason=%s\n", sec.Requested, sec.Outcome, sec.Reason)
		}
		if result.SQLAssessment != nil {
			c := result.SQLAssessment
			fmt.Printf("  SQL differential: %s | outcome=%s | controlled GET requests=%d\n  Reason: %s\n", c.Endpoint, c.Outcome, c.Requests, c.Reason)
			if c.SelectedStrategy != "" {
				fmt.Printf("  Evidence strategy: %s\n", c.SelectedStrategy)
			}
			if len(c.StrategyResults) > 0 {
				fmt.Printf("  Bounded strategies attempted: %d\n", len(c.StrategyResults))
			}
		}
		fmt.Println("Only the explicitly approved security-setting POST may change lab state after login; SQL checks use bounded GET requests. No vulnerability claim without stable four-control evidence. Secrets and response bodies are not exported.")
		if *output != "" {
			if err := authdiscovery.Write(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "readiness":
		fs := flag.NewFlagSet("readiness", flag.ExitOnError)
		path := fs.String("profile", "", "assessment profile JSON")
		target := fs.String("u", "", "optional target for offline URL approval validation")
		active := fs.Bool("active", false, "acknowledge active mode for offline readiness checks; does not send requests")
		canary := fs.String("fi-canary", "", "configured relative lab canary filename")
		marker := fs.String("fi-marker", "", "configured canary marker; value is not printed")
		fs.Parse(os.Args[2:])
		if *path == "" {
			fail(fmt.Errorf("readiness requires -profile"))
		}
		p, err := profile.Load(*path)
		if err != nil {
			fail(err)
		}
		if *target != "" {
			// Validate the intended host without requiring scan-time active approval.
			if err := p.ValidateTarget(*target, true); err != nil {
				fail(err)
			}
		}
		entries := p.Readiness(*active, *canary, *marker)
		fmt.Printf("Offline readiness: %s | %s (no network requests)\n", p.Manifest.ID, profile.ReadinessSummary(entries))
		for _, c := range entries {
			fmt.Printf("  %s | %s | %s", c.WorkflowID, c.Outcome, c.Reason)
			if c.ConfiguredPath != "" {
				fmt.Printf(" | path=%s | parameter=%s", c.ConfiguredPath, c.ConfiguredParameter)
			}
			fmt.Println()
		}
		fmt.Println("No network checks performed; endpoint presence, runtime dependencies, and vulnerability status remain unverified.")
	case "preflight":
		fs := flag.NewFlagSet("preflight", flag.ExitOnError)
		path := fs.String("profile", "", "approved assessment profile JSON")
		target := fs.String("u", "", "authorized loopback target URL")
		active := fs.Bool("active", false, "acknowledge approval to inspect active check endpoints; does not run test payloads")
		canary := fs.String("fi-canary", "", "configured relative canary filename; not read or sent during preflight")
		marker := fs.String("fi-marker", "", "configured canary marker; not transmitted or printed")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request HTTP timeout (max 15s)")
		fs.Parse(os.Args[2:])
		if *path == "" || *target == "" {
			fail(fmt.Errorf("preflight requires -profile and -u"))
		}
		p, err := profile.Load(*path)
		if err != nil {
			fail(err)
		}
		entries, err := p.Preflight(context.Background(), *target, *active, *canary, *marker, *timeout)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Read-only endpoint preflight: %s | %s\n", p.Manifest.ID, profile.PreflightSummary(entries))
		for _, e := range entries {
			fmt.Printf("  %s | %s | %s", e.WorkflowID, e.Outcome, e.Reason)
			if e.HTTPStatus != 0 {
				fmt.Printf(" | HTTP %d", e.HTTPStatus)
			}
			fmt.Println()
		}
		fmt.Println("No forms submitted and no vulnerability probes executed. Endpoint and input hints do not prove runtime readiness or security.")
	case "assessment-plan":
		fs := flag.NewFlagSet("assessment-plan", flag.ExitOnError)
		profilePath := fs.String("profile", "", "approved assessment profile")
		target := fs.String("u", "", "optional localhost target URL")
		active := fs.Bool("active", false, "authorize active checks; mandatory for read-only preflight")
		online := fs.Bool("preflight", false, "perform bounded, GET-only endpoint preflight (requires -active)")
		canary := fs.String("fi-canary", "", "configured relative canary filename")
		marker := fs.String("fi-marker", "", "configured canary marker, never printed or transmitted")
		timeout := fs.Duration("timeout", 5*time.Second, "preflight HTTP timeout (max 15s)")
		output := fs.String("output", "", "optional JSON plan file")
		fs.Parse(os.Args[2:])
		if *profilePath == "" {
			fail(fmt.Errorf("assessment-plan requires -profile"))
		}
		p, err := profile.Load(*profilePath)
		if err != nil {
			fail(err)
		}
		plan, err := p.BuildAssessmentPlan(context.Background(), *target, *active, *online, *canary, *marker, *timeout)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Assessment plan: %s | %s | checks=%d | eligible=%d | input_confirmation=%d | blocked=%d\n", plan.ProfileID, plan.Mode, plan.Summary.Total, plan.Summary.Eligible, plan.Summary.NeedsInputConfirmation, plan.Summary.Blocked)
		for _, entry := range plan.Entries {
			fmt.Printf("  %s | %s | %s", entry.WorkflowID, entry.Decision, entry.Reason)
			if entry.HTTPStatus != 0 {
				fmt.Printf(" | HTTP %d", entry.HTTPStatus)
			}
			fmt.Println()
		}
		fmt.Println(plan.Note)
		if *output != "" {
			if err := writePlanJSON(*output, plan); err != nil {
				fail(err)
			}
			fmt.Printf("Plan: %s\n", *output)
		}
	case "input-inventory":
		fs := flag.NewFlagSet("input-inventory", flag.ExitOnError)
		reportPath := fs.String("report", "", "completed scanner report JSON; offline only")
		output := fs.String("output", "", "optional sanitized input inventory JSON")
		fs.Parse(os.Args[2:])
		if *reportPath == "" {
			fail(fmt.Errorf("input-inventory requires -report"))
		}
		data, err := os.ReadFile(*reportPath)
		if err != nil {
			fail(err)
		}
		var report scanner.Report
		if err := jsoninput.Unmarshal(data, &report); err != nil {
			fail(err)
		}
		inventory, err := inputinventory.Build(report)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Offline input inventory: total=%d | candidate_only=%d | needs_approval=%d | manual_review=%d (no network requests)\n", inventory.Summary.Total, inventory.Summary.CandidateOnly, inventory.Summary.NeedsApproval, inventory.Summary.ManualReview)
		for _, input := range inventory.Inputs {
			fmt.Printf("  %s %s | %s | %s | %s\n", input.Method, input.Endpoint, input.Parameter, input.Category, input.Decision)
		}
		if *output != "" {
			if err := writeJSON(*output, inventory); err != nil {
				fail(err)
			}
			fmt.Println("Inventory:", *output)
		}
		fmt.Println("Candidates are not findings, validated bindings, or authorization to execute probes.")
	case "input-plan":
		fs := flag.NewFlagSet("input-plan", flag.ExitOnError)
		invPath := fs.String("inventory", "", "offline input inventory JSON")
		output := fs.String("output", "", "optional offline non-executable binding plan JSON")
		fs.Parse(os.Args[2:])
		if *invPath == "" {
			fail(fmt.Errorf("input-plan requires -inventory"))
		}
		data, err := os.ReadFile(*invPath)
		if err != nil {
			fail(err)
		}
		var inv inputinventory.Inventory
		if err = jsoninput.Unmarshal(data, &inv); err != nil {
			fail(err)
		}
		plan, err := inputinventory.Plan(inv)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Offline input plan: total=%d | candidates=%d | needs_template=%d | manual_review=%d (no network requests)\n", plan.Summary.Total, plan.Summary.Candidates, plan.Summary.NeedsRequestTemplate, plan.Summary.ManualReview)
		for _, entry := range plan.Proposals {
			fmt.Printf("  %s %s | %s | %s | %s\n", entry.Method, entry.Endpoint, entry.Parameter, entry.Decision, entry.Operation)
		}
		if *output != "" {
			if err = writeJSON(*output, plan); err != nil {
				fail(err)
			}
			fmt.Println("Plan:", *output)
		}
		fmt.Println(plan.Note)
	case "request-compose":
		fs := flag.NewFlagSet("request-compose", flag.ExitOnError)
		inventoryPath := fs.String("inventory", "", "completed offline input inventory")
		templatesPath := fs.String("templates", "", "reviewed offline request templates")
		baseline := fs.String("baseline", "", "operator-selected harmless baseline")
		changed := fs.String("changed", "", "operator-selected harmless changed input")
		outDir := fs.String("out-dir", "", "new output directory for generated candidates")
		maxForms := fs.Int("max-forms", 2, "maximum unique eligible GET forms (1-4)")
		reportOnly := fs.Bool("report-only", false, "write compatibility results even when no eligible form; never emit executable workflow")
		conditionalCandidates := fs.Bool("conditional-candidates", false, "offline automatic GET selection with observed-only same-form dependencies; review before execution")
		fs.Parse(os.Args[2:])
		if *inventoryPath == "" || *templatesPath == "" || *outDir == "" {
			fail(fmt.Errorf("request-compose requires -inventory, -templates and -out-dir"))
		}
		if *reportOnly && *conditionalCandidates {
			fail(fmt.Errorf("-conditional-candidates cannot be combined with -report-only"))
		}
		if _, err := os.Stat(*outDir); err == nil {
			fail(fmt.Errorf("output directory already exists: choose a new directory"))
		} else if !os.IsNotExist(err) {
			fail(err)
		}
		invData, err := os.ReadFile(*inventoryPath)
		if err != nil {
			fail(err)
		}
		templateData, err := os.ReadFile(*templatesPath)
		if err != nil {
			fail(err)
		}
		var inv inputinventory.Inventory
		var bundle inputinventory.TemplateBundle
		if err = jsoninput.Unmarshal(invData, &inv); err != nil {
			fail(err)
		}
		if err = jsoninput.Unmarshal(templateData, &bundle); err != nil {
			fail(err)
		}
		var composed inputinventory.Composition
		if *reportOnly {
			composed, err = inputinventory.ComposeCompatibilityReport(inv, bundle, *baseline, *changed, *maxForms)
		} else if *conditionalCandidates {
			composed, err = inputinventory.ComposeConditionalCandidates(inv, bundle, *baseline, *changed, *maxForms)
		} else {
			composed, err = inputinventory.ComposeWorkflow(inv, bundle, *baseline, *changed, *maxForms)
		}
		if err != nil {
			fail(err)
		}
		if err = os.Mkdir(*outDir, 0700); err != nil {
			fail(err)
		}
		if *reportOnly {
			report := struct {
				Target        string                                `json:"target"`
				Mode          string                                `json:"mode"`
				EligibleForms int                                   `json:"eligible_forms"`
				SkippedForms  int                                   `json:"skipped_forms"`
				Candidates    []inputinventory.CompositionCandidate `json:"candidates"`
				Skipped       []inputinventory.CompositionSkip      `json:"skipped"`
				Selection     inputinventory.SelectionReview        `json:"selection_review"`
				Note          string                                `json:"note"`
			}{composed.Target, "offline_compatibility_report", len(composed.Candidates), len(composed.Skipped), composed.Candidates, composed.Skipped, inputinventory.ReviewSelection(inv, composed), "Read-only compatibility report. No executable workflow generated, no HTTP requests made."}
			if err = writeJSON(filepath.Join(*outDir, "compatibility_report.json"), report); err != nil {
				fail(err)
			}
			fmt.Printf("Offline compatibility report: %d eligible forms, %d skipped | %s (no HTTP requests, no executable workflow)\n", len(composed.Candidates), len(composed.Skipped), *outDir)
			break
		}
		names := make([]string, 0, len(composed.Bundles))
		for name := range composed.Bundles {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if err = writeJSON(filepath.Join(*outDir, name), composed.Bundles[name]); err != nil {
				fail(err)
			}
		}
		if err = writeJSON(filepath.Join(*outDir, "candidate_workflow.json"), composed.Workflow); err != nil {
			fail(err)
		}
		// The existing restricted YAML parser accepts the exact subset emitted here.
		var yaml strings.Builder
		fmt.Fprintf(&yaml, "version: 1\ntarget: %s\nmax_assessment_requests: %d\nmax_network_requests: %d\nsteps:\n", strconv.Quote(composed.Target), composed.Workflow.MaxAssessmentRequests, composed.Workflow.MaxNetworkRequests)
		for _, step := range composed.Workflow.Steps {
			fmt.Fprintf(&yaml, "  - id: %s\n    templates: %s\n    form_id: %s\n    operation: %s\n    baseline: %s\n", step.ID, strconv.Quote(step.Templates), step.FormID, step.Operation, strconv.Quote(step.Baseline))
			if step.Changed != "" {
				fmt.Fprintf(&yaml, "    changed: %s\n", strconv.Quote(step.Changed))
			}
			if step.DependsOn != "" {
				fmt.Fprintf(&yaml, "    depends_on: %s\n    when: %s\n", step.DependsOn, step.When)
			}
		}
		parsed, parseErr := inputinventory.ParseReviewedWorkflow([]byte(yaml.String()))
		if parseErr != nil {
			fail(parseErr)
		}
		if len(parsed.Steps) != len(composed.Workflow.Steps) {
			fail(fmt.Errorf("generated YAML step count differs from JSON"))
		}
		for i, parsedStep := range parsed.Steps {
			original := composed.Workflow.Steps[i]
			if parsedStep.ID != original.ID || parsedStep.DependsOn != original.DependsOn || parsedStep.When != original.When || parsedStep.FormID != original.FormID || parsedStep.Operation != original.Operation {
				fail(fmt.Errorf("generated YAML changes a workflow binding or condition"))
			}
		}
		if err = os.WriteFile(filepath.Join(*outDir, "candidate_workflow.yaml"), []byte(yaml.String()), 0600); err != nil {
			fail(err)
		}
		report := struct {
			Target     string                                `json:"target"`
			Mode       string                                `json:"mode"`
			Candidates []inputinventory.CompositionCandidate `json:"candidates"`
			Skipped    []inputinventory.CompositionSkip      `json:"skipped"`
			Note       string                                `json:"note"`
		}{composed.Target, composed.Mode, composed.Candidates, composed.Skipped, composed.Note}
		if err = writeJSON(filepath.Join(*outDir, "composition_report.json"), report); err != nil {
			fail(err)
		}
		if *conditionalCandidates {
			if err = writeJSON(filepath.Join(*outDir, "selection_review.json"), inputinventory.ReviewSelection(inv, composed)); err != nil {
				fail(err)
			}
		}
		fmt.Printf("Offline workflow composition: %d eligible forms, %d operations, %d skipped | %s (no HTTP requests)\n", len(composed.Candidates), len(composed.Workflow.Steps), len(composed.Skipped), *outDir)
		fmt.Println("Review candidate_workflow.yaml and composition_report.json. Generation is not authorization for execution.")
	case "request-workflow":
		fs := flag.NewFlagSet("request-workflow", flag.ExitOnError)
		config := fs.String("config", "", "reviewed JSON or restricted YAML workflow (version 1)")
		planOnly := fs.Bool("plan", false, "validate all step bindings and budgets offline; no HTTP")
		conditional := fs.Bool("conditional", false, "opt-in bounded same-form conditional branching based on prior comparison evidence")
		authorize := fs.Bool("authorize-lab", false, "explicit private lab authorization")
		active := fs.Bool("active", false, "approve bounded workflow GET requests")
		timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout (max 15s)")
		output := fs.String("output", "", "workflow evidence report JSON")
		fs.Parse(os.Args[2:])
		if *config == "" {
			fail(fmt.Errorf("request-workflow requires -config"))
		}
		configData, err := os.ReadFile(*config)
		if err != nil {
			fail(err)
		}
		var plan inputinventory.ReviewedWorkflow
		if plan, err = inputinventory.ParseReviewedWorkflow(configData); err != nil {
			fail(err)
		}
		for i := range plan.Steps {
			path := plan.Steps[i].Templates
			// Templates are resolved relative to the workflow file, not the shell CWD.
			if !filepath.IsAbs(path) {
				path = filepath.Join(filepath.Dir(*config), path)
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				fail(readErr)
			}
			if err = jsoninput.Unmarshal(data, &plan.Steps[i].Bundle); err != nil {
				fail(err)
			}
		}
		if err = inputinventory.ValidateReviewedWorkflow(plan); err != nil {
			fail(err)
		}
		if *planOnly {
			fmt.Printf("Offline workflow validated: %d steps, assessment budget %d (no network requests)\n", len(plan.Steps), plan.MaxAssessmentRequests)
			break
		}
		var result inputinventory.WorkflowExecution
		if *conditional {
			result, err = inputinventory.ExecuteConditionalWorkflow(context.Background(), plan, *authorize, *active, *timeout)
		} else {
			result, err = inputinventory.ExecuteReviewedWorkflow(context.Background(), plan, *authorize, *active, *timeout)
		}
		if err != nil {
			fail(err)
		}
		fmt.Printf("Workflow %s: %d/%d assessment requests, %d/%d total HTTP requests | steps=%d\n", result.Decision, result.AssessmentRequests, result.MaxAssessmentRequests, result.NetworkRequests, result.MaxNetworkRequests, len(result.Steps))
		for _, step := range result.Steps {
			fmt.Printf("  %s | %s | %s | requests=%d\n", step.ID, step.Operation, step.Decision, step.AssessmentRequests)
		}
		if *output != "" {
			if err = writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "request-header-templates":
		fs := flag.NewFlagSet("request-header-templates", flag.ExitOnError)
		input := fs.String("templates", "", "existing reviewed GET request templates")
		formID := fs.String("form-id", "", "exact GET form identity")
		output := fs.String("output", "", "output header-observation request templates")
		fs.Parse(os.Args[2:])
		if *input == "" || *formID == "" || *output == "" {
			fail(fmt.Errorf("requires -templates, -form-id and -output"))
		}
		data, err := os.ReadFile(*input)
		if err != nil {
			fail(err)
		}
		var bundle inputinventory.TemplateBundle
		if err = jsoninput.Unmarshal(data, &bundle); err != nil {
			fail(err)
		}
		headers, err := inputinventory.HeaderTemplates(bundle, *formID)
		if err != nil {
			fail(err)
		}
		if err = writeJSON(*output, headers); err != nil {
			fail(err)
		}
		fmt.Println("Offline header-observation candidate:", *output, "(no requests or authorization generated)")
	case "request-operation", "request-get-compare":
		fs := flag.NewFlagSet("request-get-compare", flag.ExitOnError)
		file := fs.String("templates", "", "v0.73.1 or later request templates")
		operation := fs.String("operation", "response.compare", "exact registered operation ID, must match reviewed template")
		formID := fs.String("form-id", "", "exact reviewed form identity")
		baseline := fs.String("baseline", "", "approved harmless baseline text")
		changed := fs.String("changed", "", "approved harmless changed text")
		authorize := fs.Bool("authorize-lab", false, "authorize private lab access")
		active := fs.Bool("active", false, "authorize bounded GET assessment requests")
		timeout := fs.Duration("timeout", 5*time.Second, "request timeout (max 15s)")
		output := fs.String("output", "", "redacted comparison evidence JSON")
		fs.Parse(os.Args[2:])
		if *file == "" || *formID == "" {
			fail(fmt.Errorf("request-get-compare requires -templates and -form-id"))
		}
		if *timeout <= 0 || *timeout > 15*time.Second {
			fail(fmt.Errorf("timeout must be between 0 and 15s"))
		}
		data, err := os.ReadFile(*file)
		if err != nil {
			fail(err)
		}
		var bundle inputinventory.TemplateBundle
		if err := jsoninput.Unmarshal(data, &bundle); err != nil {
			fail(err)
		}
		result, err := inputinventory.ExecuteRegisteredOperation(context.Background(), bundle, inputinventory.OperationRequest{Operation: *operation, FormID: *formID, Baseline: *baseline, Changed: *changed, AuthorizeLab: *authorize, Active: *active, Timeout: *timeout})
		if err != nil {
			fail(err)
		}
		fmt.Printf("Operation %s: %s | %s | requests=%d | reason=%s\n", *operation, result.FormID, result.Decision, result.Requests, result.Reason)
		if *output != "" {
			if err := writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
	case "request-runtime-check":
		fs := flag.NewFlagSet("request-runtime-check", flag.ExitOnError)
		file := fs.String("templates", "", "v0.73 templates with exact form source pages")
		authorize := fs.Bool("authorize-lab", false, "explicitly approve read-only source-page GETs on private-IP lab")
		timeout := fs.Duration("timeout", 5*time.Second, "GET timeout (max 15s)")
		output := fs.String("output", "", "redacted runtime check report")
		fs.Parse(os.Args[2:])
		if *file == "" {
			fail(fmt.Errorf("request-runtime-check requires -templates"))
		}
		data, err := os.ReadFile(*file)
		if err != nil {
			fail(err)
		}
		var bundle inputinventory.TemplateBundle
		if err := jsoninput.Unmarshal(data, &bundle); err != nil {
			fail(err)
		}
		result, err := inputinventory.RuntimeValidate(context.Background(), bundle, *authorize, *timeout)
		if err != nil {
			fail(err)
		}
		for _, c := range result.Checks {
			fmt.Printf("%s | %s | %s | %s\n", c.FormID, c.Endpoint, c.Decision, c.Reason)
		}
		if *output != "" {
			if err := writeJSON(*output, result); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
		}
		fmt.Println(result.Note)
	case "request-prepare":
		fs := flag.NewFlagSet("request-prepare", flag.ExitOnError)
		templatesFile := fs.String("templates", "", "validated offline request-template bundle")
		output := fs.String("output", "", "optional JSON review report")
		fs.Parse(os.Args[2:])
		if *templatesFile == "" {
			fail(fmt.Errorf("request-prepare requires -templates"))
		}
		data, err := os.ReadFile(*templatesFile)
		if err != nil {
			fail(err)
		}
		var bundle inputinventory.TemplateBundle
		if err = jsoninput.Unmarshal(data, &bundle); err != nil {
			fail(err)
		}
		prep, err := inputinventory.Prepare(bundle)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Offline request preparation: total=%d | needs_runtime_confirmation=%d | needs_manual_review=%d | blocked=%d (no network requests)\n", prep.Summary.Total, prep.Summary.NeedsRuntimeConfirmation, prep.Summary.NeedsManualReview, prep.Summary.Blocked)
		for _, item := range prep.Requests {
			fmt.Printf("  %s %s | %s | %s | form=%s\n", item.Method, item.Endpoint, item.Parameter, item.Decision, item.FormID)
		}
		if *output != "" {
			if err := writeJSON(*output, prep); err != nil {
				fail(err)
			}
			fmt.Println("Preparation:", *output)
		}
		fmt.Println(prep.Note)
	case "request-templates":
		fs := flag.NewFlagSet("request-templates", flag.ExitOnError)
		invFile := fs.String("inventory", "", "offline input inventory JSON")
		planFile := fs.String("plan", "", "matching offline binding plan JSON")
		validateFile := fs.String("validate", "", "validate existing non-executable template bundle")
		output := fs.String("output", "", "optional output JSON")
		fs.Parse(os.Args[2:])
		var bundle inputinventory.TemplateBundle
		if *validateFile != "" {
			if *invFile != "" || *planFile != "" || *output != "" {
				fail(fmt.Errorf("-validate cannot be combined with generation flags"))
			}
			data, err := os.ReadFile(*validateFile)
			if err != nil {
				fail(err)
			}
			if err = jsoninput.Unmarshal(data, &bundle); err != nil {
				fail(err)
			}
		} else {
			if *invFile == "" || *planFile == "" {
				fail(fmt.Errorf("-inventory and -plan are both required"))
			}
			invBytes, err := os.ReadFile(*invFile)
			if err != nil {
				fail(err)
			}
			var inv inputinventory.Inventory
			if err = jsoninput.Unmarshal(invBytes, &inv); err != nil {
				fail(err)
			}
			planBytes, err := os.ReadFile(*planFile)
			if err != nil {
				fail(err)
			}
			var plan inputinventory.BindingPlan
			if err = jsoninput.Unmarshal(planBytes, &plan); err != nil {
				fail(err)
			}
			bundle, err = inputinventory.BuildTemplates(inv, plan)
			if err != nil {
				fail(err)
			}
		}
		if err := inputinventory.ValidateTemplates(bundle); err != nil {
			fail(err)
		}
		fmt.Printf("Offline request templates: total=%d | candidate_unverified=%d | needs_review=%d | blocked=%d (no network requests)\n", bundle.Summary.Total, bundle.Summary.CandidateUnverified, bundle.Summary.NeedsReview, bundle.Summary.Blocked)
		for _, entry := range bundle.Templates {
			fmt.Printf("  %s %s | %s | %s | controls=%d\n", entry.Method, entry.Endpoint, entry.Parameter, entry.Decision, len(entry.Controls))
		}
		if *output != "" {
			if err := writeJSON(*output, bundle); err != nil {
				fail(err)
			}
			fmt.Println("Templates:", *output)
		}
		fmt.Println(bundle.Note)
	case "binding-map":
		fs := flag.NewFlagSet("binding-map", flag.ExitOnError)
		profileFile := fs.String("profile", "", "existing approved profile JSON")
		reportFile := fs.String("report", "", "completed discovery scan report")
		output := fs.String("output", "", "optional binding candidate map JSON")
		selectionsFile := fs.String("selections", "", "optional explicit selection JSON array")
		outputProfile := fs.String("output-profile", "", "destination for manually rebound profile JSON")
		fs.Parse(os.Args[2:])
		if *profileFile == "" || *reportFile == "" {
			fail(fmt.Errorf("binding-map requires -profile and -report"))
		}
		if (*selectionsFile == "") != (*outputProfile == "") {
			fail(fmt.Errorf("-selections and -output-profile must be supplied together"))
		}
		p, err := profile.Load(*profileFile)
		if err != nil {
			fail(err)
		}
		data, err := os.ReadFile(*reportFile)
		if err != nil {
			fail(err)
		}
		var r scanner.Report
		if err = jsoninput.Unmarshal(data, &r); err != nil {
			fail(err)
		}
		bm, err := p.DiscoverBindingMap(r)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Offline binding map: %s | workflows=%d (no network requests)\n", bm.ProfileID, len(bm.Options))
		for _, option := range bm.Options {
			fmt.Printf("  %s | %s | candidates=%d\n", option.WorkflowID, option.Status, len(option.Candidates))
			for _, c := range option.Candidates {
				fmt.Printf("    %s %s | %s | name_match=%t | executable=%t | state_review=%t\n", c.Method, c.Endpoint, c.Parameter, c.ParameterNameMatchesProfile, c.ExecutionSupported, c.RequiresStateReview)
			}
		}
		if *output != "" {
			if err := writeJSON(*output, bm); err != nil {
				fail(err)
			}
			fmt.Println("Candidates:", *output)
		}
		if *selectionsFile != "" {
			selections, err := profile.ReadBindingSelections(*selectionsFile)
			if err != nil {
				fail(fmt.Errorf("invalid selection JSON: %w", err))
			}
			revised, err := p.ApplyBindingSelections(r, selections, *profileFile, *outputProfile)
			if err != nil {
				fail(err)
			}
			if err = profile.SaveReboundProfile(*outputProfile, revised); err != nil {
				fail(err)
			}
			if _, err = profile.Load(*outputProfile); err != nil {
				os.Remove(*outputProfile)
				fail(fmt.Errorf("rebound profile failed validation: %w", err))
			}
			fmt.Println("Manually rebound profile:", *outputProfile)
		}
		fmt.Println("Discovery candidates are not vulnerability findings. No requests or tests executed.")
	case "assessment-reconcile":
		fs := flag.NewFlagSet("assessment-reconcile", flag.ExitOnError)
		planFile := fs.String("plan", "", "previous assessment-plan JSON")
		reportFile := fs.String("report", "", "completed scanner report JSON")
		output := fs.String("output", "", "optional trace JSON output")
		fs.Parse(os.Args[2:])
		if *planFile == "" || *reportFile == "" {
			fail(fmt.Errorf("assessment-reconcile requires -plan and -report"))
		}
		planData, err := os.ReadFile(*planFile)
		if err != nil {
			fail(err)
		}
		var plan profile.AssessmentPlan
		if err = jsoninput.Unmarshal(planData, &plan); err != nil {
			fail(fmt.Errorf("invalid plan JSON: %w", err))
		}
		reportData, err := os.ReadFile(*reportFile)
		if err != nil {
			fail(err)
		}
		var report scanner.Report
		if err = jsoninput.Unmarshal(reportData, &report); err != nil {
			fail(fmt.Errorf("invalid report JSON: %w", err))
		}
		trace, err := profile.ReconcileAssessmentPlan(plan, report)
		if err != nil {
			fail(err)
		}
		fmt.Printf("Execution trace: %s | total=%d | confirmed=%d | inconclusive=%d | not_assessed=%d | plan_deviations=%d\n", trace.ProfileID, trace.Summary.Total, trace.Summary.Confirmed, trace.Summary.Inconclusive, trace.Summary.NotAssessed, trace.Summary.PlanDeviation)
		for _, e := range trace.Entries {
			fmt.Printf("  %s | planned=%s | execution=%s | outcome=%s\n", e.WorkflowID, e.PlannedDecision, e.Execution, e.Outcome)
		}
		fmt.Println(trace.Note)
		if *output != "" {
			if err := writeJSON(*output, trace); err != nil {
				fail(err)
			}
			fmt.Println("Trace:", *output)
		}
	case "plan":
		fs := flag.NewFlagSet("plan", flag.ExitOnError)
		directory := fs.String("workflows", installedAsset("workflows"), "YAML/JSON workflow directory (defaults to installed definitions)")
		selected := fs.String("workflow-ids", "", "optional comma-separated exact IDs")
		profilePath := fs.String("profile", "", "local assessment profile manifest")
		fs.Parse(os.Args[2:])
		workflowDirExplicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "workflows" {
				workflowDirExplicit = true
			}
		})
		if *profilePath != "" {
			if workflowDirExplicit || *selected != "" {
				fail(fmt.Errorf("-profile cannot be combined with -workflows or -workflow-ids"))
			}
			loaded, err := profile.Load(*profilePath)
			if err != nil {
				fail(err)
			}
			checks := make([]catalogProfileCheck, 0, len(loaded.Manifest.Checks))
			for _, c := range loaded.Manifest.Checks {
				item := catalogProfileCheck{id: c.WorkflowID, mode: c.Mode, directory: c.Directory}
				if c.Discovery != nil {
					item.maps = c.Discovery.Category
					item.confidence = c.Discovery.Confidence
					item.reason = c.Discovery.Reason
				}
				checks = append(checks, item)
			}
			writeProfileCatalog(os.Stdout, loaded.Manifest.ID, loaded.Manifest.Name, checks)
			return
		}
		*directory = resolvePackagedScanPath(*directory)
		defs, err := workflow.Load(*directory, workflow.DefaultRegistry())
		if err != nil {
			fail(err)
		}
		if len(defs) == 0 {
			fail(fmt.Errorf("no workflows found in %q", *directory))
		}
		if *selected != "" {
			defs, err = scanner.SelectWorkflowIDs(defs, strings.Split(*selected, ","))
			if err != nil {
				fail(err)
			}
		}
		writeWorkflowCatalog(os.Stdout, defs, "WORKFLOW EXECUTION PLAN", true)
		fmt.Println("No requests sent. Active workflows require explicit -active at scan time; review targets and side effects before approval.")
	case "scan":
		fs := flag.NewFlagSet("scan", flag.ExitOnError)
		target := fs.String("u", "", "authorized target URL")
		dir := fs.String("rules", installedAsset("checks"), "legacy JSON rule directory")
		workflows := fs.String("workflows", installedAsset("workflows"), "YAML/JSON workflow directory")
		maxPages := fs.Int("max-pages", scanner.DefaultMaxPages, "maximum pages to crawl, not an HTTP request ceiling (0 = unlimited, explicit opt-in)")
		maxRequests := fs.Int("max-requests", 0, "hard ceiling for all HTTP requests including redirects (0 = unlimited)")
		composerInstalled := fs.String("composer-installed", "", "optional local Composer installed.json metadata")
		composerLock := fs.String("composer-lock", "", "optional local Composer lockfile supplied for inventory review")
		advisories := fs.String("advisories", advisoryReadPath(), "local PHP advisory JSON for automatic offline version applicability correlation")
		deploymentBuild := fs.String("deployment-build", "", "P139 build provenance JSON")
		deploymentRuntime := fs.String("deployment-runtime", "", "P140 runtime provenance JSON")
		deploymentContainer := fs.String("deployment-container", "", "selected deployment container")
		deploymentTarget := fs.String("deployment-target", "", "exact authorized scan target")
		sqlFormValues := fs.String("sql-form-values", "", "local JSON references to environment-backed GET/approved read-only POST form fields and baseline marker")
		timeout := fs.Duration("timeout", 5*time.Second, "HTTP timeout")
		output := fs.String("output", "", "optional JSON output filename")
		autoReport := fs.Bool("report", true, "automatically generate summary JSON, Markdown and HTML when -output is set")
		refreshAdvisories := fs.Bool("refresh-advisories", false, "before scanning, refresh NVD PHP advisory metadata if the local catalog is over 24 hours old (contacts NVD only, never the target; failures are warnings)")
		openReport := fs.Bool("open-report", true, "open generated HTML report in the default browser after a completed scan")
		scope := fs.String("scope", "host", "scope: host or path")
		cookie := fs.String("cookie", "", "authorized HTTP session cookie (not stored in reports; avoid shell history)")
		sessionCookieEnv := fs.String("session-cookie-env", "", "name of environment variable containing named HTTP session cookies")
		mutUserEnv := fs.String("mutillidae-user-env", "", "environment variable containing authorized Mutillidae username")
		mutPasswordEnv := fs.String("mutillidae-password-env", "", "environment variable containing authorized Mutillidae password")
		mutSecurity := fs.String("mutillidae-security-level", "", "opt-in private Mutillidae lab security initialization (0 vulnerable or 5 secure; requires authorized credential login)")
		cgiURL := fs.String("cgi-check-url", "", "opt-in exact in-scope /php-cgi/php-cgi.exe endpoint; requires private IPv4, -active, -authorize-lab")
		r3ControlFile := fs.String("r3-control-file", "", "optional exact R3 approval JSON override; authorized loopback lab uses installed config/r3/loopback-8080.json")
		r4ControlFile := fs.String("r4-control-file", "", "opt-in exact loopback POST deserialization fixture and non-secret control markers JSON")
		r2ProgressURL := fs.String("r2-progress-url", "", "opt-in exact loopback /r2-session-progress.php fixture; requires -active -authorize-lab and bounded requests")
		r2NativeLab := fs.Bool("r2-native-lab", false, "opt-in isolated PHP 8.3.36/8.3.37 ASan diagnostic; local loopback Docker only, requires -active -authorize-lab and -output")
		r6SQLLab := fs.Bool("r6-sql-lab", false, "opt-in source-attested bounded SQLite proof on authorized 127.0.0.1:<port> lab; requires -active -authorize-lab and -output")
		r7TraversalLab := fs.Bool("r7-traversal-lab", false, "opt-in source-attested 15-GET outside-document-root lab proof on exact 127.0.0.1:18141; requires -active -authorize-lab -output")
		sessionVerifyURL := fs.String("session-verify-url", "", "in-scope protected URL for cookie-dependent authentication verification")
		sessionVerifyMarker := fs.String("session-verify-marker", "", "non-secret response marker present only for authenticated users")
		authContexts := fs.String("auth-contexts", "", "optional JSON mapping named contexts to cookie environment variable names")
		maxActive := fs.Int("max-active-requests", scanner.DefaultMaxActiveRequests, "cap on active (test-input) requests; 1-20, up to 90 with -active -authorize-lab -scope path and finite -max-requests, or 0 = unlimited (explicit opt-in; requires -active -authorize-lab -scope path)")
		active := fs.Bool("active", false, "enable bounded active workflow requests and automatic probes")
		workflowIDs := fs.String("workflow-ids", "", "comma-separated exact installed/custom workflow IDs (fail closed)")
		profilePath := fs.String("profile", "", "local assessment profile (loopback only)")
		authorizeLab := fs.Bool("authorize-lab", false, "explicit approval for the fixed first-class private DVWA lab workflow")
		autoProbes := fs.Bool("auto-probes", true, "enable built-in automatic GET probes when -active is set; set false to run workflow probes only")
		browserXSS := fs.Bool("browser-xss", false, "opt-in private DVWA Playwright Chromium XSS proof; seven bounded top-level GET navigations; Node.js and Playwright required")
		fiCanary := fs.String("fi-canary", "", "optional relative non-sensitive lab canary file (requires -active and -fi-marker)")
		fiMarker := fs.String("fi-marker", "", "expected unique content of the lab canary (requires -fi-canary)")
		discoveryOnly := fs.Bool("discovery-only", false, "pure reconnaissance: crawl and map the attack surface (endpoints, forms, technologies) only; run no detection, probes, workflows or advisory correlation and produce no findings")
		fs.Parse(os.Args[2:])
		if *refreshAdvisories {
			writePath := advisoryWritePath(*advisories)
			if db, updated, err := advisory.Refresh(context.Background(), *advisories, writePath, false); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: advisory refresh failed; using existing catalog: %v\n", err)
			} else {
				// Scan with the refreshed copy, which may live in the per-user
				// overlay when the installed catalog is read-only.
				*advisories = writePath
				fmt.Printf("Advisory refresh: updated=%t curated=%d discovered=%d last_successful=%s database=%s\n", updated, len(db.Advisories), len(db.Discovered), db.LastSuccessfulRefresh, writePath)
			}
		}
		// Treat an empty HTTP root path and an explicit slash identically.
		// Normalize before fixture validation and workflow selection.
		*target = normalizeScanRootURL(*target)
		// Installed MSI/DEB/RPM deployments own these bundled resources.
		// Resolve only recognized relative package paths that do not exist
		// at the caller's current working directory. Preserve explicit
		// absolute paths and existing caller-selected files.
		*dir = resolvePackagedScanPath(*dir)
		*workflows = resolvePackagedScanPath(*workflows)
		*advisories = resolvePackagedScanPath(*advisories)
		*r3ControlFile = resolvePackagedScanPath(*r3ControlFile)
		if *target == "" {
			fmt.Fprintln(os.Stderr, "Error: scan requires -u URL (the authorized target to assess).")
			fmt.Fprintln(os.Stderr, "Example: vulnora scan -u http://127.0.0.1:8080/ -scope path -output report.json")
			fmt.Fprintln(os.Stderr, "Run 'vulnora scan -h' for all scan options.")
			os.Exit(2)
		}
		if *maxPages < 0 {
			fail(fmt.Errorf("-max-pages cannot be negative (use 0 for unlimited)"))
		}
		if *maxRequests < 0 {
			fail(fmt.Errorf("-max-requests cannot be negative (use 0 for unlimited)"))
		}
		if *maxActive < 0 {
			fail(fmt.Errorf("-max-active-requests cannot be negative (use 0 for unlimited)"))
		}
		unlimitedActive := false
		if *maxActive == 0 {
			if !*active || !*authorizeLab || *scope != "path" {
				fail(fmt.Errorf("-max-active-requests 0 (unlimited) requires -active -authorize-lab -scope path"))
			}
			unlimitedActive = true
			*maxActive = scanner.UnlimitedActiveBudget
			fmt.Fprintln(os.Stderr, "Warning: -max-active-requests 0 removes the active-request ceiling; each check still uses its own bounded request budget. Use only on targets you are authorized to test.")
		}
		pageLimit := *maxPages
		if pageLimit == 0 {
			pageLimit = scanner.UnlimitedPages
			if *maxRequests == 0 {
				fmt.Fprintln(os.Stderr, "Warning: -max-pages 0 and -max-requests 0 remove both crawl limits; the scan runs until the in-scope site is exhausted. The active-request cap still applies unless -max-active-requests 0.")
			}
		}
		workflowsExplicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "workflows" {
				workflowsExplicit = true
			}
		})
		var loadedProfile *profile.Loaded
		if *profilePath != "" {
			if workflowsExplicit || *workflowIDs != "" {
				fail(fmt.Errorf("-profile cannot be combined with -workflows or -workflow-ids"))
			}
			p, err := profile.Load(*profilePath)
			if err != nil {
				fail(err)
			}
			if err = p.ValidateTarget(*target, *active); err != nil {
				fail(err)
			}
			loadedProfile = &p
		}
		ids := []string(nil)
		if *workflowIDs != "" {
			ids = strings.Split(*workflowIDs, ",")
		}
		// A packaged loopback approval is a candidate only for the exact
		// authorized lab. Every custom R3 target still requires an explicit
		// user-supplied approval file, scope and existing scanner validation.
		*r3ControlFile = defaultR3ApprovalFile(*r3ControlFile, *target, *scope, *active, *authorizeLab, *maxRequests)
		// The PHP lab is distributed separately. Normal scans never require
		// its path; source-attested loopback diagnostics may use an optional
		// environment-configured lab location or available source fixtures.
		localLabDir := os.Getenv("VULNORA_LAB_DIR")
		cfg := scanner.Config{R6LegacyProof: *r6SQLLab, R3ControlFile: *r3ControlFile, R4ControlFile: *r4ControlFile, R2ProgressURL: *r2ProgressURL, CGIURL: *cgiURL, WorkflowIDs: ids, Target: *target, RulesDir: *dir, WorkflowsDir: *workflows, LabDir: localLabDir, RequireWorkflows: workflowsExplicit || len(ids) > 0, MaxPages: pageLimit, MaxRequests: *maxRequests, MaxActiveRequests: *maxActive, UnlimitedActive: unlimitedActive, AdvisoriesFile: *advisories, ComposerLockFile: *composerLock, ComposerInstalledFile: *composerInstalled, SQLFormValuesFile: *sqlFormValues, Timeout: *timeout, Scope: *scope, Cookie: *cookie, SessionCookieEnv: *sessionCookieEnv, MutillidaeUserEnv: *mutUserEnv, MutillidaePasswordEnv: *mutPasswordEnv, MutillidaeSecurityLevel: *mutSecurity, SessionVerifyURL: *sessionVerifyURL, SessionVerifyMarker: *sessionVerifyMarker, AuthContextsFile: *authContexts, Active: *active, AuthorizeLab: *authorizeLab, DisableAutoProbes: !*autoProbes, FICanary: *fiCanary, FIMarker: *fiMarker, DiscoveryOnly: *discoveryOnly}
		provided := 0

		for _, value := range []string{
			*deploymentBuild,
			*deploymentRuntime,
			*deploymentContainer,
			*deploymentTarget,
		} {
			if strings.TrimSpace(value) != "" {
				provided++
			}
		}

		if provided != 0 && provided != 4 {
			fail(fmt.Errorf("all four deployment flags are required together"))
		}

		if provided == 4 {
			if *deploymentTarget != *target {
				fail(fmt.Errorf("deployment target must exactly match -u"))
			}

			identity, err := scanner.LoadDeploymentIdentity(
				*deploymentBuild,
				*deploymentRuntime,
				*deploymentContainer,
			)
			if err != nil {
				fail(fmt.Errorf("deployment manifest: %w", err))
			}

			cfg.DeploymentIdentity = &identity
			cfg.DeploymentTarget = *deploymentTarget
		}
		if loadedProfile != nil {
			cfg.WorkflowDefinitions = loadedProfile.Definitions
			cfg.DiscoveryFilters = loadedProfile.DiscoveryFilters
			cfg.WorkflowsDir = ""
			cfg.DisableAutoProbes = true
		}
		if *output != "" && *autoReport {
			paths := scanEvidenceOutputPaths(*output)
			if err := validateEvidenceReportPaths([]string{*output}, "", paths.JSON, paths.Markdown, paths.HTML); err != nil {
				fail(err)
			}
		}
		// Automatic native proofs require the existing, exact source-attested
		// localhost fixtures. Real-world targets use generic YAML/JSON workflows.
		enableR6SQLLab, enableR7TraversalLab := selectAutomaticLabProofs(automaticLabProofOptions{
			Target: *target, Scope: *scope, Output: *output,
			Active: *active, Authorized: *authorizeLab,
			MaxRequests: *maxRequests, MaxActive: *maxActive,
			Cookie: *cookie, SessionCookieEnv: *sessionCookieEnv,
			AuthContexts: *authContexts, SessionVerifyURL: *sessionVerifyURL,
			MutillidaeUserEnv: *mutUserEnv, MutillidaePasswordEnv: *mutPasswordEnv,
			Profile: *profilePath, WorkflowIDs: *workflowIDs,
			R2Native:    *r2NativeLab,
			RequestedR6: *r6SQLLab, RequestedR7: *r7TraversalLab,
		})
		if *r2NativeLab {
			if err := validateR2NativeLabMode(*target, *output, *active, *authorizeLab); err != nil {
				fail(err)
			}
		}
		if enableR6SQLLab {
			if err := validateR6SQLLabMode(*target, *scope, *output, *active, *authorizeLab, *maxRequests, *maxActive); err != nil {
				fail(err)
			}
			if *cookie != "" || *sessionCookieEnv != "" || *authContexts != "" || *profilePath != "" {
				fail(fmt.Errorf("-r6-sql-lab cannot use scan cookies, authentication contexts, or profiles"))
			}
		}
		if enableR7TraversalLab {
			if enableR6SQLLab || *r2NativeLab {
				fail(fmt.Errorf("-r7-traversal-lab is exclusive of other native laboratory proof modes"))
			}
			if err := validateR7TraversalLabMode(*target, *scope, *output, *active, *authorizeLab, *maxRequests, *maxActive); err != nil {
				fail(err)
			}
			if *cookie != "" || *sessionCookieEnv != "" || *authContexts != "" || *profilePath != "" {
				fail(fmt.Errorf("-r7-traversal-lab cannot use scan cookies, authentication contexts, or profiles"))
			}
		}

		// Keep the 15-request source-attested R6 laboratory proof within the
		// caller's active-request ceiling, while allowing ordinary R6/R7
		// workflows to run first under the remaining shared budget.
		// Reserve fixed laboratory proof slots from the caller's active budget.
		// Scanner and proof together must still fit the original hard ceiling.
		proofReservation := 0
		if enableR6SQLLab {
			proofReservation = r6LabRequestBudget
		}
		if enableR7TraversalLab {
			proofReservation = r7LabRequestBudget
		}
		if proofReservation > 0 {
			cfg.MaxActiveRequests -= proofReservation
			if cfg.MaxActiveRequests < 1 {
				cfg.MaxActiveRequests = 1
			}
		}
		// Private DVWA: reserve independent, verified SQL and inert HTML controls
		// within the user's existing HTTP and active-request budgets.
		autoDVWA := selectAutomaticDVWA(autoDVWAOptions{
			Target: *target, Scope: *scope, CookieEnv: *sessionCookieEnv,
			RawCookie: *cookie, MutillidaeUserEnv: *mutUserEnv, BrowserXSS: *browserXSS,
			Profile: *profilePath, WorkflowIDs: *workflowIDs,
			Active: *active, Authorized: *authorizeLab,
			MaxRequests: *maxRequests, MaxActiveRequests: *maxActive,
			Timeout: *timeout,
		})
		if *browserXSS && !autoDVWA.Enabled {
			fail(fmt.Errorf("-browser-xss requires the authorized private DVWA normal automatic scan and remaining request budget: %s", autoDVWA.Reason))
		}
		if autoDVWA.Enabled {
			cfg.MaxRequests -= autoDVWA.ReservedRequests()
			cfg.MaxActiveRequests -= autoDVWA.ReservedRequests()
		}
		// Mutillidae authenticated DNS command compatibility is automatic
		// only on a private, explicitly authorized and budgeted full scan.
		autoMutR5 := selectAutomaticMutR5(autoMutR5Options{
			Target: *target, Scope: *scope,
			UserEnv: *mutUserEnv, PasswordEnv: *mutPasswordEnv,
			Profile: *profilePath, WorkflowIDs: *workflowIDs,
			RawCookie: *cookie, SessionCookieEnv: *sessionCookieEnv,
			SecurityLevel: *mutSecurity, Active: *active, Authorized: *authorizeLab,
			Timeout: *timeout, MaxRequests: *maxRequests, MaxActiveRequests: *maxActive,
		})
		if autoMutR5.Enabled {
			cfg.MaxRequests -= mutR5MaxReservedRequests
			cfg.MaxActiveRequests -= mutR5MaxReservedRequests
		}
		report, err := scanner.Run(context.Background(), cfg)
		if err != nil {
			fail(err)
		}
		if autoMutR5.Eligible {
			runAutomaticMutR5(context.Background(), &report, autoMutR5, *mutUserEnv, *mutPasswordEnv, *timeout)
		}
		if autoDVWA.Eligible {
			if autoDVWA.Enabled {
				runAutomaticDVWA(context.Background(), &report, autoDVWA, *sessionCookieEnv, *timeout)
			} else {
				appendAutoDVWANotAssessed(&report, autoDVWA.Reason)
			}
		}
		if loadedProfile != nil {
			report.ParameterAssessments = scanner.CanonicalParameterAssessments(report.ParameterAssessments)
			coverage := loadedProfile.Coverage(report)
			report.Profile = &scanner.ProfileSummary{ID: loadedProfile.Manifest.ID, Name: loadedProfile.Manifest.Name, Coverage: coverage, CoverageSummary: scanner.SummarizeCoverage(coverage), ParameterCoverage: loadedProfile.ParameterCoverage(report), BindingDiagnostics: loadedProfile.BindingDiagnostics(report)}
		}
		if *r2NativeLab {
			if report.Status != "completed" || report.PHPVersionEvidence.Status != "observed" || report.PHPVersionEvidence.Version != "8.3.36" {
				report.R2NativeLab = &scanner.R2NativeLabEvidence{
					Status: "inconclusive", AffectedPHP: "8.3.36", FixedPHP: "8.3.37",
					TargetExploitability: "not_established",
					Reason:               "scanned loopback runtime is not an independently observed PHP 8.3.36 deployment; native lab not run",
				}
			} else {
				var nativeErr error
				report.R2NativeLab, nativeErr = runR2NativeLab(context.Background(), *output)
				if nativeErr != nil {
					fmt.Fprintf(os.Stderr, "R2 native lab inconclusive (web scan still complete): %s\n", nativeErr)
				}
			}
		}
		if enableR6SQLLab {
			ev := scanner.R6SQLLabEvidence{Status: "inconclusive", Reason: "R6 native SQL lab proof not attempted", Scope: "owned_loopback_sqlite_fixture", Exploitability: "not_established"}
			switch {
			case report.Status != "completed":
				ev.Reason = "web scan did not complete; R6 proof not attempted"
			case report.AuthStatus != "not-configured":
				ev.Reason = "R6 proof requires an unauthenticated owned loopback lab"
			case report.Stats.RequestsTotal+r6LabRequestBudget > *maxRequests || report.Stats.ActiveRequests+r6LabRequestBudget > *maxActive:
				ev.Reason = "R6 proof requires 15 remaining HTTP requests and 15 remaining active-request budget slots"
			default:
				_, dirErr := os.Getwd()
				if dirErr != nil {
					ev.Reason = "R6 working directory unavailable"
				} else {
					var proofErr error
					ev, proofErr = runR6SQLLab(context.Background(), *target, cfg.LabDir, *timeout)
					report.Stats.RequestsTotal += ev.Requests
					report.Stats.ActiveRequests += ev.Requests
					report.Stats.WorkflowRequests += ev.Requests
					report.Stats.WorkflowHTTPGets += ev.Requests
					report.Stats.SQLControlGets += ev.Requests - boolToInt(ev.Requests > 0)
					if proofErr != nil {
						fmt.Fprintf(os.Stderr, "R6 bounded SQLite lab inconclusive: %s\n", proofErr)
					} else if ev.Status == "confirmed_bounded_sql_query_effect" {
						report.Findings = append(report.Findings, scanner.Finding{
							Kind: "finding", RuleID: "r6-bounded-sqlite-lab", VulnerabilityID: "php.sql_injection_bounded_sqlite_lab",
							Name:     "Controlled SQLite query manipulation verified in owned loopback PHP fixture",
							Severity: "medium", Status: "confirmed",
							URL:                  strings.TrimSuffix(*target, "/") + "/sql-vulnerable.php",
							Parameter:            "item",
							Evidence:             "Server-side source SHA-256 matched both local PHP query fixtures; 12 repeated read-only baseline/true/false controls plus 2 invalid-input rejections passed across vulnerable/secure endpoints; fixed SQL data only",
							VerifiedEffect:       "Read-only in-memory SQLite SELECT returned a row under a fixed true condition and no row under a fixed false condition in the source-attested vulnerable fixture; the prepared-statement fixture rejected both as IDs",
							ExploitabilityStatus: "bounded_effect_verified",
							CVSSNotScoredReason:  "Only a fixed lab query effect is verified; wider SQL access, data impact and exploitability are not established",
							Description:          "Owned loopback SQL injection training fixture concatenates the approved item parameter into an in-memory SQLite SELECT while the secure fixture binds the same input as a parameter; no sensitive data is queried",
							Remediation:          "Use bound parameters for SQL, enforce server-side input validation and minimize database privileges",
						})
						report.ParameterAssessments = append(report.ParameterAssessments,
							scanner.ParameterAssessment{Workflow: "r6-bounded-sqlite-lab", Method: "GET", URL: strings.TrimSuffix(*target, "/") + "/sql-vulnerable.php?item=1", Parameter: "item", Outcome: "confirmed", Reason: "source-attested, repeated SQLite true/false database row controls passed"},
							scanner.ParameterAssessment{Workflow: "r6-bounded-sqlite-lab", Method: "GET", URL: strings.TrimSuffix(*target, "/") + "/sql-secure.php?item=1", Parameter: "item", Outcome: "not_observed", Reason: "prepared-statement secure negative control did not treat boolean expressions as SQL"},
						)
					}
				}
			}
			report.R6SQLLab = &ev
		}
		if enableR7TraversalLab {
			r7VulnerableURL := "http://127.0.0.1:18141/traversal-vulnerable.php"
			r7SecureURL := "http://127.0.0.1:18141/traversal-secure.php"
			if *target == "http://127.0.0.1:8080/" {
				r7VulnerableURL = "http://127.0.0.1:8080/r7-docroot-vulnerable.php"
				r7SecureURL = "http://127.0.0.1:8080/r7-docroot-secure.php"
			}
			ev := scanner.R7TraversalLabEvidence{
				Status: "inconclusive", Reason: "R7 bounded PHP path traversal proof not attempted",
				Scope: "owned_loopback_php_directory_escape_fixture", Exploitability: "not_established",
			}
			switch {
			case report.Status != "completed":
				ev.Reason = "web scan did not complete; R7 proof not attempted"
			case report.AuthStatus != "not-configured":
				ev.Reason = "R7 proof requires an unauthenticated owned loopback lab"
			case report.Stats.RequestsTotal+r7LabRequestBudget > *maxRequests || report.Stats.ActiveRequests+r7LabRequestBudget > *maxActive:
				ev.Reason = "R7 proof requires 15 remaining HTTP and active-request budget slots"
			default:
				_, dirErr := os.Getwd()
				if dirErr != nil {
					ev.Reason = "R7 working directory unavailable"
				} else {
					var proofErr error
					ev, proofErr = runR7TraversalLab(context.Background(), *target, cfg.LabDir, *timeout)
					report.Stats.RequestsTotal += ev.Requests
					report.Stats.ActiveRequests += ev.Requests
					report.Stats.WorkflowRequests += ev.Requests
					report.Stats.WorkflowHTTPGets += ev.Requests
					if proofErr != nil {
						fmt.Fprintf(os.Stderr, "R7 bounded PHP lab inconclusive: %s\n", proofErr)
					} else if ev.Status == "confirmed_bounded_directory_escape" {
						report.Findings = append(report.Findings, scanner.Finding{
							Kind: "finding", RuleID: "r7-bounded-traversal-lab",
							VulnerabilityID: "php.path_traversal_bounded_document_root_escape",
							Name:            "Controlled path traversal", Severity: "medium", Status: "confirmed",
							URL: r7VulnerableURL, Parameter: "file",
							Evidence:             "Server source and canary SHA-256 values matched the local PHP fixture; 2 repetitions of 7 fixed read-only controls verified the distinct inside/outside-root responses, missing-file rejection and secure allowlist rejection",
							VerifiedEffect:       "The source-attested PHP fixture read a unique non-sensitive file outside its document root through the approved parent-directory path; the secure implementation rejected the same identifier",
							ExploitabilityStatus: "bounded_effect_verified",
							CVSSNotScoredReason:  "Only a fixed outside-document-root canary read on an owned loopback lab is established; arbitrary files, impact on other targets and production exploitability are not verified",
							Description:          "Confirmed only within the source-attested loopback PHP directory-traversal fixture. No sensitive files accessed or arbitrary filename exploration performed.",
							Remediation:          "Use server-side file allowlists and verify canonicalized paths remain within the intended document root",
						})
						report.ParameterAssessments = append(report.ParameterAssessments,
							scanner.ParameterAssessment{Workflow: "r7-bounded-traversal-lab", Method: "GET", URL: r7VulnerableURL, Parameter: "file", Outcome: "confirmed", Reason: "attested outside-root canary with repeated positive and negative controls"},
							scanner.ParameterAssessment{Workflow: "r7-bounded-traversal-lab", Method: "GET", URL: r7SecureURL, Parameter: "file", Outcome: "not_observed", Reason: "secure allowlist rejected the repeated controlled traversal value"},
						)
					}
				}
			}
			if ev.Status != "confirmed_bounded_directory_escape" {
				report.ParameterAssessments = append(report.ParameterAssessments,
					scanner.ParameterAssessment{Workflow: "r7-bounded-traversal-lab", Method: "GET", URL: r7VulnerableURL, Parameter: "file", Outcome: "inconclusive", Reason: ev.Reason})
			}
			report.R7TraversalLab = &ev
		}

		fmt.Printf("Target: %s\nScope: %s | Auth: %s\nScan status: %s\nPages crawled: %d\nHTTP requests: %d (rule requests: %d)\nEndpoints: %d | Forms: %d\nActive probe attempts: %d (FI canary: %d)\nWorkflows: executed %d, skipped %d\nFindings: %d | Observations: %d\n", report.Target, report.Scope, report.AuthStatus, report.Status, report.Stats.PagesCrawled, report.Stats.RequestsTotal, report.Stats.RuleRequests, len(report.Endpoints), len(report.Forms), report.Stats.ActiveRequests, report.Stats.FIRequests, report.Stats.WorkflowsExecuted, report.Stats.WorkflowsSkipped, len(report.Findings), len(report.Observations))
		if report.Profile != nil {
			fmt.Printf("Profile: %s | checks=%d\n", report.Profile.ID, len(report.Profile.Coverage))
			for _, c := range report.Profile.Coverage {
				fmt.Printf("  Coverage: %s | %s | %s\n", c.WorkflowID, c.Mode, c.Outcome)
			}
		}
		for _, chain := range report.ChainAssessments {
			fmt.Printf("Chain assessment: %s | %s | Stage 1: %s | Stage 2: %s", chain.Name, chain.Status, chain.StageOne, chain.StageTwo)
			if chain.Evidence != "" {
				fmt.Printf(" | reason: %s", chain.Evidence)
			}
			fmt.Println()
		}
		for _, t := range report.Technologies {
			fmt.Printf("Technology: %s (%s; %s)\n", t.Name, t.Confidence, t.Evidence)
		}
		for _, row := range report.ComponentReviews {
			fmt.Printf("Component inventory %s %s: %s | %s | exploitability not established\n", row.Component, row.Version, row.CVE, row.VersionStatus)
			fmt.Printf("Inventory correlation: %s\n", row.Correlation)
		}
		potentialAdvisories := 0
		for _, a := range report.AdvisoryAssessments {
			if a.ExposureStatus == "potential" && a.VersionStatus == "upstream_affected_range" {
				potentialAdvisories++
			}
		}
		fmt.Printf("Application findings: %d | Potential PHP advisory reviews: %d\n", len(report.Findings), potentialAdvisories)
		if report.R6SQLLab != nil {
			ev := report.R6SQLLab
			fmt.Printf("R6 bounded SQLite lab: %s | source-attested=%t | HTTP requests=%d | repeated controls=%d | invalid inputs rejected=%t\n", ev.Status, ev.SourceAttested, ev.Requests, ev.RepeatCount, ev.InvalidInputBlocked)
			fmt.Printf("R6 limitation: fixed read-only owned SQLite fixture only; no unrestricted SQL or production exploitability claim\n")
			if ev.Status == "inconclusive" {
				fmt.Fprintf(os.Stderr, "R6 proof reason: %s\n", ev.Reason)
			}
		}
		if report.R7TraversalLab != nil {
			ev := report.R7TraversalLab
			fmt.Printf("R7 bounded document-root escape lab: %s | source-attested=%t | HTTP requests=%d | repeated controls=%d | secure blocked=%t\n", ev.Status, ev.SourceAttested, ev.Requests, ev.RepeatCount, ev.SecureControlBlocked)
			fmt.Printf("R7 limitation: unique non-sensitive canary in exact owned loopback fixture only; no arbitrary file access or production exploitability claim\n")
			if ev.Status == "inconclusive" {
				fmt.Fprintf(os.Stderr, "R7 proof reason: %s\n", ev.Reason)
			}
		}

		if report.R2NativeLab != nil {
			r2 := report.R2NativeLab
			fmt.Printf("R2 native isolated laboratory: %s | affected=%s | fixed=%s | verified checks=%d/%d | artifacts=%d/%d\n", r2.Status, r2.AffectedPHP, r2.FixedPHP, r2.ChecksPassed, r2.ChecksTotal, r2.ArtifactsVerified, r2.ArtifactsTotal)
			fmt.Printf("R2 limitation: %s\n", r2.Reason)
			if r2.EvidenceDirectory != "" {
				fmt.Printf("R2 native evidence directory: %s\n", r2.EvidenceDirectory)
			}
		}
		for _, a := range report.AdvisoryAssessments {
			// Advisory metadata remains distinct from runtime disclosure evidence.
			fmt.Printf("Advisory %s: %s | %s (confidence=%s)\n", a.ID, a.VersionStatus, a.ExposureStatus, a.Confidence)
		}
		if report.CGIPrerequisite != nil {
			fmt.Printf("CGI prerequisite: %s | HTTP %d | %s\n", report.CGIPrerequisite.Outcome, report.CGIPrerequisite.HTTPStatus, report.CGIPrerequisite.Reason)
		}
		for _, item := range report.RuntimeEvidence {
			fmt.Printf("Runtime observation: %s | %s | direct FastCGI reachability and vulnerable conditions unverified\n", item.Endpoint, item.SAPI)
		}
		for _, f := range report.Findings {
			fmt.Printf("[%s] %s (%s) at %s\n", f.Severity, f.Name, f.Status, f.URL)
		}
		for _, o := range report.Observations {
			fmt.Printf("Observation: %s (%s) at %s\n", o.Name, o.Status, o.URL)
			for _, evidence := range o.EvidenceRecords {
				if evidence.Operation == "response.session_timeout_outcome" {
					fmt.Printf("  Timeout outcome: %s | Reason: %s | Before: %d | After: %d | Elapsed: %.3fs\n", evidence.TimeoutOutcome, evidence.TimeoutReason, evidence.BaselineStatus, evidence.HTTPStatus, evidence.ElapsedSeconds)
					if evidence.TimeoutMode == "absolute" {
						fmt.Printf("  Intermediate: HTTP %d at %.3fs\n", evidence.IntermediateStatus, evidence.IntermediateElapsedSeconds)
					}
				}
			}
		}
		for _, a := range report.AssessmentResults {
			if a.SourceKind == "observation" && a.Outcome != "observed" {
				fmt.Printf("Assessment: %s | %s", a.SourceID, a.Outcome)
				if a.Reason != "" {
					fmt.Printf(" | reason: %s", a.Reason)
				}
				fmt.Println()
			}
		}
		for _, e := range report.Errors {
			fmt.Fprintf(os.Stderr, "Warning: %s\n", e)
		}
		if *output != "" {
			if err := scanner.WriteJSON(*output, report); err != nil {
				fail(err)
			}
			fmt.Println("Report:", *output)
			if *autoReport && (report.Status == "completed" || report.Status == "partial") {
				paths, err := generateScanEvidenceReport(*output)
				if err != nil {
					fail(fmt.Errorf("scan JSON saved to %s but automatic evidence reporting failed: %w", *output, err))
				}
				fmt.Printf("Evidence summary: %s\nMarkdown: %s\nHTML: %s\n", paths.JSON, paths.Markdown, paths.HTML)
				if report.Status == "partial" {
					fmt.Fprintln(os.Stderr, "Note: scan status is \"partial\"; the report lists why and treats coverage as incomplete.")
				}
				if *openReport {
					if err := openScanHTMLReport(paths.HTML); err != nil {
						fmt.Fprintf(os.Stderr, "Warning: HTML report saved but browser could not be opened: %v\n", err)
					}
				}
			} else if *autoReport {
				fmt.Fprintf(os.Stderr, "Evidence summary not generated: scan status is %q (raw scan JSON retained)\n", report.Status)
			}
		}
	default:
		usage()
		os.Exit(2)
	}
}
func fail(err error) { fmt.Fprintln(os.Stderr, "Error:", err); os.Exit(1) }

// validOperatorClass reports whether an operators -class filter value is one
// of the known safety classes. An empty value means "all classes".
// writeOperatorsUsage prints operators help, including the valid
// -class values and what each safety class means.
func writeOperatorsUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, "Usage: vulnora operators [-json] [-class CLASS]")
	fmt.Fprintln(w, "\nLists the operators workflow files can compose.\n\nOptions:")
	fs.PrintDefaults()
	fmt.Fprintln(w, "\nValid -class values (least to most intrusive):")
	fmt.Fprintln(w, "  passive  reads data an earlier step already has; sends no request")
	fmt.Fprintln(w, "  build    prepares a URL, form or body for a later step; sends no request")
	fmt.Fprintln(w, "  request  sends an ordinary in-scope request (normally GET)")
	fmt.Fprintln(w, "  active   sends controlled test input; runs only with -active and counts against -max-active-requests")
}

func validOperatorClass(class string) bool {
	switch class {
	case "", operations.ClassPassive, operations.ClassBuild, operations.ClassRequest, operations.ClassActive:
		return true
	}
	return false
}
