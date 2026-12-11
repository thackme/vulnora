package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var cliBanners = []string{
    "VULNORA\nSecurity assessment engine\nDISCOVER  /  ASSESS  /  VERIFY  /  REPORT",
    "VULNORA  //  SECURITY\nPHP vulnerability assessment\nEVIDENCE  /  WORKFLOWS  /  RESULTS",
    "VULNORA  [ CLI ]\nPHP vulnerability and exploitability\nSCAN  /  VERIFY  /  REPORT",
    "VULNORA  >_\nSecurity assessment workspace\nDISCOVERY  /  VALIDATION  /  EVIDENCE",
    "VULNORA  ::  ASSESS\nPHP security analysis engine\nWORKFLOWS  /  CONFIRMATION  /  REPORTS",
    "VULNORA  /  OPERATOR CONSOLE\nAssessment and verification\nSCOPE  /  PROBES  /  EVIDENCE",
    "VULNORA  |  PHP SECURITY\nAutomatic vulnerability assessment\nDISCOVER  /  CLASSIFY  /  VERIFY",
    "VULNORA  --  ASSESSMENT\nEvidence-driven PHP security\nTARGET  /  WORKFLOW  /  REPORT",
}

// cliBannerIndex uses an OS-provided random value once per interactive launch.
// Never output the banner to scripted commands, reports or redirected streams.
func cliBannerIndex() int { return cliRotatingStyleIndex(len(cliBanners), "last-banner-style") }

// cliRotatingStyleIndex returns a random index in [0,count) that differs from
// the previous launch's choice when possible, so a new terminal session always
// opens with a different style. Only the previous style *number* is persisted,
// never any user data.
func cliRotatingStyleIndex(count int, cacheFile string) int {
    if count<=1{return 0}
    random:=func(limit int) int {
        n,err:=rand.Int(rand.Reader,big.NewInt(int64(limit)))
        if err!=nil {return int(time.Now().UnixNano()%int64(limit))}
        return int(n.Int64())
    }
    index:=random(count)
    cache,err:=os.UserCacheDir()
    if err!=nil{return index}
    dir:=filepath.Join(cache,"vulnora")
    if err=os.MkdirAll(dir,0700);err!=nil{return index}
    file:=filepath.Join(dir,cacheFile)
    if raw,e:=os.ReadFile(file);e==nil {
        last,e:=strconv.Atoi(strings.TrimSpace(string(raw)))
        if e==nil&&last>=0&&last<count {index=(last+1+random(count-1))%count}
    }
    _=os.WriteFile(file,[]byte(strconv.Itoa(index)+"\n"),0600)
    return index
}

func cliHelp(out io.Writer) {
	fmt.Fprintln(out, "VULNORA | PHP vulnerability and exploitability assessment")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "USAGE")
	fmt.Fprintln(out, "  vulnora                         Interactive menu when run in a terminal")
	fmt.Fprintln(out, "  vulnora scan -u URL             Scope-limited passive scan")
	fmt.Fprintln(out, "  vulnora scan -u URL -active -authorize-lab   Approved, bounded lab scan")
	fmt.Fprintln(out, "  vulnora doctor [-full]          Validate installed assets and dependencies")
	fmt.Fprintln(out, "  vulnora version                 Version, build and platform")
	fmt.Fprintln(out, "  vulnora check-update            Check signed updates")
	fmt.Fprintln(out, "  vulnora update                  Install a verified release using package manager")
	fmt.Fprintln(out, "  vulnora evidence-report ...     Offline JSON, Markdown and HTML reporting")
	fmt.Fprintln(out, "  vulnora list                    List legacy checks")
	fmt.Fprintln(out, "  vulnora plan                    Inspect installed or overridden workflows")
	fmt.Fprintln(out, "  vulnora help advanced           Full command reference")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Active checks require explicit authorization. Reports redact sensitive evidence.")
}

func cliTTY() bool {
	in, inErr := os.Stdin.Stat()
	out, outErr := os.Stdout.Stat()
	return inErr == nil && outErr == nil &&
		(in.Mode()&os.ModeCharDevice) != 0 &&
		(out.Mode()&os.ModeCharDevice) != 0
}

func cliScanTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", fmt.Errorf("target URL is required")
	}
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", fmt.Errorf("enter an http:// or https:// URL with a hostname and no embedded credentials or fragment")
	}
	return normalizeScanRootURL(target), nil
}

type cliSession struct {
	scope      string
	maxPages   int
	maxRequests int
	maxActive  int
	timeout    string
	sessionEnv string
	profilePath string
	outputDir  string
}

func cliDefaults() cliSession {
	return cliSession{scope: "path", maxPages: 20, maxRequests: 120, maxActive: 20, timeout: "10s", outputDir: "."}
}

type cliMenu struct {
	reader   *bufio.Reader
	out      io.Writer
	keys     bool
	banner   string
	wordmark string
	dispatch func([]string) error
	cfg      cliSession
	lastReport string
	resultSummary *cliScanSummary
	discovery bool
}

func (m *cliMenu) line(prompt string) (string, error) {
	fmt.Fprint(m.out, prompt)
	value, err := m.reader.ReadString('\n')
	if err == io.EOF && value != "" {
		return strings.TrimSpace(value), nil
	}
	return strings.TrimSpace(value), err
}

func (m *cliMenu) ask(prompt, defaultValue string) (string, error) {
	if defaultValue != "" {
		prompt += " [" + defaultValue + "]"
	}
	v, err := m.line(prompt + ": ")
	if err != nil {
		return "", err
	}
	if v == "" {
		return defaultValue, nil
	}
	return v, nil
}

func (m *cliMenu) menu(title string, entries []string, banner bool) (int, error) {
	selected := 0
	for {
		// In TTY mode, arrow movement redraws the selected menu. The frame is
		// built off-screen and painted in place by cliWriteFrame (no full-screen
		// clear, so no flicker). Never use terminal control sequences for
		// redirected/noninteractive output.
		screen := m.out
		var frame bytes.Buffer
		if m.keys {
			m.out = &frame
		}
		// The themed renderer is restricted to real interactive terminals. Scripts,
		// pipes and existing text-driven tests retain the original menu format.
		if m.keys && strings.HasPrefix(title,"PASSIVE RECON") && m.resultSummary!=nil && cliViewportWidth()>=94 {
            cliRenderReconResults(m.out,*m.resultSummary,entries,selected,cliViewportWidth())
        } else if m.keys && strings.HasPrefix(title,"SCAN RESULTS") && m.resultSummary!=nil {
            cliRenderResponsiveResults(m.out,*m.resultSummary,entries,selected,cliViewportWidth())
        } else if m.keys && !strings.HasPrefix(title,"SCAN RESULTS") && !strings.HasPrefix(title,"PASSIVE RECON") {
			reportPath:=""
			if banner {
				if root,err:=m.reportRoot();err==nil {reportPath=root}
			}
			cliRenderThemedMenu(m.out,title,entries,selected,func()string{if banner{return m.banner};return ""}(),reportPath,m.wordmark)
		} else {
		if strings.HasPrefix(title,"SCAN RESULTS") && m.resultSummary!=nil {
            cliPrintScanSummary(m.out,*m.resultSummary)
            cliPrintResultHighlights(m.out,*m.resultSummary)
        }
		if banner {
			fmt.Fprintln(m.out, cliStyledBanner(m.banner, m.keys))
			fmt.Fprintln(m.out, "PHP vulnerability & exploitability assessment")
			fmt.Fprintln(m.out)
		}
		fmt.Fprintln(m.out, cliMenuTitle(title, m.keys))
		for i, entry := range entries {
			prefix := "  "
			if m.keys && i == selected {
				prefix = "> "
			}
			if m.keys && i == selected {
                fmt.Fprintf(m.out, "\x1b["+cliSelectedSGR+"m%s%d. %s\x1b[0m\n", prefix, i+1, entry)
            } else if m.keys {
                fmt.Fprintf(m.out, "\x1b[38;5;252m%s%d. %s\x1b[0m\n", prefix, i+1, entry)
            } else {
                fmt.Fprintf(m.out, "%s%d. %s\n", prefix, i+1, entry)
            }
		}
		fmt.Fprintln(m.out, "  0. Exit")
		fmt.Fprintln(m.out, "Arrow keys + Enter, or number shortcut. Esc = back.")
		}
		if m.keys {
			m.out = screen
			cliWriteFrame(m.out, frame.Bytes())
		}
		var key string
		var err error
		if m.keys {
			key, err = cliConsoleKey()
		} else {
			key, err = m.line("Choose: ")
		}
		if err != nil {
			return -1, err
		}
		key = strings.TrimSpace(key)
		switch key {
		case "up", "\x1b[A", "k":
			selected = (selected + len(entries) - 1) % len(entries)
		case "down", "\x1b[B", "j":
			selected = (selected + 1) % len(entries)
		case "enter", "":
            if m.keys { fmt.Fprintln(m.out) }
			return selected + 1, nil
		case "esc", "\x1b":
			// Esc goes back one level. Callers treat a 0 return as "back";
			// at the main menu there is nothing above, so it exits there.
			return 0, nil
		case "0", "q":
			// 0 (or q) always quits Vulnora, from any menu depth.
			return 0, errCLIExit
		default:
			if n, e := strconv.Atoi(key); e == nil && n >= 1 && n <= len(entries) {
                if m.keys { fmt.Fprintln(m.out) }
				return n, nil
			}
			fmt.Fprintln(m.out, "Invalid selection.")
		}
	}
}

// pauseOutput keeps command results visible until the user returns to the menu.
// It deliberately does not consume stdin in scripted/non-TTY use.
func (m *cliMenu) pauseOutput() {
	if !m.keys {
		return
	}
	fmt.Fprint(m.out, "\nPress any key to return to the menu...")
	_, _ = cliConsoleKey()
	fmt.Fprintln(m.out)
}

func (m *cliMenu) run(args []string) {
	if len(args) == 0 {
		return
	}
	if err := m.dispatch(args); err != nil {
		fmt.Fprintf(m.out, "Error: %v\n", err)
	}
	m.pauseOutput()
}

func cliBoundedNumber(s string, fallback, min, max int) (int, error) {
	if strings.TrimSpace(s) == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("expected integer from %d to %d", min, max)
	}
	return n, nil
}

func (m *cliMenu) askNumber(name string, fallback, min, max int) (int, error) {
	raw, err := m.ask(name, strconv.Itoa(fallback))
	if err != nil { return 0, err }
	return cliBoundedNumber(raw, fallback, min, max)
}

func (m *cliMenu) promptTarget() (string, error) {
	raw, err := m.ask("Authorized target URL", "")
	if err != nil { return "", err }
	return cliScanTarget(raw)
}

func (m *cliMenu) outputName() string {
	dir := m.cfg.outputDir
	if dir == "" { dir = "." }
	// Explicit output enables the existing automatic JSON/MD/HTML reporting.
	return filepath.Join(dir, "vulnora-scan-"+time.Now().Format("20060102-150405")+".json")
}

func cliEnvName(s string) bool {
	if s=="" {return false}
	for i,r:=range s {
		if !((r>='A'&&r<='Z')||(r>='a'&&r<='z')||r=='_'||(i>0&&r>='0'&&r<='9')) {return false}
	}
	return true
}

// reports delegates to the keyboard-driven, JSON-backed report browser.
func (m *cliMenu) reports() error {
	return m.reportBrowser()
}

func (m *cliMenu) workflows() error {
	for {
		n,err:=m.menu("WORKFLOWS & VULNERABILITY COVERAGE",[]string{
			"Inspect structured workflow execution plan (offline)",
            "Browse full vulnerability catalog (copy workflow IDs)",
            "Help: automatic workflow selection and prerequisites",
            "List legacy check definitions only"},false)
		if err!=nil||n==0{return err}
		switch n {
		case 1: m.run([]string{"plan","-workflows",installedAsset("workflows")})
		case 2: m.run([]string{"list"})
        case 4: m.run([]string{"list","-legacy-only"})
		case 3:
			fmt.Fprintln(m.out,"AUTOMATIC WORKFLOW SELECTION")
			fmt.Fprintln(m.out,"")
			fmt.Fprintln(m.out,"  A scan automatically loads every installed workflow definition and")
			fmt.Fprintln(m.out,"  decides which to run for the target:")
			fmt.Fprintln(m.out,"")
			fmt.Fprintln(m.out,"  - Operators and prerequisites are validated before a workflow runs.")
			fmt.Fprintln(m.out,"  - Scope rules and request budgets are enforced on every probe.")
			fmt.Fprintln(m.out,"  - Active (confirmation) workflows run only with -active and, for the")
			fmt.Fprintln(m.out,"    local lab, -authorize-lab plus an exact path scope.")
			fmt.Fprintln(m.out,"  - Each workflow reports executed / skipped / inconclusive, so a")
			fmt.Fprintln(m.out,"    skipped check is never counted as a clean result.")
			fmt.Fprintln(m.out,"")
			fmt.Fprintln(m.out,"  Explicit workflow selection remains an advanced CLI option; the")
			fmt.Fprintln(m.out,"  interactive scan always uses automatic selection.")
			m.pauseOutput()
		}
	}
}

func (m *cliMenu) management() error {
	for {
		n,err:=m.menu("INSTALLATION & UPDATES",[]string{"Installation doctor","Full toolchain doctor (read-only)","Version","Check stable updates","Check release candidates","Install verified stable update","Install verified release candidate","Refresh CVE advisory database (NVD)"},false)
		if err!=nil||n==0{return err}
		switch n {
		case 1:m.run([]string{"doctor"})
		case 2:m.run([]string{"doctor","-full"})
		case 3:m.run([]string{"version"})
		case 4:m.run([]string{"check-update"})
		case 5:m.run([]string{"check-update","-prerelease"})
		case 6:
			fmt.Fprintln(m.out,"An update changes installed package files. Native package-manager privileges may be required.")
			approve,e:=m.ask("Run verified update? (yes/no)","no")
			if e!=nil{return e}
			if strings.EqualFold(approve,"yes"){m.run([]string{"update"})}
		case 7:
			fmt.Fprintln(m.out,"Prerelease updates may be unstable and require package-manager privileges.")
			approve,e:=m.ask("Run verified release-candidate update? (yes/no)","no")
			if e!=nil{return e}
			if strings.EqualFold(approve,"yes"){m.run([]string{"update","-prerelease"})}
		case 8:
			// Offline-safe metadata refresh from NVD; makes no requests to any scan target.
			fmt.Fprintln(m.out,"Refreshes the curated and NVD-discovered PHP advisory metadata (CVE version ranges). No scan-target requests are made.")
			force,e:=m.ask("Force refresh even if the cache is under 24 hours old? (yes/no)","no")
			if e!=nil{return e}
			if strings.EqualFold(force,"yes"){m.run([]string{"advisory-update","-force"})}else{m.run([]string{"advisory-update"})}
		}
	}
}

// cliConfiguredEnv validates that a credential is supplied out-of-band through
// an environment variable rather than typed on a command line or recorded.
func cliConfiguredEnv(name string) error {
	if !cliEnvName(name) || strings.ToUpper(name)!=name {
		return fmt.Errorf("enter an uppercase environment-variable name (A-Z, 0-9 and underscore)")
	}
	value, exists := os.LookupEnv(name)
	if !exists || strings.TrimSpace(value)=="" || strings.ContainsAny(value,"\r\n") {
		return fmt.Errorf("credential environment variable is missing or invalid; set it in the terminal before launching Vulnora")
	}
	return nil
}

// cliAssessmentWorkflowDir honors installed definitions and explicit data-dir
// overrides. When go test runs from cmd/vulnora in a source checkout, the
// workflow directory is two levels above the package directory.
func cliAssessmentWorkflowDir() string {
	path := installedAsset("workflows")
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		return path
	}
	// Do not substitute source assets for an incomplete managed installation.
	if root := installationRoot(); root != "" {
		if _, err := os.Stat(filepath.Join(root,"manifest.json")); err == nil {
			return path
		}
	}
	sourcePath := filepath.Join("..","..","workflows")
	if st, err := os.Stat(sourcePath); err == nil && st.IsDir() {
		return sourcePath
	}
	return path
}
