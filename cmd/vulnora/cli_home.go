package main

import (
	"bufio"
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
    // Bold: the largest high-contrast startup identity.
    " ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗ ██████╗ ██████╗  █████╗\n ██║   ██║██║   ██║██║     ████╗  ██║██╔═══██╗██╔══██╗██╔══██╗\n ██║   ██║██║   ██║██║     ██╔██╗ ██║██║   ██║██████╔╝███████║\n ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██║   ██║██╔══██╗██╔══██║\n  ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║╚██████╔╝██║  ██║██║  ██║\n   ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝\n   VULNORA / SECURITY ASSESSMENT ENGINE",
    // Instrument panel: compact and clear on 80-column consoles.
    "╔══════════════════════════════════════════════════════════════════╗\n║  V U L N O R A                                     [ SECURITY ] ║\n║                                                                  ║\n║  > DISCOVER  /  ASSESS  /  VERIFY  /  REPORT                     ║\n╚══════════════════════════════════════════════════════════════════╝\n VULNORA  •  PHP VULNERABILITY & EXPLOITABILITY",
    // Minimalist terminal with a quick typing intro.
    "┌─[ VULNORA ]──────────────────────────────────────┐\n│  PHP VULNERABILITY ASSESSMENT ENGINE             │\n│                                                 │\n│  [ DISCOVER ] [ VERIFY ] [ REPORT ]              │\n└─────────────────────────────────────────────────┘",
    // Stacked panels: terminal dashboard look.
    "╭───────────────── VULNORA ─────────────────╮\n│                                          │\n│  SECURITY ASSESSMENT  •  PHP             │\n│  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━       │\n│  TARGET → WORKFLOWS → EVIDENCE → REPORT  │\n╰──────────────────────────────────────────╯",
    // Clean command-line style.
    "  $ vulnora\n  ┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓\n  ┃  VULNORA  |  PHP ASSESSMENT ENGINE          ┃\n  ┃  SCAN   •   VALIDATE   •   REPORT           ┃\n  ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛",
    // Signals: a deliberately compact instrument-grade banner.
    "╔══════════════════════════════════════════════════════════════════╗\\n║  V U L N O R A                                     ◆  SCANNER ║\\n╠══════════════════════════════════════════════════════════════════╣\\n║  [ DISCOVER ]────[ ASSESS ]────[ VERIFY ]────[ REPORT ]          ║\\n║  PHP / VULNERABILITY & EXPLOITABILITY ASSESSMENT                ║\\n╚══════════════════════════════════════════════════════════════════╝",
    // Split console: a high-contrast identity with a restrained accent.
    "┌──────────────────────────────┬────────────────────────────────┐\\n│  V U L N O R A               │  SECURITY ASSESSMENT         │\\n│                              │                              │\\n│  PHP   /   WORKFLOW ENGINE   │  DISCOVER  →  VERIFY          │\\n│  EVIDENCE-DRIVEN RESULTS     │  ASSESS    →  REPORT          │\\n└──────────────────────────────┴────────────────────────────────┘",
    // Wide cyber-console frame.
    "╔══════════════════════════════════════════════════════╗\n║     VULNORA            SECURITY  /  ASSESSMENT      ║\n╠══════════════════════════════════════════════════════╣\n║     DISCOVER        ASSESS        VERIFY      REPORT ║\n║     ─────────       ──────        ──────      ────── ║\n╚══════════════════════════════════════════════════════╝",
}

// cliBannerIndex uses an OS-provided random value once per interactive launch.
// Never output the banner to scripted commands, reports or redirected streams.
func cliBannerIndex() int {
    count:=len(cliBanners)
    if count<=1{return 0}
    random:=func(limit int) int {
        n,err:=rand.Int(rand.Reader,big.NewInt(int64(limit)))
        if err!=nil {return int(time.Now().UnixNano()%int64(limit))}
        return int(n.Int64())
    }
    index:=random(count)
    // Persist only the previous *style number*, never user data. Each new
    // terminal launch chooses a different style from the last one.
    cache,err:=os.UserCacheDir()
    if err!=nil{return index}
    dir:=filepath.Join(cache,"vulnora")
    if err=os.MkdirAll(dir,0700);err!=nil{return index}
    file:=filepath.Join(dir,"last-banner-style")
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
	dispatch func([]string) error
	cfg      cliSession
	lastReport string
	resultSummary *cliScanSummary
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
		if m.keys {
			// In TTY mode, arrow movement redraws the selected menu. Never use
			// terminal control sequences for redirected/noninteractive output.
			fmt.Fprint(m.out, "\x1b[2J\x1b[H")
		}
		// The themed renderer is restricted to real interactive terminals. Scripts,
		// pipes and existing text-driven tests retain the original menu format.
		if m.keys && !strings.HasPrefix(title,"SCAN RESULTS") {
			reportPath:=""
			if banner {
				if root,err:=m.reportRoot();err==nil {reportPath=root}
			}
			cliRenderThemedMenu(m.out,title,entries,selected,func()string{if banner{return m.banner};return ""}(),reportPath)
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
                fmt.Fprintf(m.out, "\x1b[48;5;24m\x1b[97;1m%s%d. %s\x1b[0m\n", prefix, i+1, entry)
            } else if m.keys {
                fmt.Fprintf(m.out, "\x1b[38;5;252m%s%d. %s\x1b[0m\n", prefix, i+1, entry)
            } else {
                fmt.Fprintf(m.out, "%s%d. %s\n", prefix, i+1, entry)
            }
		}
		fmt.Fprintln(m.out, "  0. Back / Exit")
		fmt.Fprintln(m.out, "Arrow keys + Enter, or number shortcut. Esc = back.")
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
			return selected + 1, nil
		case "esc", "\x1b", "0", "q":
			return 0, nil
		default:
			if n, e := strconv.Atoi(key); e == nil && n >= 1 && n <= len(entries) {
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

func (m *cliMenu) scan(quick bool) error {
	target, err := m.promptTarget()
	if err != nil { return err }
	cfg := m.cfg
	if quick {
		cfg = cliDefaults()
	}
	args := []string{"scan", "-u", target, "-scope", cfg.scope,
		"-max-pages", strconv.Itoa(cfg.maxPages),
		"-max-requests", strconv.Itoa(cfg.maxRequests),
		"-max-active-requests", strconv.Itoa(cfg.maxActive),
		"-timeout", cfg.timeout}
	if !quick {
		mode, err := m.menu("Scan mode", []string{"Passive scan (default)", "Bounded active scan on an explicitly authorized target"}, false)
		if err != nil { return err }
		if mode == 0 { return nil }
		if mode == 2 {
			fmt.Fprintln(m.out, "Active probes may alter lab state. Only use on targets you own or are explicitly authorized to test.")
			approval, err := m.ask("Type AUTHORIZE to approve the active assessment", "")
			if err != nil { return err }
			if approval != "AUTHORIZE" { return fmt.Errorf("active authorization not granted; no requests sent") }
			args = append(args, "-active", "-authorize-lab")
		}
		if cfg.sessionEnv != "" {
			args = append(args, "-session-cookie-env", cfg.sessionEnv)
		}
		if cfg.profilePath != "" {
			args = append(args, "-profile", cfg.profilePath)
		}
	}
	output, err := m.ask("Save JSON report (HTML/Markdown generated automatically)", m.outputName())
	if err != nil { return err }
	if output == "" { return fmt.Errorf("report path is required") }
	args = append(args, "-output", output)
	fmt.Fprintf(m.out, "\nScan preview: %s | scope=%s | pages=%d | requests=%d | timeout=%s\n", target, cfg.scope, cfg.maxPages, cfg.maxRequests, cfg.timeout)
	if strings.Contains(strings.Join(args, " "), "-active") { fmt.Fprintln(m.out, "Mode: authorized active") } else { fmt.Fprintln(m.out, "Mode: passive") }
	fmt.Fprintln(m.out, "All installed workflow definitions are discovered automatically. Existing safety controls apply.")
	confirm, err := m.ask("Start this scan? (yes/no)", "no")
	if err != nil { return err }
	if !strings.EqualFold(confirm, "yes") { fmt.Fprintln(m.out, "Scan cancelled. No requests sent."); return nil }
	return m.completedScan(args)
}

func (m *cliMenu) scanMenu() error {
	for {
		n, err := m.menu("NEW SECURITY ASSESSMENT", []string{
			"Full automatic scan  |  All applicable workflows",
			"Vulnerability scan   |  Select one or more categories",
			"Passive scan         |  Discovery and observations",
		}, false)
		if err != nil || n == 0 { return err }
		if err = m.newAssessment(n); err != nil {
			fmt.Fprintln(m.out, "Scan setup:", err)
		}
	}
}

func (m *cliMenu) settings() error {
	for {
		n, err := m.menu("SCAN PROFILES & SETTINGS (session only)", []string{
			"Set scope (host/path)", "Set request and page budgets",
			"Set timeout and active-request cap", "Set session cookie environment-variable name",
			"Set report directory", "Set local assessment profile", "Restore bounded defaults"}, false)
		if err != nil || n == 0 { return err }
		switch n {
		case 1:
			v, e := m.ask("Scope: host or path", m.cfg.scope); if e != nil {return e}
			if v == "host" || v == "path" {m.cfg.scope = v} else {fmt.Fprintln(m.out, "Invalid scope")}
		case 2:
			pages,e := m.askNumber("Maximum pages",m.cfg.maxPages,1,500);if e!=nil {fmt.Fprintln(m.out,e);continue}
			req,e := m.askNumber("Maximum HTTP requests",m.cfg.maxRequests,1,5000);if e!=nil {fmt.Fprintln(m.out,e);continue}
			m.cfg.maxPages,m.cfg.maxRequests=pages,req
		case 3:
			v,e:=m.ask("HTTP timeout (e.g. 10s)",m.cfg.timeout);if e!=nil{return e}
			t,e:=time.ParseDuration(v);if e!=nil||t<=0||t>time.Minute {fmt.Fprintln(m.out,"Timeout must be between 1ns and 1m");continue}
			c,e:=m.askNumber("Maximum active requests (<=80; values above 20 require approved private IPv4 HTTP path-scoped lab and finite total budget)",m.cfg.maxActive,1,80);if e!=nil {fmt.Fprintln(m.out,e);continue}
			m.cfg.timeout,m.cfg.maxActive=v,c
		case 4:
			v,e:=m.ask("Session-cookie environment variable (blank disables)",m.cfg.sessionEnv);if e!=nil{return e}
			if v!=""&&!cliEnvName(v) {fmt.Fprintln(m.out,"Invalid environment-variable name");continue}
			m.cfg.sessionEnv=v
		case 5:
			v,e:=m.ask("Existing report directory",m.cfg.outputDir);if e!=nil{return e}
			fi,e:=os.Stat(v);if e!=nil||!fi.IsDir() {fmt.Fprintln(m.out,"Directory does not exist");continue}
			m.cfg.outputDir=v
		case 6:
			v,e:=m.ask("Existing local profile manifest (blank clears)",m.cfg.profilePath);if e!=nil{return e}
			if v!="" {
				fi,e:=os.Stat(v);if e!=nil||fi.IsDir(){fmt.Fprintln(m.out,"Profile file does not exist.");continue}
			}
			m.cfg.profilePath=v
		case 7:
			m.cfg=cliDefaults()
			fmt.Fprintln(m.out,"Safe session defaults restored.")
		}
	}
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
		case 3: fmt.Fprintln(m.out,"A scan automatically loads installed workflow definitions, validates operators/prerequisites, enforces scope and request budgets, and reports executed/skipped/inconclusive outcomes. Explicit workflow selection remains an advanced CLI option.")
		}
	}
}

func (m *cliMenu) management() error {
	for {
		n,err:=m.menu("INSTALLATION & UPDATES",[]string{"Installation doctor","Full toolchain doctor (read-only)","Version","Check stable updates","Check release candidates","Install verified stable update","Install verified release candidate"},false)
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
		}
	}
}

func (m *cliMenu) help() error {
	for {
		n,err:=m.menu("HELP & ABOUT",[]string{"Quick command reference","Full advanced command reference","Version and platform"},false)
		if err!=nil||n==0{return err}
		switch n {
		case 1:cliHelp(m.out)
		case 2:m.run([]string{"help","advanced"})
		case 3:m.run([]string{"version"})
		}
	}
}

func cliHome(in io.Reader, out io.Writer, interactive bool, dispatch func([]string) error) error {
	if !interactive { cliHelp(out); return nil }
	m:=cliMenu{reader:bufio.NewReader(in),out:out,dispatch:dispatch,cfg:cliDefaults(),banner:cliBanners[cliBannerIndex()]}
	m.keys = in==os.Stdin && out==os.Stdout && cliTTY()
	if m.keys { cliAnimateBanner(out,m.banner) }
	for {
		n,err:=m.menu("VULNORA — MAIN MENU",[]string{
			"New Vulnerability Scan","Scan Profiles & Settings",
			"Reports & Findings","Workflows & Vulnerability Coverage",
			"Installation & Updates","Command Center","Help & About"},true)
		if err==io.EOF{return nil}
		if err!=nil{return err}
		switch n {
		case 0:return nil
		case 1:err=m.scanMenu()
		case 2:err=m.settings()
		case 3:err=m.reports()
		case 4:err=m.workflows()
		case 5:err=m.management()
		case 6:err=m.commandCenter()
		case 7:err=m.help()
		}
		if err==io.EOF{return nil}
		if err!=nil {fmt.Fprintf(out,"Menu error: %v\n",err)}
	}
}
