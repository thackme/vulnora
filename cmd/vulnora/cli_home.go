package main

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// cliHelp prints concise guidance without altering any existing command flags.
func cliHelp(out io.Writer) {
	fmt.Fprintln(out, "VULNORA | PHP vulnerability and exploitability assessment")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "USAGE")
	fmt.Fprintln(out, "  vulnora                         Interactive menu when run in a terminal")
	fmt.Fprintln(out, "  vulnora scan -u URL             Scope-limited passive scan")
	fmt.Fprintln(out, "  vulnora scan -u URL -active -authorize-lab   Approved, bounded active lab scan")
	fmt.Fprintln(out, "  vulnora doctor [-full]          Validate installation and optional toolchain")
	fmt.Fprintln(out, "  vulnora version                 Installed version and platform\n  vulnora setup --full            Install full Linux dependency toolchain")
	fmt.Fprintln(out, "  vulnora check-update [--prerelease]  Check verified package updates")
	fmt.Fprintln(out, "  vulnora update [--prerelease]   Update using the verified native package manager")
	fmt.Fprintln(out, "  vulnora evidence-report ...     Offline evidence summary")
	fmt.Fprintln(out, "  vulnora list                    List installed definitions")
	fmt.Fprintln(out, "  vulnora plan                    Plan applicable checks")
	fmt.Fprintln(out, "  vulnora help advanced           Detailed legacy command reference")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "NOTES")
	fmt.Fprintln(out, "  MSI updates use the verified Windows installer; Linux DEB/RPM updates use APT/DNF.")
	fmt.Fprintln(out, "  Active checks require explicit authorization. Reports do not export cookies or response bodies.")
}

func cliTTY() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func cliScanTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", fmt.Errorf("target URL is required")
	}
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return "", fmt.Errorf("enter an http:// or https:// URL with a hostname and no embedded credentials")
	}
	return target, nil
}

// cliHome has no hidden network requests, does not collect secrets, and only
// dispatches the same existing commands used by scripted invocations.
func cliHome(in io.Reader, out io.Writer, interactive bool, dispatch func([]string) error) error {
	cliHelp(out)
	if !interactive {
		return nil
	}
	reader := bufio.NewScanner(in)
	for {
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "QUICK ACTIONS")
		fmt.Fprintln(out, "  [1] Scan target (passive)")
		fmt.Fprintln(out, "  [2] Check installation")
		fmt.Fprintln(out, "  [3] Full dependency check")
		fmt.Fprintln(out, "  [4] Version")
		fmt.Fprintln(out, "  [5] Check for updates")
		fmt.Fprintln(out, "  [6] Detailed command reference")
		fmt.Fprintln(out, "  [0] Exit")
		fmt.Fprint(out, "Choose: ")
		if !reader.Scan() {
			return reader.Err()
		}
		choice := strings.TrimSpace(reader.Text())
		var args []string
		switch choice {
		case "0", "q", "quit", "exit":
			return nil
		case "1":
			fmt.Fprint(out, "Authorized target URL: ")
			if !reader.Scan() { return reader.Err() }
			target, err := cliScanTarget(reader.Text())
			if err != nil {
				fmt.Fprintf(out, "Input error: %v\n", err)
				continue
			}
			args = []string{"scan", "-u", target}
			fmt.Fprintln(out, "Starting passive scan; active probes are not enabled.")
		case "2":
			args = []string{"doctor"}
		case "3":
			args = []string{"doctor", "-full"}
		case "4":
			args = []string{"version"}
		case "5":
			args = []string{"check-update"}
		case "6":
			args = []string{"help", "advanced"}
		default:
			fmt.Fprintln(out, "Invalid selection. Enter 0 through 6.")
			continue
		}
		if err := dispatch(args); err != nil {
			fmt.Fprintf(out, "Error: %v\n", err)
		}
	}
}
