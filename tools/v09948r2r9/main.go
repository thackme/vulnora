// v09948r2r9 reconciles read-only local PHP CLI/Apache indicators with
// existing guest phpinfo evidence; it does not probe exploitation or export secrets.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type Inventory struct {
	Schema     string `json:"schema"`
	Provenance string `json:"provenance"`
	CLI        struct {
		Version  string            `json:"version"`
		SAPI     string            `json:"sapi"`
		OS       string            `json:"os"`
		Settings map[string]string `json:"settings"`
	} `json:"cli"`
	Apache struct {
		ConfigCount int  `json:"config_files_checked"`
		Module      bool `json:"php_module_directive_found"`
		CGI         bool `json:"php_cgi_directive_found"`
		Processes   int  `json:"apache_processes_detected"`
	} `json:"apache"`
}
type Evidence struct {
	Checks []struct {
		Area       string `json:"area"`
		Name       string `json:"name"`
		Status     string `json:"status"`
		HTTPStatus int    `json:"http_status"`
		Detail     string `json:"detail"`
	} `json:"checks"`
}
type Check struct {
	Area   string `json:"area"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Report struct {
	Version             string   `json:"version"`
	Decision            string   `json:"decision"`
	InventorySHA256     string   `json:"inventory_sha256"`
	GuestEvidenceSHA256 string   `json:"guest_evidence_sha256,omitempty"`
	Checks              []Check  `json:"checks"`
	Pending             []string `json:"pending"`
}

var phpVersionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+._a-zA-Z0-9]*)?$`)

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func decode(b []byte, dest any) error {
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	if !json.Valid(b) {
		return errors.New("invalid JSON")
	}
	return json.Unmarshal(b, dest)
}
func review(inv Inventory, invRaw []byte, ev *Evidence, evRaw []byte) (Report, error) {
	if inv.Schema != "v09948-r2-r9-runtime-signals-v1" || inv.Provenance != "windows_xampp_php_cli_and_apache_config_indicators" || !phpVersionRE.MatchString(inv.CLI.Version) || inv.CLI.SAPI != "cli" || inv.CLI.OS != "Windows" || inv.Apache.ConfigCount < 0 || inv.Apache.ConfigCount > 1000 || inv.Apache.Processes < 0 || inv.Apache.Processes > 1000 {
		return Report{}, errors.New("invalid runtime inventory")
	}
	r := Report{Version: "v0.99.48", Decision: "review_required", InventorySHA256: digest(invRaw), Checks: []Check{}, Pending: []string{
		"R2: CLI version and Apache configuration indicators do not establish Apache SAPI/version, CGI argument exposure, or native-memory preconditions.",
		"R2: advisory applicability and fixed ranges must be reconciled with authoritative advisory evidence; no exploitability claim.",
		"R9: unauthenticated phpinfo is an exposure candidate, not a severity rating; confirm server-side access policy and runtime settings.",
		"R1-R9 real-deployment acceptance and 31/31 mentor review remain open.",
	}}
	r.Checks = append(r.Checks, Check{"R2", "windows_php_cli", "observed", fmt.Sprintf("PHP CLI %s on Windows; not evidence of web SAPI or affected CVE", inv.CLI.Version)})
	mode := "no_php_integration_directive_observed"
	if inv.Apache.Module && inv.Apache.CGI {
		mode = "module_and_cgi_directives_observed"
	} else if inv.Apache.Module {
		mode = "module_directive_observed"
	} else if inv.Apache.CGI {
		mode = "cgi_directive_observed"
	}
	r.Checks = append(r.Checks, Check{"R2", "apache_integration_indicators", "review_required", fmt.Sprintf("%s; %d config files examined; %d Apache processes; effective handler unverified", mode, inv.Apache.ConfigCount, inv.Apache.Processes)})
	r.Checks = append(r.Checks, Check{"R2", "php2shell_applicability", "not_determined", "Neither native stale state nor raw CGI argument exposure was tested; independent SAPI prerequisites required"})
	enabled := []string{}
	disabled := []string{}
	for _, name := range []string{"expose_php", "display_errors", "allow_url_include", "file_uploads", "session.cookie_httponly", "session.cookie_secure", "session.use_strict_mode"} {
		v, exists := inv.CLI.Settings[name]
		if !exists {
			continue
		}
		switch strings.ToLower(v) {
		case "1", "on", "yes", "true":
			enabled = append(enabled, name)
		case "0", "off", "no", "false", "":
			disabled = append(disabled, name)
		}
	}
	r.Checks = append(r.Checks, Check{"R9", "cli_ini_policy_indicators", "observed", fmt.Sprintf("CLI-only policy summary: %d enabled, %d disabled among selected flags; actual Apache settings unverified", len(enabled), len(disabled))})
	if ev == nil {
		r.Checks = append(r.Checks, Check{"R9", "phpinfo_guest", "not_assessed", "No independent guest PHP-info assessment supplied"})
	} else {
		r.GuestEvidenceSHA256 = digest(evRaw)
		found := false
		for _, c := range ev.Checks {
			if c.Area == "R9" && c.Name == "phpinfo_guest" {
				found = true
				status := "review_required"
				detail := "Prior R9 request observed; structural exposure not independently established by this review"
				if c.Status == "exposure_candidate" && c.HTTPStatus == 200 && strings.Contains(c.Detail, "5/5 PHP-info structural markers") {
					status = "exposure_candidate"
					detail = "Prior unauthenticated HTTP 200 response matched all five PHP-info structural markers; body and values excluded"
				}
				r.Checks = append(r.Checks, Check{"R9", "phpinfo_guest", status, detail})
				break
			}
		}
		if !found {
			r.Checks = append(r.Checks, Check{"R9", "phpinfo_guest", "not_assessed", "Supplied report lacks phpinfo_guest evidence"})
		}
	}
	return r, nil
}
func main() {
	inventory := flag.String("inventory", "", "runtime inventory from Windows XAMPP collector")
	guest := flag.String("guest", "", "optional previously generated v09948mutauth report with guest PHP-info observation")
	output := flag.String("output", "v09948-r2-r9-review.json", "output JSON")
	flag.Parse()
	if *inventory == "" {
		fmt.Fprintln(os.Stderr, "-inventory required")
		os.Exit(2)
	}
	raw, e := os.ReadFile(*inventory)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var inv Inventory
	if e = decode(raw, &inv); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var ev *Evidence
	var eraw []byte
	if *guest != "" {
		eraw, e = os.ReadFile(*guest)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		ev = new(Evidence)
		if e = decode(eraw, ev); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
	}
	r, e := review(inv, raw, ev, eraw)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.WriteFile(*output, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, c := range r.Checks {
		fmt.Printf("%s %s: %s — %s\n", c.Area, c.Name, c.Status, c.Detail)
	}
	fmt.Printf("%s; %s\n", r.Decision, *output)
}
