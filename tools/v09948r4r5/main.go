// v09948r4r5 reconciles limited PHP source-level signals with an existing
// DVWA R5 operator report. It never performs active exploitation.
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
	"strings"
)

type Signal struct {
	Area string `json:"area"`
	File string `json:"file"`
	Line int    `json:"line"`
	Kind string `json:"kind"`
}
type Inventory struct {
	Schema  string   `json:"schema"`
	Signals []Signal `json:"signals"`
	Scanned int      `json:"scanned_files"`
	Errors  int      `json:"errors"`
}
type Prior struct {
	Checks []struct {
		Area   string `json:"area"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"checks"`
}
type Check struct {
	Area   string `json:"area"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Report struct {
	Version         string   `json:"version"`
	Decision        string   `json:"decision"`
	InventorySHA256 string   `json:"inventory_sha256"`
	PriorSHA256     string   `json:"prior_sha256,omitempty"`
	ScannedFiles    int      `json:"scanned_files"`
	SourceErrors    int      `json:"source_errors"`
	Checks          []Check  `json:"checks"`
	Pending         []string `json:"pending"`
}

func reconcile(inv Inventory, raw []byte, prior *Prior, pRaw []byte) (Report, error) {
	if inv.Schema != "v09948-r4r5-source-signals-v1" || inv.Scanned < 0 || inv.Errors < 0 || len(inv.Signals) > 10000 {
		return Report{}, errors.New("invalid or unsupported source inventory")
	}
	r := Report{Version: "v0.99.48", Decision: "review_required", ScannedFiles: inv.Scanned, SourceErrors: inv.Errors, Checks: []Check{}, Pending: []string{"R4: source call sites are candidates, not evidence of unsafe user-controlled deserialization or exploitability.", "R5: existing live operator verdict retained; static shell-call evidence alone does not establish command injection.", "R4 and R5 mentor/v1scope acceptance requires separate review and corroborated deployment evidence."}}
	h := sha256.Sum256(raw)
	r.InventorySHA256 = hex.EncodeToString(h[:])
	if len(pRaw) > 0 {
		h = sha256.Sum256(pRaw)
		r.PriorSHA256 = hex.EncodeToString(h[:])
	}
	r4, r5 := 0, 0
	for _, s := range inv.Signals {
		if s.Line <= 0 || len(s.File) > 512 || strings.Contains(s.File, "..") || strings.ContainsAny(s.File, "\r\n") {
			return Report{}, errors.New("invalid signal location")
		}
		if s.Area == "R4" {
			r4++
		} else if s.Area == "R5" {
			r5++
		} else {
			return Report{}, errors.New("unknown signal area")
		}
	}
	r4status := "not_identified"
	r4detail := "No deserialization call-site candidate found in scanned PHP source; not proof of absence"
	if r4 > 0 {
		r4status = "source_candidate"
		r4detail = fmt.Sprintf("%d deserialization-related source signals; inspect input origin and reachability before testing", r4)
	}
	if inv.Errors > 0 {
		r4status = "inconclusive"
		r4detail = fmt.Sprintf("%d source files could not be scanned; %d deserialization-related signals found", inv.Errors, r4)
	}
	r.Checks = append(r.Checks, Check{"R4", "php_deserialization_source_census", r4status, r4detail})
	r5status := "not_identified"
	r5detail := "No command-execution source candidates in successfully scanned files; not proof of absence"
	if r5 > 0 {
		r5status = "source_observed"
		r5detail = fmt.Sprintf("%d shell/command API source signals; not proof of unsanitized input or OS command injection", r5)
	}
	if inv.Errors > 0 {
		r5status = "inconclusive"
		r5detail = fmt.Sprintf("%d source scan errors; %d command-related signals in available source", inv.Errors, r5)
	}
	r.Checks = append(r.Checks, Check{"R5", "php_command_execution_source_census", r5status, r5detail})
	if prior == nil {
		r.Checks = append(r.Checks, Check{"R5", "previous_dvwa_live_operator", "not_assessed", "No prior DVWA operator report supplied; live behavior not reconciled"})
	} else {
		found := false
		for _, p := range prior.Checks {
			if p.Area == "R5" && p.Name == "dvwa_command_operator" {
				found = true
				status := "review_required"
				if strings.Contains(p.Detail, "not_demonstrated") {
					status = "not_demonstrated"
				}
				if strings.Contains(p.Detail, "confirmed_lab_post_command_interpretation") {
					status = "confirmed_scoped"
				}
				r.Checks = append(r.Checks, Check{"R5", "previous_dvwa_live_operator", status, "Previous DVWA operator outcome preserved; do not infer vulnerability from source inventory alone"})
				break
			}
		}
		if !found {
			r.Checks = append(r.Checks, Check{"R5", "previous_dvwa_live_operator", "not_assessed", "No matching R5 operator check found in prior report"})
		}
	}
	return r, nil
}
func main() {
	inventory := flag.String("inventory", "", "source inventory JSON from approved Windows XAMPP VM")
	prior := flag.String("prior", "", "optional prior v09948real JSON")
	output := flag.String("output", "v09948-r4-r5-review.json", "output JSON path")
	flag.Parse()
	if *inventory == "" {
		fmt.Fprintln(os.Stderr, "-inventory is required")
		os.Exit(2)
	}
	raw, e := os.ReadFile(*inventory)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var inv Inventory
	// Accept BOM-bearing inventory from older Windows PowerShell collectors.
	if e = json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &inv); e != nil {
		fmt.Fprintln(os.Stderr, "invalid source inventory:", e)
		os.Exit(1)
	}
	var p *Prior
	var pr []byte
	if *prior != "" {
		pr, e = os.ReadFile(*prior)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		p = &Prior{}
		if e = json.Unmarshal(pr, p); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
	}
	r, e := reconcile(inv, raw, p, pr)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(r, "", "  ")
	if e = os.WriteFile(*output, append(out, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, x := range r.Checks {
		fmt.Printf("%s %s: %s — %s\n", x.Area, x.Name, x.Status, x.Detail)
	}
	fmt.Printf("%s; %d PHP files scanned; %s\n", r.Decision, r.ScannedFiles, *output)
}
