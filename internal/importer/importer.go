// Package importer converts result files from established third-party
// scanners (Nuclei JSONL, OWASP ZAP JSON) into a Vulnora source report, so
// their findings appear in Vulnora's evidence report next to its own.
//
// It never contacts a target. Imported findings are always labeled with the
// tool that produced them and are never upgraded to "confirmed": a
// third-party match is reported as "potential" (or "observed" for
// informational results) until Vulnora or a reviewer verifies it.
// Attack payloads and raw response snippets are not copied.
package importer

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Finding mirrors the subset of Vulnora's scan finding fields that the
// evidence report reads.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	URL         string `json:"url"`
	Parameter   string `json:"parameter,omitempty"`
	Evidence    string `json:"evidence"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
	CWE         string `json:"cwe,omitempty"`
	Area        string `json:"area,omitempty"`
	Limitations string `json:"limitations"`
}

// Report is a Vulnora source report holding imported findings.
type Report struct {
	Target       string    `json:"target"`
	Timestamp    string    `json:"timestamp"`
	Status       string    `json:"status"`
	ImportedFrom string    `json:"imported_from"`
	SourceFile   string    `json:"imported_source_file"`
	Skipped      int       `json:"imported_out_of_scope"`
	Findings     []Finding `json:"findings"`
}

const limitation = "Reported by a third-party scanner and imported without re-testing; Vulnora has not verified this result."

var cweRE = regexp.MustCompile(`(?i)^cwe-?([0-9]{1,5})$`)

func normCWE(v string) string {
	v = strings.TrimSpace(v)
	if m := cweRE.FindStringSubmatch(v); m != nil {
		return "CWE-" + m[1]
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return "CWE-" + strconv.Itoa(n)
	}
	return ""
}

// AreaForCWE maps a CWE to the project's R1-R9 assessment areas.
func AreaForCWE(cwe string) string {
	switch cwe {
	case "CWE-98", "CWE-94", "CWE-95":
		return "R1 File inclusion / code injection"
	case "CWE-787", "CWE-416", "CWE-119", "CWE-88":
		return "R2 PHP runtime"
	case "CWE-434":
		return "R3 File upload"
	case "CWE-502":
		return "R4 Deserialization"
	case "CWE-77", "CWE-78":
		return "R5 Command injection"
	case "CWE-89", "CWE-564":
		return "R6 SQL injection"
	case "CWE-22", "CWE-23", "CWE-35", "CWE-73":
		return "R7 Path traversal"
	case "CWE-287", "CWE-284", "CWE-285", "CWE-306", "CWE-307", "CWE-352", "CWE-384", "CWE-521", "CWE-613", "CWE-614", "CWE-639", "CWE-1004", "CWE-1275":
		return "R8 Authentication and session"
	case "CWE-16", "CWE-200", "CWE-209", "CWE-215", "CWE-497", "CWE-538", "CWE-548", "CWE-693", "CWE-1021":
		return "R9 Configuration / information disclosure"
	}
	return ""
}

func inScope(target *url.URL, raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		// Nuclei "host" values may be bare host:port.
		u, err = url.Parse("http://" + strings.TrimSpace(raw))
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Hostname(), target.Hostname())
	}
	return strings.EqualFold(u.Scheme, target.Scheme) && strings.EqualFold(u.Host, target.Host)
}

func clean(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n] + "..."
	}
	return s
}

func statusFor(sev string) string {
	if sev == "info" || sev == "informational" || sev == "unknown" || sev == "" {
		return "observed"
	}
	return "potential"
}

func newReport(tool, target, source string) (Report, *url.URL, error) {
	t, err := url.Parse(target)
	if err != nil || (t.Scheme != "http" && t.Scheme != "https") || t.Host == "" {
		return Report{}, nil, errors.New("-target must be the authorized http(s) URL the tool scanned")
	}
	return Report{Target: t.String(), Timestamp: time.Now().UTC().Format(time.RFC3339), Status: "completed", ImportedFrom: tool, SourceFile: source, Findings: []Finding{}}, t, nil
}

func finish(r Report) Report {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		if r.Findings[i].URL == r.Findings[j].URL {
			return r.Findings[i].RuleID < r.Findings[j].RuleID
		}
		return r.Findings[i].URL < r.Findings[j].URL
	})
	return r
}

func category(tool, name, area string) string {
	c := fmt.Sprintf("[%s] %s", tool, name)
	if area != "" {
		c += " (" + strings.SplitN(area, " ", 2)[0] + ")"
	}
	return c
}

// ---- Nuclei (-jsonl / -json-export lines) ----

type nucleiLine struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Description    string `json:"description"`
		Remediation    string `json:"remediation"`
		Classification struct {
			CWE []string `json:"cwe-id"`
			CVE []string `json:"cve-id"`
		} `json:"classification"`
	} `json:"info"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	MatchedAt   string `json:"matched-at"`
	MatcherName string `json:"matcher-name"`
}

// ParseNuclei reads Nuclei JSONL output (one JSON object per line; a JSON
// array from -json-export is also accepted).
func ParseNuclei(r io.Reader, target, source string) (Report, error) {
	rep, t, err := newReport("nuclei", target, source)
	if err != nil {
		return rep, err
	}
	data, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return rep, err
	}
	var lines []nucleiLine
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &lines); err != nil {
			return rep, fmt.Errorf("nuclei JSON array: %w", err)
		}
	} else {
		sc := bufio.NewScanner(strings.NewReader(trimmed))
		sc.Buffer(make([]byte, 1<<20), 8<<20)
		n := 0
		for sc.Scan() {
			n++
			if strings.TrimSpace(sc.Text()) == "" {
				continue
			}
			var l nucleiLine
			if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
				return rep, fmt.Errorf("nuclei JSONL line %d: %w", n, err)
			}
			lines = append(lines, l)
		}
		if err := sc.Err(); err != nil {
			return rep, err
		}
	}
	for _, l := range lines {
		if l.TemplateID == "" {
			continue
		}
		where := l.MatchedAt
		if where == "" {
			where = l.Host
		}
		if !inScope(t, where) {
			rep.Skipped++
			continue
		}
		sev := strings.ToLower(l.Info.Severity)
		cwe := ""
		if len(l.Info.Classification.CWE) > 0 {
			cwe = normCWE(l.Info.Classification.CWE[0])
		}
		area := AreaForCWE(cwe)
		ev := fmt.Sprintf("Nuclei template %q (%s) matched", l.TemplateID, l.Type)
		if l.MatcherName != "" {
			ev += " via matcher " + strconv.Quote(clean(l.MatcherName, 60))
		}
		if len(l.Info.Classification.CVE) > 0 {
			ev += "; CVE: " + strings.Join(l.Info.Classification.CVE, ", ")
		}
		rep.Findings = append(rep.Findings, Finding{
			RuleID: "nuclei:" + l.TemplateID, Name: clean(l.Info.Name, 160), Category: category("Nuclei", clean(l.Info.Name, 160), area),
			Severity: sev, Status: statusFor(sev), URL: clean(where, 400), Evidence: ev + ". Response content not imported.",
			Description: clean(l.Info.Description, 600), Remediation: clean(l.Info.Remediation, 600), CWE: cwe, Area: area, Limitations: limitation,
		})
	}
	return finish(rep), nil
}

// ---- OWASP ZAP (traditional JSON report) ----

type zapReport struct {
	Site []struct {
		Name   string `json:"@name"`
		Alerts []struct {
			PluginID   string `json:"pluginid"`
			Name       string `json:"name"`
			Alert      string `json:"alert"`
			RiskCode   string `json:"riskcode"`
			Confidence string `json:"confidence"`
			Desc       string `json:"desc"`
			Solution   string `json:"solution"`
			CWEID      string `json:"cweid"`
			Instances  []struct {
				URI    string `json:"uri"`
				Method string `json:"method"`
				Param  string `json:"param"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

var tags = regexp.MustCompile(`<[^>]*>`)

// ParseZAP reads a ZAP "traditional-json" report.
func ParseZAP(r io.Reader, target, source string) (Report, error) {
	rep, t, err := newReport("zap", target, source)
	if err != nil {
		return rep, err
	}
	var z zapReport
	if err := json.NewDecoder(io.LimitReader(r, 64<<20)).Decode(&z); err != nil {
		return rep, fmt.Errorf("ZAP JSON: %w", err)
	}
	risk := map[string]string{"0": "info", "1": "low", "2": "medium", "3": "high"}
	for _, site := range z.Site {
		for _, a := range site.Alerts {
			if a.Confidence == "0" { // ZAP marks these as false positives
				continue
			}
			name := a.Name
			if name == "" {
				name = a.Alert
			}
			sev := risk[a.RiskCode]
			cwe := normCWE(a.CWEID)
			area := AreaForCWE(cwe)
			for _, in := range a.Instances {
				if !inScope(t, in.URI) {
					rep.Skipped++
					continue
				}
				// Even ZAP "user confirmed" (code 4) is not Vulnora-verified.
				status := statusFor(sev)
				rep.Findings = append(rep.Findings, Finding{
					RuleID: "zap:" + a.PluginID, Name: clean(name, 160), Category: category("ZAP", clean(name, 160), area),
					Severity: sev, Status: status, URL: clean(in.URI, 400), Parameter: clean(in.Param, 80),
					Evidence:    fmt.Sprintf("ZAP rule %s raised this alert (%s request, confidence code %s). Attack string and response evidence not imported.", a.PluginID, in.Method, a.Confidence),
					Description: clean(tags.ReplaceAllString(a.Desc, " "), 600), Remediation: clean(tags.ReplaceAllString(a.Solution, " "), 600),
					CWE: cwe, Area: area, Limitations: limitation,
				})
			}
		}
	}
	return finish(rep), nil
}
