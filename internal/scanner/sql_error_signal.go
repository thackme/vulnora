package scanner

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// sqlErrorSignatures are database driver error fragments that PHP
// applications commonly leak when a query fails. Only the signature name is
// ever recorded; the error text itself may contain query fragments or paths.
var sqlErrorSignatures = []struct {
	name string
	re   *regexp.Regexp
}{
	{"MySQL syntax error", regexp.MustCompile(`(?i)you have an error in your sql syntax`)},
	{"MySQL/MariaDB driver warning", regexp.MustCompile(`(?i)\bmysqli?_(?:query|fetch_[a-z]+|num_rows)\(\)`)},
	{"PDO exception", regexp.MustCompile(`(?i)\bPDOException\b`)},
	{"SQLSTATE error", regexp.MustCompile(`\bSQLSTATE\[[0-9A-Z]{5}\]`)},
	{"SQLite error", regexp.MustCompile(`(?i)\bSQLite3?(?:::|Exception|\s+error)|near "[^"]{1,40}": syntax error`)},
	{"PostgreSQL error", regexp.MustCompile(`(?i)\bpg_(?:query|exec)\(\)|ERROR:\s+syntax error at or near`)},
	{"SQL Server error", regexp.MustCompile(`(?i)unclosed quotation mark after the character string|\bsqlsrv_query\(\)`)},
	{"Oracle error", regexp.MustCompile(`\bORA-[0-9]{5}\b`)},
}

func sqlErrorSignature(body string) string {
	if len(body) > 2<<20 {
		body = body[:2<<20]
	}
	for _, s := range sqlErrorSignatures {
		if s.re.MatchString(body) {
			return s.name
		}
	}
	return ""
}

// sqlErrorSignals reads responses the scan has ALREADY received (crawl pages
// and the scanner's own benign probes). It sends no requests. When a database
// error appears for one value of a parameter but not for another value on the
// same endpoint, the parameter likely reaches an SQL query unescaped: this is
// reported as potential SQL injection. A database error with no clean
// comparison is reported as database error disclosure.
func sqlErrorSignals(responses map[string]Response) []Finding {
	type seen struct {
		u    *url.URL
		sig  string
		code int
	}
	byPath := map[string][]seen{}
	done := map[string]bool{}
	for _, r := range responses {
		if done[r.URL] {
			continue
		}
		done[r.URL] = true
		u, err := url.Parse(r.URL)
		if err != nil {
			continue
		}
		key := strings.ToLower(u.Scheme+"://"+u.Host) + u.Path
		byPath[key] = append(byPath[key], seen{u: u, sig: sqlErrorSignature(r.Body), code: r.StatusCode})
	}
	keys := make([]string, 0, len(byPath))
	for k := range byPath {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Finding
	for _, key := range keys {
		items := byPath[key]
		sort.Slice(items, func(i, j int) bool { return items[i].u.RawQuery < items[j].u.RawQuery })
		reported := map[string]bool{}
		for _, bad := range items {
			if bad.sig == "" {
				// No database text visible (for example display_errors=Off).
				// A 5xx that appears only after one parameter changed still
				// shows the value reached code that failed on it.
				if bad.code < 500 {
					continue
				}
				for _, good := range items {
					if good.sig != "" || good.code < 200 || good.code >= 400 {
						continue
					}
					if params := differingParams(bad.u.Query(), good.u.Query()); len(params) == 1 && !reported["5xx|"+params[0]] {
						reported["5xx|"+params[0]] = true
						out = append(out, Finding{
							RuleID: "input-server-error", Name: "Server error triggered by a parameter value", Severity: "low", Status: "potential",
							URL: key, Parameter: params[0],
							Evidence:    fmt.Sprintf("GET parameter %q returned HTTP %d for one value and HTTP %d for another. Read from responses already received; no extra requests.", params[0], bad.code, good.code),
							Description: "The application fails on some input instead of rejecting it cleanly. With errors hidden the cause is unknown; unsafe SQL or file handling are common causes and need manual review.",
							Remediation: "Validate the parameter's type and format before use, use prepared statements for database access, and return a controlled error response.",
						})
						break
					}
				}
				continue
			}
			params := []string{}
			for _, good := range items {
				if good.sig != "" || good.code >= 500 {
					continue
				}
				params = differingParams(bad.u.Query(), good.u.Query())
				if len(params) == 1 {
					break
				}
			}
			if len(params) == 1 {
				p := params[0]
				if reported["sqli|"+p] {
					continue
				}
				reported["sqli|"+p] = true
				out = append(out, Finding{
					RuleID: "sql-error-differential", VulnerabilityID: "php.sql_injection_error_differential",
					Name: "Possible SQL injection (database error only for some parameter values)", Severity: "medium", Status: "potential",
					URL: key, Parameter: p,
					Evidence:    fmt.Sprintf("HTTP %d response contained a %s when GET parameter %q held one value, but not for another value of the same parameter. Read from responses already received; no extra requests. Error text not recorded.", bad.code, bad.sig, p),
					Description: "A user-controlled value appears to change how an SQL statement is parsed. This is an indicator, not proof that data can be read or changed.",
					Remediation: "Use prepared statements with bound parameters (PDO/mysqli), validate input types, and set display_errors=Off in production.",
				})
				continue
			}
			if reported["disclosure"] {
				continue
			}
			reported["disclosure"] = true
			out = append(out, Finding{
				RuleID: "sql-error-disclosure", Name: "Database error disclosure", Severity: "low", Status: "potential",
				URL: key,
				Evidence:    fmt.Sprintf("HTTP %d response contained a %s. No clean response for a single differing parameter was available to compare. Error text not recorded.", bad.code, bad.sig),
				Description: "Database errors shown to visitors reveal implementation details and can indicate unsafe query construction.",
				Remediation: "Set display_errors=Off in production, log errors privately, and review the query for prepared-statement use.",
			})
		}
	}
	return out
}

// differingParams lists parameter names whose values differ between two
// query strings; a name present in only one of them also counts.
func differingParams(a, b url.Values) []string {
	names := map[string]bool{}
	for k := range a {
		names[k] = true
	}
	for k := range b {
		names[k] = true
	}
	var out []string
	for k := range names {
		if strings.Join(a[k], "\x00") != strings.Join(b[k], "\x00") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
