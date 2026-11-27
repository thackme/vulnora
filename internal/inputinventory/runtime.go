package inputinventory

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

// RuntimeCheck is a non-executing, redacted validation result. No request
// values, cookies, response bodies or headers are included in output.
type RuntimeCheck struct {
	FormID    string `json:"form_id,omitempty"`
	Endpoint  string `json:"endpoint"`
	Parameter string `json:"parameter"`
	Decision  string `json:"decision"`
	Reason    string `json:"reason"`
}
type RuntimeReport struct {
	Target string         `json:"target"`
	Mode   string         `json:"mode"`
	Checks []RuntimeCheck `json:"checks"`
	Note   string         `json:"note"`
}

func privateLiteral(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

// RuntimeValidate only GETs approved, literal-private-IP source pages.
// It never sends form values, follows redirects, or executes operations.
func RuntimeValidate(ctx context.Context, b TemplateBundle, approved bool, timeout time.Duration) (RuntimeReport, error) {
	if err := ValidateTemplates(b); err != nil {
		return RuntimeReport{}, err
	}
	if !approved {
		return RuntimeReport{}, fmt.Errorf("explicit -authorize-lab required before network access")
	}
	if timeout <= 0 || timeout > 15*time.Second {
		return RuntimeReport{}, fmt.Errorf("timeout must be between 0 and 15s")
	}
	if !privateLiteral(b.Target) {
		return RuntimeReport{}, fmt.Errorf("runtime validation is limited to private literal-IP lab targets")
	}
	out := RuntimeReport{Target: b.Target, Mode: "runtime_form_validation_only", Note: "No form submissions, input values, active vulnerability probes, or approvals for assessment execution. A matched form does not establish authentication or safe execution."}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Disable environmental HTTP proxies to prevent unexpected destination routing.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client.Transport = transport
	cache := map[string][]scanner.Form{}
	errors := map[string]string{}
	for _, t := range b.Templates {
		c := RuntimeCheck{FormID: t.FormID, Endpoint: t.Endpoint, Parameter: t.Parameter, Decision: "blocked", Reason: "not eligible for runtime verification"}
		if t.Decision != "candidate_unverified" || t.Method != "GET" || (t.Operation != "response.compare" && t.Operation != "response.header_observe") {
			out.Checks = append(out.Checks, c)
			continue
		}
		if t.FormID == "" || t.SourcePage == "" {
			c.Reason = "source page or precise form identity missing; regenerate templates from a fresh scan"
			out.Checks = append(out.Checks, c)
			continue
		}
		if !privateLiteral(t.SourcePage) {
			c.Reason = "source page is not a private literal-IP lab URL"
			out.Checks = append(out.Checks, c)
			continue
		}
		root, _ := url.Parse(b.Target)
		page, _ := url.Parse(t.SourcePage)
		if root.Scheme != page.Scheme || !strings.EqualFold(root.Host, page.Host) {
			c.Reason = "source page outside target origin"
			out.Checks = append(out.Checks, c)
			continue
		}
		if _, ok := cache[t.SourcePage]; !ok {
			// At most one GET per page. Requests have no form fields or credentials.
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.SourcePage, nil)
			if err != nil {
				errors[t.SourcePage] = "invalid runtime source page"
			} else {
				if countErr := countWorkflowRequest(ctx, "runtime"); countErr != nil {
					errors[t.SourcePage] = countErr.Error()
					out.Checks = append(out.Checks, c)
					continue
				}
				res, err := client.Do(req)
				if err != nil {
					errors[t.SourcePage] = "runtime page could not be fetched"
				} else {
					if res.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(res.Header.Get("Content-Type")), "text/html") {
						errors[t.SourcePage] = "page status or content type differs from expected HTML"
						res.Body.Close()
					} else {
						body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
						res.Body.Close()
						if err != nil || len(body) > 1<<20 {
							errors[t.SourcePage] = "runtime page exceeds safe HTML limit"
						} else {
							cache[t.SourcePage] = scanner.ExtractForms(t.SourcePage, string(body))
						}
					}
				}
			}
		}
		if why := errors[t.SourcePage]; why != "" {
			c.Reason = why
			out.Checks = append(out.Checks, c)
			continue
		}
		matches := 0
		for _, f := range cache[t.SourcePage] {
			if f.ID != t.FormID {
				continue
			}
			matches++
			if f.Method != t.Method || f.Action != t.Endpoint || f.Enctype != t.Enctype {
				continue
			}
			expected := map[string]TemplateControl{}
			for _, tc := range t.Controls {
				expected[tc.Name] = tc
			}
			if len(expected) != len(f.Controls) {
				continue
			}
			equal := true
			for _, fc := range f.Controls {
				tc, ok := expected[fc.Name]
				if !ok || tc.Type != fc.Type || tc.Required != fc.Required || tc.Disabled != fc.Disabled || (tc.Role != "assessment_input" && tc.Role != fc.Role) || (tc.Role == "assessment_input" && fc.Role != "testable_input") {
					equal = false
					break
				}
			}
			if !equal {
				continue
			}
			c.Decision = "runtime_form_matched"
			c.Reason = "form identity, method, action, encoding and control structure match; authentication, values and execution remain unverified"
		}
		if matches == 0 {
			c.Reason = "reviewed form identity not present on runtime page"
		} else if c.Decision != "runtime_form_matched" {
			c.Reason = "runtime form contract changed"
		}
		out.Checks = append(out.Checks, c)
	}
	sort.SliceStable(out.Checks, func(i, j int) bool { return out.Checks[i].Endpoint < out.Checks[j].Endpoint })
	return out, nil
}
