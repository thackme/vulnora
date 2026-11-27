package dvwasql

// This deliberately narrow verifier tests two bounded boolean predicates against
// an explicitly approved DVWA lab. It never enumerates tables or extracts data.
import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/authdiscovery"
)

type ConfirmationRound struct {
	Name         string                         `json:"name"`
	ControlNames []string                       `json:"control_names"`
	HTTPStatuses []int                          `json:"http_statuses"`
	BodySHA256   []string                       `json:"body_sha256"`
	Semantic     authdiscovery.SemanticEvidence `json:"semantic_evidence"`
	Verified     bool                           `json:"verified"`
}

type ConfirmationFinding struct {
	Category         string `json:"category"`
	Status           string `json:"status"`
	AffectedEndpoint string `json:"affected_endpoint"`
	Parameter        string `json:"parameter"`
	Severity         string `json:"severity"`
	Evidence         string `json:"evidence"`
	Exploitability   string `json:"exploitability"`
	ImpactScope      string `json:"impact_scope"`
	Limitations      string `json:"limitations"`
	Remediation      string `json:"remediation"`
}

type ConfirmationResult struct {
	Target                   string                `json:"target"`
	Status                   string                `json:"status"`
	Authentication           string                `json:"authentication"`
	SecurityLevel            string                `json:"security_level"`
	SecurityVerifiedBefore   bool                  `json:"security_verified_before"`
	SecurityVerifiedAfter    bool                  `json:"security_verified_after"`
	Endpoint                 string                `json:"endpoint"`
	Parameter                string                `json:"parameter"`
	Rounds                   []ConfirmationRound   `json:"rounds"`
	Assessment               string                `json:"assessment"`
	ExploitabilityAssessment string                `json:"exploitability_assessment"`
	Reason                   string                `json:"reason"`
	Requests                 int                   `json:"requests"`
	MaxRequests              int                   `json:"max_requests"`
	Findings                 []ConfirmationFinding `json:"findings"`
	Note                     string                `json:"note"`
}

// RunConfirmation requires explicit authorization and an existing authenticated
// DVWA session. No cookie, payload, or response body is ever returned.
func RunConfirmation(ctx context.Context, o Options) (ConfirmationResult, error) {
	r := ConfirmationResult{Status: "not_assessed", Authentication: "unverified", Assessment: "not_assessed", ExploitabilityAssessment: "not_assessed", MaxRequests: 11, Findings: []ConfirmationFinding{}, Rounds: []ConfirmationRound{}, Note: "DVWA private-lab only. Confirmation covers two read-only boolean predicates and conditional record selection, not broader data access, arbitrary PHP targets, or business impact. Cookies, request payloads and response bodies are omitted."}
	if !o.Authorized || !o.Active {
		return r, errors.New("-authorize-lab and -active required")
	}
	root, err := approvedRoot(o.Target)
	if err != nil {
		return r, err
	}
	if o.Security != "low" && o.Security != "high" {
		return r, errors.New("expected security must be low or high")
	}
	if o.CookieEnv == "" {
		o.CookieEnv = "VULNORA_SESSION_COOKIE"
	}
	if !privateIdent.MatchString(o.CookieEnv) {
		return r, errors.New("invalid cookie environment variable name")
	}
	cookie := os.Getenv(o.CookieEnv)
	if err = safeCookie(cookie); err != nil {
		return r, err
	}
	// Reject a mismatched cookie before any HTTP request.
	for _, part := range strings.Split(cookie, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if kv[0] == "security" && !strings.EqualFold(kv[1], o.Security) {
			return r, errors.New("cookie security value does not match expected security")
		}
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Timeout < time.Second || o.Timeout > 15*time.Second {
		return r, errors.New("timeout must be 1s..15s")
	}
	r.Target = root.String()
	r.SecurityLevel = o.Security
	r.Endpoint = root.ResolveReference(&url.URL{Path: "vulnerabilities/sqli/"}).String()
	r.Parameter = "id"
	client := &http.Client{Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	request := func(path string, values url.Values) (string, int, string, error) {
		if r.Requests >= r.MaxRequests {
			return "", 0, "", errors.New("HTTP request budget reached")
		}
		dest := root.ResolveReference(&url.URL{Path: path})
		dest.RawQuery = values.Encode()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, dest.String(), nil)
		if e != nil {
			return "", 0, "", e
		}
		req.Header.Set("Cookie", cookie)
		req.Header.Set("Accept", "text/html")
		response, e := client.Do(req)
		r.Requests++
		if e != nil {
			return "", 0, "", e
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return "", response.StatusCode, "", fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
		}
		if !strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "text/html") {
			return "", response.StatusCode, "", errors.New("expected HTML content type")
		}
		body, e := io.ReadAll(io.LimitReader(response.Body, 256*1024+1))
		if e != nil {
			return "", response.StatusCode, "", e
		}
		if len(body) > 256*1024 {
			return "", response.StatusCode, "", errors.New("HTML response exceeds size limit")
		}
		if loginRe.Match(body) {
			return "", response.StatusCode, "", errors.New("login page returned; session invalid")
		}
		sum := sha256.Sum256(body)
		return string(body), response.StatusCode, hex.EncodeToString(sum[:]), nil
	}
	securityCheck := func() error {
		page, _, _, e := request("security.php", nil)
		if e != nil {
			return e
		}
		if !strings.Contains(strings.ToLower(page), "logout.php") {
			return errors.New("authenticated logout link missing")
		}
		match := securityRe.FindStringSubmatch(page)
		if len(match) < 2 {
			return errors.New("DVWA security level not readable")
		}
		if !strings.EqualFold(match[1], o.Security) {
			return errors.New("effective security level mismatch")
		}
		return nil
	}
	if e := securityCheck(); e != nil {
		r.Reason = "security preflight failed: " + e.Error()
		return r, nil
	}
	r.SecurityVerifiedBefore = true
	r.Authentication = "authenticated_verified"
	page, _, _, e := request("vulnerabilities/sqli/", nil)
	if e != nil {
		r.Reason = "SQL form preflight failed: " + e.Error()
		return r, nil
	}
	if !hasApprovedIDForm(page) {
		r.Reason = "approved GET id form absent"
		return r, nil
	}
	r.Assessment = "inconclusive"
	r.ExploitabilityAssessment = "inconclusive"
	rounds := []struct {
		Name   string
		Inputs [4]string
	}{
		{"predicate_1", [4]string{"1", "1' AND '1'='1", "1' AND '1'='2", "99999"}},
		{"predicate_2", [4]string{"1", "1' AND '2'='2", "1' AND '2'='3", "99999"}},
	}
	for _, set := range rounds {
		round := ConfirmationRound{Name: set.Name, ControlNames: []string{"baseline", "truth", "falsity", "missing"}, HTTPStatuses: []int{}, BodySHA256: []string{}}
		bodies := make([]string, 0, 4)
		for _, input := range set.Inputs {
			body, status, digest, e := request("vulnerabilities/sqli/", url.Values{"id": {input}, "Submit": {"Submit"}})
			if e != nil {
				r.Reason = "SQL control invalid: " + e.Error()
				return r, nil
			}
			bodies = append(bodies, body)
			round.HTTPStatuses = append(round.HTTPStatuses, status)
			round.BodySHA256 = append(round.BodySHA256, digest)
		}
		semantic, e := authdiscovery.EvaluateSemanticRecords(bodies, recordRe.String())
		if e != nil {
			r.Reason = "semantic evaluation failed: " + e.Error()
			return r, nil
		}
		round.Semantic = semantic
		round.Verified = semantic.ControlRelationshipVerified
		r.Rounds = append(r.Rounds, round)
	}
	if e := securityCheck(); e != nil {
		r.Reason = "security postflight failed: " + e.Error()
		return r, nil
	}
	r.SecurityVerifiedAfter = true
	r.Status = "completed"
	if r.Rounds[0].Verified && r.Rounds[1].Verified && r.Rounds[0].Semantic.RecordDigests[0] == r.Rounds[1].Semantic.RecordDigests[0] && r.Rounds[0].Semantic.RecordDigests[3] == r.Rounds[1].Semantic.RecordDigests[3] {
		r.Assessment = "confirmed_lab_boolean_sqli"
		r.ExploitabilityAssessment = "bounded_boolean_query_influence_demonstrated"
		r.Reason = "two distinct true/false SQL predicates reproduced the expected semantic record relationship with stable baseline and missing-record controls; no data extraction performed"
		r.Findings = append(r.Findings, ConfirmationFinding{Category: "SQL injection", Status: "confirmed_in_approved_lab", AffectedEndpoint: r.Endpoint, Parameter: r.Parameter, Severity: "unrated", Evidence: "two matching boolean predicate control sets with stable semantic record digests; see rounds", Exploitability: r.ExploitabilityAssessment, ImpactScope: "read-only conditional record-selection behavior demonstrated", Limitations: "DVWA-specific controlled proof. No enumeration, exfiltration, privilege escalation or broader impact demonstrated.", Remediation: "Use parameterized queries for the id input, enforce input types, and apply least privilege to database access."})
	} else {
		r.Assessment = "not_demonstrated"
		r.ExploitabilityAssessment = "not_demonstrated"
		r.Reason = "two control sets did not both establish stable boolean query influence; no vulnerability claim"
	}
	return r, nil
}
