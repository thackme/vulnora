// Package inputinventory builds an offline, non-executable assessment inventory.
// It deliberately never treats input names as evidence of vulnerability.
package inputinventory

import (
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

type Input struct {
	FormID              string   `json:"form_id,omitempty"`
	SourcePage          string   `json:"source_page,omitempty"`
	Method              string   `json:"method"`
	Endpoint            string   `json:"endpoint"`
	Parameter           string   `json:"parameter"`
	Sources             []string `json:"sources"`
	Category            string   `json:"category"`
	Decision            string   `json:"decision"`
	Reason              string   `json:"reason"`
	CandidateOperations []string `json:"candidate_operations,omitempty"`
	ControlType         string   `json:"control_type,omitempty"`
	ControlRole         string   `json:"control_role,omitempty"`
	Required            bool     `json:"required,omitempty"`
	Disabled            bool     `json:"disabled,omitempty"`
	FormEnctype         string   `json:"form_enctype,omitempty"`
}
type Summary struct {
	Total         int `json:"total"`
	ManualReview  int `json:"manual_review"`
	NeedsApproval int `json:"needs_approval"`
	CandidateOnly int `json:"candidate_only"`
}
type Inventory struct {
	Target  string  `json:"target"`
	Mode    string  `json:"mode"`
	Inputs  []Input `json:"inputs"`
	Summary Summary `json:"summary"`
	Note    string  `json:"note"`
}

func cleanURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid endpoint URL")
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	u.User = nil
	return u.String(), nil
}
func decide(method, name, endpoint string) (string, string, string, []string) {
	n := strings.ToLower(name)
	path := strings.ToLower(endpoint)
	// State changes, credentials, and deployment administration are never automatically assessable.
	sensitive := []string{"password", "passwd", "passphrase", "token", "csrf", "secret", "api_key", "apikey", "auth", "session", "otp", "credit", "card", "pin", "delete", "remove", "reset", "logout", "create_db", "seclev", "upload", "uploaded", "file_upload"}
	for _, s := range sensitive {
		if strings.Contains(n, s) {
			return "sensitive_or_state_changing", "manual_review", "credential, token, file or state-changing input requires explicit manual review", nil
		}
	}
	for _, s := range []string{"logout", "setup.php", "security.php", "admin", "reset", "delete", "password", "upload"} {
		if strings.Contains(path, s) {
			return "administrative_or_state_changing", "manual_review", "application action may alter state; do not propose automated testing", nil
		}
	}
	if method != "GET" {
		return "form_input", "needs_approval", "non-GET form may change application state; require explicit approval and request template", nil
	}
	switch n {
	case "id", "item", "record", "product_id", "user_id":
		return "record_identifier", "candidate_only", "identifier name is only an applicability hint; verification requires safe controls", []string{"verify.sql_semantic_controls"}
	case "page", "file", "path", "doc", "template":
		return "file_or_path_selector", "candidate_only", "file/path name is only an applicability hint; file-read proof requires an approved canary", []string{"verify.canary"}
	case "pathtodocument", "path_to_document", "filepath", "file_path", "filename", "file_name", "documentpath", "document_path", "document":
		return "file_or_path_selector", "manual_review", "possible document selector; distinguish routing, client-side display and server-side file handling before approval", nil
	case "search", "query", "q", "name", "message":
		return "text_input", "candidate_only", "text input is only a reflection hint; browser execution is not established", []string{"response.compare"}
	default:
		return "unclassified", "manual_review", "no supported automatic category mapping for this input", nil
	}
}
func Build(r scanner.Report) (Inventory, error) {
	out := Inventory{Target: r.Target, Mode: "offline_discovery_only", Note: "Input names and forms are applicability hints, never vulnerability findings or approval to test. No network requests or payloads executed."}
	keys := map[string]int{}
	// A supplied report is data, not authority to expand the original scope.
	target, _ := url.Parse(r.Target)
	inScope := func(raw string) bool {
		if r.Target == "" { return true } // legacy inventory-only inputs
		u, err := url.Parse(raw)
		if err != nil || target == nil || target.Host == "" || u.User != nil || !strings.EqualFold(u.Scheme,target.Scheme) || !strings.EqualFold(u.Host,target.Host) { return false }
		if r.Scope != "path" { return r.Scope == "host" || r.Scope == "" }
		base := target.Path
		if base == "" { base = "/" }
		if !strings.HasSuffix(base,"/") && strings.HasSuffix(strings.ToLower(base),".php") { base = path.Dir(base) }
		base = strings.TrimSuffix(path.Clean(base),"/") + "/"
		candidate := u.Path
		if candidate == "" { candidate = "/" }
		return strings.HasPrefix(strings.TrimSuffix(path.Clean(candidate),"/")+"/",base)
	}
	appendInput := func(method, raw, name, source string) error {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		if method != "GET" && method != "POST" {
			return nil
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return nil
		}
		endpoint, err := cleanURL(raw)
		if err != nil {
			return err
		}
		key := method + "\x00" + endpoint + "\x00" + name
		if i, ok := keys[key]; ok {
			for _, s := range out.Inputs[i].Sources {
				if s == source {
					return nil
				}
			}
			out.Inputs[i].Sources = append(out.Inputs[i].Sources, source)
			return nil
		}
		c, d, reason, ops := decide(method, name, endpoint)
		if !inScope(raw) { c, d, reason, ops = "scope_review_required", "manual_review", "endpoint is outside report scope", nil }
		keys[key] = len(out.Inputs)
		out.Inputs = append(out.Inputs, Input{Method: method, Endpoint: endpoint, Parameter: name, Sources: []string{source}, Category: c, Decision: d, Reason: reason, CandidateOperations: ops})
		return nil
	}
	for _, e := range r.Endpoints {
		u, err := url.Parse(e.URL)
		if err != nil {
			continue
		}
		unique := map[string]bool{}
		for k := range u.Query() {
			unique[k] = true
		}
		for _, p := range e.Parameters {
			unique[p] = true
		}
		for p := range unique {
			if err := appendInput("GET", e.URL, p, "query"); err != nil {
				return Inventory{}, err
			}
		}
	}
	formOccurrences := map[string]int{}
	for _, f := range r.Forms {
		for _, field := range f.Fields {
			ep, err := cleanURL(f.Action)
			if err != nil {
				return Inventory{}, err
			}
			method := strings.ToUpper(strings.TrimSpace(f.Method))
			if method == "" {
				method = "GET"
			}
			formOccurrences[method+"\x00"+ep+"\x00"+strings.TrimSpace(field)]++
		}
	}
	for _, f := range r.Forms {
		controls := map[string]scanner.FormControl{}
		for _, c := range f.Controls {
			controls[c.Name] = c
		}
		for _, p := range f.Fields {
			if err := appendInput(f.Method, f.Action, p, "form"); err != nil {
				return Inventory{}, err
			}
			endpoint, err := cleanURL(f.Action)
			if err != nil {
				return Inventory{}, err
			}
			key := strings.ToUpper(strings.TrimSpace(f.Method)) + "\x00" + endpoint + "\x00" + strings.TrimSpace(p)
			if strings.TrimSpace(f.Method) == "" {
				key = "GET\x00" + endpoint + "\x00" + strings.TrimSpace(p)
			}
			if i, ok := keys[key]; ok {
				if formOccurrences[key] > 1 {
					out.Inputs[i].FormID = ""
					out.Inputs[i].SourcePage = ""
					out.Inputs[i].Category = "ambiguous_form_binding"
					out.Inputs[i].Decision = "manual_review"
					out.Inputs[i].Reason = "multiple forms expose the same method, action and field; an exact form selection is required"
					out.Inputs[i].CandidateOperations = nil
				} else if f.ID != "" {
					out.Inputs[i].FormID = f.ID
					out.Inputs[i].SourcePage = f.Page
				}
				out.Inputs[i].FormEnctype = f.Enctype
				if c, found := controls[p]; found {
					out.Inputs[i].ControlType = c.Type
					out.Inputs[i].ControlRole = c.Role
					out.Inputs[i].Required = c.Required
					out.Inputs[i].Disabled = c.Disabled
					if c.Role == "submit_control" || c.Role == "support_field" || c.Disabled {
						out.Inputs[i].Category = "request_support_field"
						out.Inputs[i].Decision = "manual_review"
						out.Inputs[i].Reason = "request support or disabled control is not an independent assessment target"
						out.Inputs[i].CandidateOperations = nil
					}
				}
				if !inScope(f.Action) || (f.Page != "" && !inScope(f.Page)) {
					out.Inputs[i].Category = "scope_review_required"
					out.Inputs[i].Decision = "manual_review"
					out.Inputs[i].Reason = "form action or source page is outside report scope"
					out.Inputs[i].CandidateOperations = nil
					out.Inputs[i].FormID = ""
					out.Inputs[i].SourcePage = ""
				}
			}
		}
	}
	sort.Slice(out.Inputs, func(i, j int) bool {
		a, b := out.Inputs[i], out.Inputs[j]
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		return a.Parameter < b.Parameter
	})
	for i := range out.Inputs {
		if !inScope(out.Inputs[i].Endpoint) {
			out.Inputs[i].Category = "scope_review_required"
			out.Inputs[i].Decision = "manual_review"
			out.Inputs[i].Reason = "endpoint is outside report scope"
			out.Inputs[i].CandidateOperations = nil
			out.Inputs[i].FormID = ""
			out.Inputs[i].SourcePage = ""
		}
		sort.Strings(out.Inputs[i].Sources)
		switch out.Inputs[i].Decision {
		case "manual_review":
			out.Summary.ManualReview++
		case "needs_approval":
			out.Summary.NeedsApproval++
		case "candidate_only":
			out.Summary.CandidateOnly++
		}
	}
	out.Summary.Total = len(out.Inputs)
	return out, nil
}
