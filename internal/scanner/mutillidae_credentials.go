package scanner

// This tightly scoped adapter reuses the already-validated Mutillidae login
// procedure. It is separate from the general workflow engine: it only creates
// an approved session; workflows still independently decide what to assess.
import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
)

const mutLoginPage = "/mutillidae/index.php?page=login.php"
const mutProtectedUpload = "/mutillidae/index.php?page=upload-file.php"

type mutSecurityTogglePermit struct{}

const mutSecurityToggle = "/mutillidae/index.php?do=toggle-security&page=home.php"

var mutSessionSecurity = regexp.MustCompile(`(?i)security\s+level\s*:\s*([015])\b`)
var mutAllTags = regexp.MustCompile(`(?s)<[^>]*>`)

type MutillidaeSecurityDiagnostic struct {
	OriginalLevel  string `json:"original_level,omitempty"`
	RequestedLevel string `json:"requested_level,omitempty"`
	VerifiedLevel  string `json:"verified_level,omitempty"`
	Status         string `json:"status"`
	Toggles        int    `json:"toggles"`
	Reason         string `json:"reason,omitempty"`
}

func mutReadSecurityLevel(page []byte) string {
	normalized := strings.Join(strings.Fields(html.UnescapeString(mutAllTags.ReplaceAllString(string(page), " "))), " ")
	matches := mutSessionSecurity.FindAllStringSubmatch(normalized, -1)
	if len(matches) == 0 {
		return ""
	}
	for _, m := range matches[1:] {
		if m[1] != matches[0][1] {
			return ""
		}
	}
	return matches[0][1]
}

var mutLoginForm = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)
var mutLoginInput = regexp.MustCompile(`(?is)<(?:input|button)\b([^>]*)>`)
var mutLoginAttr = regexp.MustCompile(`(?i)([a-z][a-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

func mutLoginAttrs(tag string) map[string]string {
	attributes := make(map[string]string)
	for _, match := range mutLoginAttr.FindAllStringSubmatch(tag, -1) {
		value := match[2]
		if value == "" {
			value = match[3]
		}
		if value == "" {
			value = match[4]
		}
		attributes[strings.ToLower(match[1])] = html.UnescapeString(value)
	}
	return attributes
}

func mutLoginValues(body []byte, origin string) (string, url.Values, error) {
	for _, match := range mutLoginForm.FindAllStringSubmatch(string(body), -1) {
		properties := mutLoginAttrs(match[1])
		if !strings.EqualFold(properties["method"], "POST") {
			continue
		}
		action := strings.TrimSpace(properties["action"])
		// A fixed, in-app endpoint only. No arbitrary action from page HTML.
		base, _ := url.Parse(origin + mutLoginPage)
		parsed, err := url.Parse(action)
		if err != nil || parsed.User != nil || parsed.Fragment != "" {
			continue
		}
		resolved := base.ResolveReference(parsed)
		if resolved.Scheme != base.Scheme || resolved.Host != base.Host || resolved.EscapedPath() != "/mutillidae/index.php" || resolved.RawQuery != "page=login.php" {
			continue
		}
		values := url.Values{}
		foundUser, foundPassword := false, false
		for _, tag := range mutLoginInput.FindAllStringSubmatch(match[2], -1) {
			input := mutLoginAttrs(tag[1])
			name := input["name"]
			if name == "" {
				continue
			}
			switch strings.ToLower(input["type"]) {
			case "password":
				if foundPassword {
					return "", nil, errors.New("ambiguous Mutillidae password controls")
				}
				values.Set(name, "__VULNORA_PASSWORD__")
				foundPassword = true
			case "text", "email", "":
				if !foundUser {
					values.Set(name, "__VULNORA_USERNAME__")
					foundUser = true
				}
			case "hidden":
				if len(input["value"]) > 4096 {
					return "", nil, errors.New("oversized login hidden field")
				}
				values.Set(name, input["value"])
			case "submit":
				values.Set(name, input["value"])
			}
		}
		if foundUser && foundPassword {
			return resolved.String(), values, nil
		}
	}
	return "", nil, errors.New("approved Mutillidae POST login form unavailable")
}

func mutAuthenticatedUpload(body []byte) bool {
	if strings.Contains(strings.ToLower(string(body)), "not logged in") {
		return false
	}
	for _, match := range mutLoginForm.FindAllStringSubmatch(string(body), -1) {
		a := mutLoginAttrs(match[1])
		if !strings.EqualFold(a["method"], "POST") || !strings.Contains(strings.ToLower(a["enctype"]), "multipart/form-data") {
			continue
		}
		foundFile := false
		for _, tag := range mutLoginInput.FindAllStringSubmatch(match[2], -1) {
			p := mutLoginAttrs(tag[1])
			if p["name"] == "filename" && p["type"] == "file" {
				foundFile = true
			}
		}
		if foundFile {
			return true
		}
	}
	return false
}

// mutillidaeCredentialLogin sends at most four requests. The provided HTTP
// client uses the scanner's counting transport and hard request budget.
// Only a generated Cookie header (never login secrets) leaves this function.
func mutillidaeCredentialLogin(ctx context.Context, base string, baseClient *http.Client, username, password string, requestedSecurity string) (string, *MutillidaeSecurityDiagnostic, error) {
	if username == "" || password == "" {
		return "", nil, errors.New("Mutillidae credentials are empty")
	}
	jar, _ := cookiejar.New(nil)
	client := *baseClient
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	root, err := url.Parse(base)
	if err != nil || root == nil || root.Host == "" || root.EscapedPath() != "/mutillidae/" || root.User != nil || (root.Scheme != "http" && root.Scheme != "https") {
		return "", nil, errors.New("invalid Mutillidae login root")
	}
	origin := root.Scheme + "://" + root.Host
	request := func(method, path, form string) (int, string, []byte, error) {
		var reader io.Reader
		if method == http.MethodPost {
			reader = strings.NewReader(form)
		}
		reqCtx := ctx
		if method == http.MethodGet && path == mutSecurityToggle && (requestedSecurity == "0" || requestedSecurity == "5") {
			reqCtx = context.WithValue(ctx, mutSecurityTogglePermit{}, true)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, origin+path, reader)
		if err != nil {
			return 0, "", nil, err
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := client.Do(req)
		if err != nil {
			return 0, "", nil, errors.New("Mutillidae login HTTP request failed")
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 1024*1024+1))
		if err != nil || len(body) > 1024*1024 {
			return 0, "", nil, errors.New("Mutillidae login response unavailable or oversized")
		}
		return res.StatusCode, res.Header.Get("Location"), body, nil
	}
	guestStatus, location, _, err := request(http.MethodGet, mutProtectedUpload, "")
	if err != nil {
		return "", nil, err
	}
	// We must establish that the same protected endpoint is denied anonymously.
	if guestStatus != 302 {
		return "", nil, errors.New("Mutillidae anonymous upload access guard not verified")
	}
	redirect, err := url.Parse(location)
	if err != nil {
		return "", nil, errors.New("invalid Mutillidae guest login redirect")
	}
	dest := (&url.URL{Scheme: root.Scheme, Host: root.Host, Path: "/mutillidae/index.php"}).ResolveReference(redirect)
	if dest.Scheme != root.Scheme || dest.Host != root.Host || dest.Path != "/mutillidae/index.php" || dest.Query().Get("page") != "login.php" {
		return "", nil, errors.New("guest upload redirect did not target in-scope login")
	}
	status, _, page, err := request(http.MethodGet, mutLoginPage, "")
	if err != nil {
		return "", nil, err
	}
	if status != 200 {
		return "", nil, errors.New("Mutillidae login page unavailable")
	}
	action, values, err := mutLoginValues(page, origin)
	if err != nil {
		return "", nil, err
	}
	for k, v := range values {
		if len(v) == 1 && v[0] == "__VULNORA_USERNAME__" {
			values.Set(k, username)
		}
		if len(v) == 1 && v[0] == "__VULNORA_PASSWORD__" {
			values.Set(k, password)
		}
	}
	// The validated action is the fixed login URL, not untrusted input.
	if action != origin+mutLoginPage {
		return "", nil, errors.New("unexpected login action")
	}
	status, _, _, err = request(http.MethodPost, mutLoginPage, values.Encode())
	if err != nil {
		return "", nil, err
	}
	if status != 302 {
		return "", nil, errors.New("Mutillidae login was not accepted")
	}
	status, _, protected, err := request(http.MethodGet, mutProtectedUpload, "")
	if err != nil {
		return "", nil, err
	}
	if status != 200 || !mutAuthenticatedUpload(protected) {
		return "", nil, errors.New("Mutillidae authenticated upload form not verified")
	}
	diagnostic := &MutillidaeSecurityDiagnostic{Status: "observed", OriginalLevel: mutReadSecurityLevel(protected)}
	if requestedSecurity != "" {
		diagnostic.RequestedLevel = requestedSecurity
		if requestedSecurity != "0" && requestedSecurity != "5" {
			return "", nil, errors.New("only authorized Mutillidae lab security levels 0 and 5 can be initialized")
		}
		// The actual Mutillidae handler cycles 0 -> 1 -> 5 -> 0. Never
		// toggle on an unreadable or unexpected level.
		current := diagnostic.OriginalLevel
		if current == "" {
			return "", nil, errors.New("Mutillidae original security level cannot be verified; no changes attempted")
		}
		for current != requestedSecurity {
			if _, ok := mutNextSecurityLevel(current); !ok {
				return "", nil, errors.New("unexpected Mutillidae security level; no further changes")
			}
			if diagnostic.Toggles >= 2 {
				return "", nil, errors.New("Mutillidae security toggle limit exceeded")
			}
			code, location, _, e := request(http.MethodGet, mutSecurityToggle, "")
			if e != nil {
				return "", nil, e
			}
			if code != http.StatusFound {
				return "", nil, errors.New("Mutillidae security toggle did not redirect as expected")
			}
			// Only accept an in-app redirect and never follow it automatically.
			parsed, e := url.Parse(location)
			if e != nil || parsed.User != nil {
				return "", nil, errors.New("invalid Mutillidae security toggle redirect")
			}
			destination := (&url.URL{Scheme: root.Scheme, Host: root.Host, Path: "/mutillidae/index.php"}).ResolveReference(parsed)
			if destination.Scheme != root.Scheme || destination.Host != root.Host || destination.Path != "/mutillidae/index.php" {
				return "", nil, errors.New("out-of-scope security toggle redirect")
			}
			diagnostic.Toggles++
			code, _, nextPage, e := request(http.MethodGet, mutProtectedUpload, "")
			if e != nil || code != http.StatusOK || !mutAuthenticatedUpload(nextPage) {
				return "", nil, errors.New("post-toggle authenticated page unavailable")
			}
			observed := mutReadSecurityLevel(nextPage)
			expected, ok := mutNextSecurityLevel(current)
			if !ok {
				return "", nil, errors.New("unexpected Mutillidae security level; stopped")
			}
			if observed != expected {
				return "", nil, fmt.Errorf("Mutillidae security transition was not verified (expected %s); stopped", expected)
			}
			current = observed
		}
		diagnostic.VerifiedLevel = current
		diagnostic.Status = "verified"
	} else {
		diagnostic.VerifiedLevel = diagnostic.OriginalLevel
		if diagnostic.OriginalLevel == "" {
			diagnostic.Status = "unverified"
		}
	}
	target, _ := url.Parse(origin + mutProtectedUpload)
	cookies := jar.Cookies(target)
	if len(cookies) == 0 {
		return "", nil, errors.New("Mutillidae login did not establish a session cookie")
	}
	header := (&http.Request{Header: make(http.Header)}).Header
	for _, cookie := range cookies {
		header.Add("Cookie", cookie.Name+"="+cookie.Value)
	}
	// A Cookie header is kept only in the scanner's memory, never in reports.
	return strings.Join(header.Values("Cookie"), "; "), diagnostic, nil
}
