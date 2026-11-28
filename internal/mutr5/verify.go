package mutr5

// Fixed-output compatibility check for the authorized Mutillidae DNS Lookup
// training module. Only a literal harmless echo is appended to a loopback
// DNS query; never accepts user-supplied shell syntax or an arbitrary host.
import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const MaxRequests = 10 // four bounded credential-login requests + six DNS controls
const MaxTimeout = 45 * time.Second // max per HTTP request, not a scan-wide time limit
const MarkerA = "VULNORA_R5_DNS_BOUNDARY_A"
const MarkerB = "VULNORA_R5_DNS_BOUNDARY_B"

type LoginFunc func(context.Context, string, time.Duration) (cookie, level string, requests int, err error)
type Options struct {
	Target             string
	Active, Authorized bool
	Timeout            time.Duration
	Login              LoginFunc
}
type Result struct {
	Target                 string `json:"target"`
	Status                 string `json:"status"`
	Endpoint               string `json:"endpoint"`
	SecurityLevel          string `json:"security_level"`
	Authentication         string `json:"authentication"`
	Assessment             string `json:"assessment"`
	Reason                 string `json:"reason"`
	Requests               int    `json:"requests"`
	MaxRequests            int    `json:"max_requests"`
	PostRequests           int    `json:"post_requests"`
	Confirmed              bool   `json:"confirmed"`
	SecurityVerifiedBefore bool   `json:"security_verified_before"`
	SecurityVerifiedAfter  bool   `json:"security_verified_after"`
	Note                   string `json:"note"`
}

var dnsOutputRe = regexp.MustCompile(`(?is)<pre\b[^>]*\bclass\s*=\s*["']output["'][^>]*>(.*?)</pre\s*>`)
var dnsTags = regexp.MustCompile(`(?s)<[^>]+>`)
var dnsFormRe = regexp.MustCompile(`(?is)<form\b[^>]*\bmethod\s*=\s*["']post["'][^>]*>.*?<input\b[^>]*\bname\s*=\s*["']target_host["']`)
var dnsSecurityRe = regexp.MustCompile(`(?i)security\s+level\s*:\s*([015])\b`)

func detectLevel(body string) string {
	clean := strings.Join(strings.Fields(html.UnescapeString(dnsTags.ReplaceAllString(body, " "))), " ")
	m := dnsSecurityRe.FindAllStringSubmatch(clean, -1)
	if len(m) == 0 {
		return ""
	}
	for _, x := range m[1:] {
		if x[1] != m[0][1] {
			return ""
		}
	}
	return m[0][1]
}
func getOutput(body string) (string, bool) {
	matches := dnsOutputRe.FindAllStringSubmatch(body, -1)
	if len(matches) != 1 {
		return "", false
	}
	return html.UnescapeString(matches[0][1]), true
}
func markerLine(out, marker string) bool {
	for _, s := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if strings.TrimSpace(s) == marker {
			return true
		}
	}
	return false
}
func validateTarget(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/mutillidae/" || u.Hostname() == "" {
		return nil, errors.New("exact HTTP /mutillidae/ root required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return nil, errors.New("private IPv4 Mutillidae lab required")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return nil, errors.New("unapproved private-lab port")
	}
	return u, nil
}
func Run(ctx context.Context, o Options) (Result, error) {
	r := Result{Status: "not_assessed", Assessment: "not_assessed", Authentication: "unverified", MaxRequests: MaxRequests, Note: "Fixed loopback nslookup with two harmless echo controls; no arbitrary commands, shells, system file reads or data extraction. Echo text is accepted ONLY from the command-output pre block, never reflected page input. Cookie and full response bodies omitted."}
	if !o.Authorized || !o.Active {
		return r, errors.New("-active -authorize-lab required")
	}
	root, err := validateTarget(o.Target)
	if err != nil {
		return r, err
	}
	if o.Login == nil {
		return r, errors.New("approved credential-session callback required")
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Timeout < time.Second || o.Timeout > MaxTimeout {
		return r, errors.New("timeout must be 1s..45s")
	}
	r.Target = root.String()
	r.Endpoint = root.ResolveReference(&url.URL{Path: "index.php", RawQuery: "page=dns-lookup.php"}).String()
	cookie, level, count, err := o.Login(ctx, o.Target, o.Timeout)
	if count < 0 || count > 4 {
		return r, errors.New("Mutillidae login request budget violation")
	}
	r.Requests = count
	if err != nil {
		r.Reason = "Mutillidae credential verification did not complete"
		return r, nil
	}
	if cookie == "" || strings.ContainsAny(cookie, "\r\n\x00") || len(cookie) > 4096 {
		return r, errors.New("invalid in-memory credential session")
	}
	r.SecurityLevel = level
	r.Authentication = "authenticated_verified_with_credentials"
	if level != "0" && level != "1" {
		r.Reason = "authenticated Mutillidae security is not verified insecure level 0 or 1; command check skipped"
		return r, nil
	}
	client := &http.Client{Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	request := func(method, targetHost string) (string, error) {
		if r.Requests >= MaxRequests {
			return "", errors.New("Mutillidae R5 request budget exhausted")
		}
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(url.Values{"target_host": {targetHost}, "dns-lookup-php-submit-button": {"Lookup DNS"}}.Encode())
		}
		req, e := http.NewRequestWithContext(ctx, method, r.Endpoint, body)
		if e != nil {
			return "", e
		}
		req.Header.Set("Cookie", cookie)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, e := client.Do(req)
		r.Requests++
		if method == http.MethodPost {
			r.PostRequests++
		}
		if e != nil {
			return "", errors.New("Mutillidae DNS HTTP request failed")
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return "", fmt.Errorf("unexpected DNS response HTTP %d", res.StatusCode)
		}
		if !strings.Contains(strings.ToLower(res.Header.Get("Content-Type")), "text/html") {
			return "", errors.New("expected HTML response")
		}
		data, e := io.ReadAll(io.LimitReader(res.Body, 256*1024+1))
		if e != nil || len(data) > 256*1024 {
			return "", errors.New("oversized/unreadable DNS response")
		}
		return string(data), nil
	}
	pre, e := request(http.MethodGet, "")
	if e != nil {
		r.Reason = "DNS preflight unavailable"
		return r, nil
	}
	if detectLevel(pre) != level || !dnsFormRe.MatchString(pre) || !strings.Contains(pre, "DNS Lookup") {
		r.Reason = "verified DNS form or requested Mutillidae security level not present"
		return r, nil
	}
	r.SecurityVerifiedBefore = true
	r.Assessment = "inconclusive"
	controls := []string{"127.0.0.1", "127.0.0.1 & echo " + MarkerA, "127.0.0.1", "127.0.0.1 & echo " + MarkerB}
	outputs := make([]string, 0, 4)
	for _, v := range controls {
		page, e := request(http.MethodPost, v)
		if e != nil {
			r.Reason = "bounded DNS output control unavailable"
			return r, nil
		}
		out, ok := getOutput(page)
		if !ok {
			r.Reason = "DNS command output block absent/ambiguous"
			return r, nil
		}
		outputs = append(outputs, out)
	}
	post, e := request(http.MethodGet, "")
	if e != nil || detectLevel(post) != level || !dnsFormRe.MatchString(post) {
		r.Reason = "Mutillidae security or session postflight failed"
		return r, nil
	}
	r.SecurityVerifiedAfter = true
	r.Status = "completed"
	if !markerLine(outputs[0], MarkerA) && !markerLine(outputs[0], MarkerB) &&
		!markerLine(outputs[2], MarkerA) && !markerLine(outputs[2], MarkerB) &&
		markerLine(outputs[1], MarkerA) && !markerLine(outputs[1], MarkerB) &&
		markerLine(outputs[3], MarkerB) && !markerLine(outputs[3], MarkerA) {
		r.Confirmed = true
		r.Assessment = "fixed_command_output_verified"
		r.Reason = "two different fixed harmless echo markers appeared as full lines only inside the DNS command output for corresponding controlled POST requests, absent from both baseline responses; authenticated insecure Mutillidae level verified before and after"
	} else {
		r.Assessment = "not_demonstrated"
		r.Reason = "fixed command-output markers were not independently established with both negative controls; reflected input is not treated as command execution"
	}
	return r, nil
}
