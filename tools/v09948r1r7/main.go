package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Check struct {
	Area       string `json:"area"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	HTTPStatus int    `json:"http_status,omitempty"`
	BodySHA256 string `json:"body_sha256,omitempty"`
}
type Report struct {
	Version         string   `json:"version"`
	Target          string   `json:"target"`
	Status          string   `json:"status"`
	CheckedRequests int      `json:"checked_requests"`
	Checks          []Check  `json:"checks"`
	Pending         []string `json:"pending"`
}

var base = flag.String("base", "", "exact authorized lab origin, e.g. http://192.168.28.130")
var host = flag.String("allow-host", "", "exact allowed hostname")
var auth = flag.Bool("authorize-lab", false, "confirm authorization for these local lab checks")
var marker = flag.String("r1-marker", "", "exact random, inert R1 canary text (not a secret)")
var r7marker = flag.String("r7-marker", "", "exact random, inert R7 canary text (not a secret)")
var output = flag.String("output", "v09948-r1-r7.json", "output report path")

func allowed(u *url.URL, origin *url.URL, allow string) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host == origin.Host && strings.EqualFold(u.Hostname(), allow) && u.User == nil && u.Fragment == ""
}
func checkedURL(origin *url.URL, path string, v url.Values) string {
	u := *origin
	u.Path = path
	u.RawQuery = v.Encode()
	u.Fragment = ""
	return u.String()
}
func makeClient() *http.Client {
	return &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
}
func fetch(c *http.Client, origin *url.URL, allow, urlstr string) (int, []byte, error) {
	u, e := url.Parse(urlstr)
	if e != nil || !allowed(u, origin, allow) {
		return 0, nil, errors.New("request outside exact allowlist")
	}
	req, e := http.NewRequest(http.MethodGet, urlstr, nil)
	if e != nil {
		return 0, nil, e
	}
	resp, e := c.Do(req)
	if e != nil {
		return 0, nil, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, b, e
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func q(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		v.Set(pairs[i], pairs[i+1])
	}
	return v
}
func check(report *Report, c *http.Client, origin *url.URL, allow, area, name, urlstr string) (int, []byte, bool) {
	status, b, e := fetch(c, origin, allow, urlstr)
	report.CheckedRequests++
	ch := Check{Area: area, Name: name, Status: "observed", HTTPStatus: status}
	if e != nil {
		ch.Status = "inconclusive"
		ch.Detail = "request failed or violated the exact target allowlist; details withheld"
	} else {
		ch.BodySHA256 = digest(b)
		ch.Detail = "response metadata recorded; response body withheld"
	}
	report.Checks = append(report.Checks, ch)
	return status, b, e == nil
}
func detectIframe(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "<iframe") && strings.Contains(s, "src=")
}
func assess(origin *url.URL, allow, r1, r7 string) Report {
	rep := Report{Version: "v0.99.48", Target: origin.String(), Status: "review_required", Pending: []string{"Only request-scoped canary evidence is assessed. Do not generalize to arbitrary file access.", "R7 is an HTML iframe reference; a changed src is not proof of server-side traversal.", "No cookies, page bodies, canary text, filesystem paths, or query URLs are exported."}}
	c := makeClient()
	// R1 uses the application's outer page router, not the explanatory arbitrary-file-inclusion page.
	statusB, baseline, okb := check(&rep, c, origin, allow, "R1", "router_baseline", checkedURL(origin, "/mutillidae/index.php", q("page", "home.php")))
	statusP, positive, okp := check(&rep, c, origin, allow, "R1", "router_canary", checkedURL(origin, "/mutillidae/index.php", q("page", "../vulnora-r1-canary.txt")))
	statusN, negative, okn := check(&rep, c, origin, allow, "R1", "router_negative", checkedURL(origin, "/mutillidae/index.php", q("page", "../vulnora-r1-absent.txt")))
	outcome := Check{Area: "R1", Name: "inclusion_verdict", Status: "inconclusive", Detail: "Canary text was not supplied or response evidence insufficient."}
	if r1 != "" && okb && okp && okn && statusB == 200 && statusP == 200 && statusN > 0 {
		if !strings.Contains(string(baseline), r1) && strings.Contains(string(positive), r1) && !strings.Contains(string(negative), r1) {
			outcome.Status = "confirmed_scoped"
			outcome.Detail = "unique harmless canary present only in positive server response; verify approved scope"
		} else {
			outcome.Status = "not_demonstrated"
			outcome.Detail = "canary did not satisfy positive-only server-response proof"
		}
	}
	rep.Checks = append(rep.Checks, outcome)
	// R7: HTML iframe rendering is browser-side; do not treat changing a src as server-side traversal.
	statusV, view, okv := check(&rep, c, origin, allow, "R7", "document_viewer", checkedURL(origin, "/mutillidae/index.php", q("page", "document-viewer.php", "PathToDocument", "../vulnora-r7-canary.txt")))
	statusD, direct, okd := check(&rep, c, origin, allow, "R7", "browser_resource_baseline", checkedURL(origin, "/vulnora-r7-canary.txt", q()))
	r7out := Check{Area: "R7", Name: "server_side_traversal_verdict", Status: "not_demonstrated", Detail: "document viewer uses iframe src; no evidence of server-side arbitrary file read"}
	if !okv || !okd || statusV != 200 || statusD != 200 {
		r7out.Status = "inconclusive"
		r7out.Detail = "viewer or direct canary request failed"
	} else if !detectIframe(view) {
		r7out.Status = "inconclusive"
		r7out.Detail = "expected iframe absent from document viewer"
	} else if r7 != "" && strings.Contains(string(view), r7) {
		r7out.Status = "inconclusive"
		r7out.Detail = "canary appeared in server HTML; source requires manual review for actual read mechanism"
	} else if r7 != "" && strings.Contains(string(direct), r7) {
		r7out.Detail = "inert canary available via normal direct HTTP resource fetch; iframe path control does not demonstrate server-side traversal"
	} else {
		r7out.Detail = "iframe rendered, but independent canary baseline was not confirmed"
	}
	rep.Checks = append(rep.Checks, r7out)
	return rep
}
func main() {
	flag.Parse()
	if !*auth || *base == "" || *host == "" {
		fmt.Fprintln(os.Stderr, "require -authorize-lab -base -allow-host")
		os.Exit(2)
	}
	u, e := url.Parse(*base)
	if e != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil || !allowed(u, u, *host) {
		fmt.Fprintln(os.Stderr, "-base must be an exact allowed http(s) origin with no path/query/userinfo")
		os.Exit(2)
	}
	rep := assess(u, *host, *marker, *r7marker)
	b, e := json.MarshalIndent(rep, "", "  ")
	if e != nil {
		panic(e)
	}
	if e = os.WriteFile(*output, append(b, '\n'), 0600); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	for _, x := range rep.Checks {
		fmt.Printf("%s %s: %s\n", x.Area, x.Name, x.Status)
	}
	fmt.Printf("%s (%d bounded requests); %s\n", rep.Status, rep.CheckedRequests, *output)
}
