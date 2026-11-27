// Package authops provides scoped, isolated-session authentication workflow operations.
// Credential material is never placed in a workflow result or report.
package authops

import (
	"context"
	"errors"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"html"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var form = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)
var input = regexp.MustCompile(`(?is)<input\b([^>]*)>`)
var attribute = regexp.MustCompile(`(?is)([a-z][a-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

func attrs(raw string) map[string]string {
	out := map[string]string{}
	for _, m := range attribute.FindAllStringSubmatch(raw, -1) {
		out[strings.ToLower(m[1])] = html.UnescapeString(m[2] + m[3] + m[4])
	}
	return out
}

// LoginReceipt contains no secrets. Successful POST is not proof of login.
type LoginReceipt struct {
	Submitted bool
	Endpoint  string
	RootURL   string
}

func Register(reg contract.Registry) {
	reg["auth.form_login"] = FormLogin
	reg["auth.verify_session"] = VerifySession
	reg["auth.dvwa_security_low"] = DVWASecurityLow
}

func FormLogin(s contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	user, userOK := os.LookupEnv("VULNORA_USERNAME")
	pass, passOK := os.LookupEnv("VULNORA_PASSWORD")
	if !userOK || !passOK || user == "" || pass == "" || len(user) > 128 || len(pass) > 512 {
		return nil, errors.New("VULNORA_USERNAME and VULNORA_PASSWORD required, with bounded lengths")
	}
	fn, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	page, err := fn(ctx, contract.Request{Method: "GET", URL: s.Path, AuthContext: "workflow_session"})
	if err != nil {
		return nil, err
	}
	if page.Status != 200 || !strings.Contains(strings.ToLower(page.Headers.Get("Content-Type")), "text/html") {
		return nil, errors.New("login form did not return approved HTML")
	}
	pageURL, err := url.Parse(page.URL)
	if err != nil {
		return nil, err
	}
	matches := 0
	var data url.Values
	for _, found := range form.FindAllStringSubmatch(page.Body, -1) {
		fa := attrs(found[1])
		if strings.ToUpper(fa["method"]) != "POST" {
			continue
		}
		if enc := strings.ToLower(fa["enctype"]); enc != "" && enc != "application/x-www-form-urlencoded" {
			continue
		}
		dest, e := url.Parse(fa["action"])
		if e != nil {
			continue
		}
		if fa["action"] == "" {
			dest = pageURL
		} else {
			dest = pageURL.ResolveReference(dest)
		}
		if dest.String() != pageURL.String() {
			continue
		}
		vals := url.Values{}
		hasUser, hasPass := false, false
		for _, tag := range input.FindAllStringSubmatch(found[2], -1) {
			a := attrs(tag[1])
			name := a["name"]
			if name == "" {
				continue
			}
			if len(name) > 128 || len(a["value"]) > 512 || len(vals) >= 24 {
				return nil, errors.New("login form exceeds allowed field limits")
			}
			if _, yes := vals[name]; yes {
				return nil, errors.New("duplicate login form input")
			}
			typ := strings.ToLower(a["type"])
			switch typ {
			case "text", "password", "hidden", "submit", "":
			default:
				return nil, fmt.Errorf("unsupported login input type %q", typ)
			}
			value := a["value"]
			if name == "username" && (typ == "text" || typ == "") {
				value = user
				hasUser = true
			}
			if name == "password" && typ == "password" {
				value = pass
				hasPass = true
			}
			vals.Set(name, value)
		}
		if !hasUser || !hasPass {
			continue
		}
		matches++
		data = vals
	}
	if matches != 1 {
		return nil, errors.New("unique approved login form not found")
	}
	reply, err := fn(ctx, contract.Request{Method: "POST", URL: s.Path, Header: "Content-Type", HeaderValue: "application/x-www-form-urlencoded", Body: data.Encode(), AuthContext: "workflow_session", Purpose: "approved_form_login"})
	if err != nil {
		return nil, errors.New("approved login submission failed")
	}
	if reply.Status >= 400 {
		return nil, errors.New("login form returned a rejection response")
	}
	rootURL := pageURL.Scheme + "://" + pageURL.Host + "/"
	if relative := strings.TrimPrefix(s.Path, "./"); relative != "" && strings.HasSuffix(pageURL.Path, "/"+relative) {
		rootURL = pageURL.Scheme + "://" + pageURL.Host + strings.TrimSuffix(pageURL.Path, relative)
	}
	return LoginReceipt{Submitted: true, Endpoint: pageURL.String(), RootURL: rootURL}, nil
}

func VerifySession(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	receipt, ok := values[s.Input].(LoginReceipt)
	if !ok || !receipt.Submitted {
		return nil, errors.New("session verification requires a preceding login submission")
	}
	fn, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	r, err := fn(ctx, contract.Request{Method: "GET", URL: s.Path, AuthContext: "workflow_session"})
	if err != nil {
		return nil, err
	}
	if r.Status != 200 || !strings.Contains(strings.ToLower(r.Headers.Get("Content-Type")), "text/html") {
		return false, nil
	}
	if strings.Contains(strings.ToLower(r.URL), "login.php") || !strings.Contains(r.Body, s.Value) {
		return false, nil
	}
	return true, nil
}
