package scanner

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var sessionEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var staticExtensions = map[string]bool{".css": true, ".js": true, ".map": true, ".ico": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".pdf": true, ".zip": true, ".mp4": true, ".mp3": true}

func staticAssetURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	p := strings.ToLower(u.EscapedPath())
	dot := strings.LastIndexByte(p, '.')
	slash := strings.LastIndexByte(p, '/')
	return dot > slash && staticExtensions[p[dot:]]
}

func validateSessionCookie(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 8192 || strings.ContainsAny(value, "\r\n\x00") {
		return errors.New("invalid session cookie header")
	}
	// Use the standard HTTP cookie parser; reject raw identifiers and malformed pairs.
	req := &http.Request{Header: http.Header{"Cookie": []string{value}}}
	cookies := req.Cookies()
	if len(cookies) == 0 {
		return errors.New("session cookie must contain named key=value pairs")
	}
	for _, segment := range strings.Split(value, ";") {
		segment = strings.TrimSpace(segment)
		if segment == "" || !strings.Contains(segment, "=") {
			return errors.New("invalid named session cookie")
		}
		pair := strings.SplitN(segment, "=", 2)
		if strings.TrimSpace(pair[0]) == "" {
			return errors.New("invalid named session cookie")
		}
	}
	return nil
}
