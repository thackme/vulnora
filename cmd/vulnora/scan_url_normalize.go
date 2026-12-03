package main

import (
    "net/url"
    "strings"
)

// normalizeScanRootURL makes a URL's empty root path explicit. An origin
// without a trailing slash and one with "/" identify the same HTTP target.
// Do not rewrite any non-root path, query, fragment, scheme, or authority.
func normalizeScanRootURL(raw string) string {
    u, err := url.Parse(raw)
    if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") ||
        u.Host == "" || u.Path != "" || u.RawPath != "" {
        return raw
    }
    u.Path = "/"
    return strings.TrimSpace(u.String())
}
