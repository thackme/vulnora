package scanner

import (
	"net/http"
	"testing"
)

func TestV0999VersionReconciliation(t *testing.T) {
	response := func(banner, body string) Response {
		return Response{StatusCode:200, Header:http.Header{"X-Powered-By":{banner},"Content-Type":{"text/html"}},Body:body}
	}
	info := `<html><h1>PHP Version 8.5.12</h1>PHP Credits</html>`
	for _, tc := range []struct{name string; a,b Response; status,version string}{
		{"partial",response("PHP/8.x",""),Response{},"not_assessed",""},
		{"exact",response("PHP/8.5.12",""),Response{},"observed","8.5.12"},
		{"reconcile",response("PHP/8.x",""),response("PHP/8",info),"observed","8.5.12"},
		{"conflict",response("PHP/8.2.12",""),response("PHP/8",info),"inconclusive",""},
		{"partial conflict",response("PHP/7.x",""),response("PHP/8",info),"inconclusive",""},
		{"prerelease",response("PHP/8.5.12RC1",""),Response{},"inconclusive",""},
		{"unverified html",response("PHP/8",`<h1>PHP Version 8.5.12</h1>`),Response{},"not_assessed",""},
	} { t.Run(tc.name,func(t *testing.T){ got:=reconcilePHPVersion(map[string]Response{"a":tc.a,"b":tc.b}); if got.Status!=tc.status || got.Version!=tc.version {t.Fatalf("got %+v",got)} }) }
}
