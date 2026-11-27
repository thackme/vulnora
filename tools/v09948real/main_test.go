package main

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"
)

func TestOriginRestrictions(t *testing.T) {
	for _, s := range []string{"http://example.com", "http://192.168.28.131", "https://192.168.28.130", "http://192.168.28.130/dvwa/", "http://192.168.28.130:9999"} {
		if _, e := validateOrigin(s, "192.168.28.130"); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
	if _, e := validateOrigin("http://192.168.28.130", "192.168.28.130"); e != nil {
		t.Fatal(e)
	}
}
func TestSecurityParsing(t *testing.T) {
	if securityLevel(`<div>Security Level: <em>low</em></div>`) != "low" {
		t.Fatal("security parsing")
	}
	if token(`<input name='user_token' value='test123' />`) != "test123" {
		t.Fatal("token parsing")
	}
}
func TestCookieSecurity(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	u, _ := url.Parse("http://192.168.28.130/dvwa/")
	jar.SetCookies(u, []*http.Cookie{{Name: "PHPSESSID", Value: "abc"}, {Name: "security", Value: "impossible"}})
	if _, e := sessionCookie(c, "http://192.168.28.130"); e == nil {
		t.Fatal("accepted wrong security")
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "security", Value: "low"}})
	if _, e := sessionCookie(c, "http://192.168.28.130"); e != nil {
		t.Fatal(e)
	}
}
