package main

import (
    "context"
    "net/http"
    "net/http/httptest"
    "testing"
    "time"
)

func TestMutillidaeSlowButWithinConfiguredTimeout(t *testing.T) {
    server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        if r.URL.Path == "/mutillidae/index.php" {time.Sleep(120*time.Millisecond); w.Write([]byte("OK")); return}
        if r.URL.Path == "/dvwa/index.php" {w.WriteHeader(http.StatusFound); return}
        w.Write([]byte(`<form><input name="password"><input name="user_token" value="test"></form>`))
    }))
    defer server.Close()
    r := runWithTimeout(context.Background(), server.URL, false, 500*time.Millisecond)
    if r.Applications[1].Decision != "passed_scoped" {t.Fatalf("expected Mutillidae pass: %+v", r.Applications[1])}
    r = runWithTimeout(context.Background(), server.URL, false, 20*time.Millisecond)
    if r.Applications[1].Decision != "review_required" {t.Fatalf("expected timeout to be reported: %+v", r.Applications[1])}
    if len(r.Applications[1].Checks) == 0 || r.Applications[1].Checks[0].DurationMS == 0 {t.Fatal("missing timing evidence")}
}
