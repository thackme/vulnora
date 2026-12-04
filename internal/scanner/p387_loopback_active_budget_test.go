package scanner

import (
    "context"
    "fmt"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
)

func TestP387LoopbackExtendedBudgetAdmission(t *testing.T) {
    for _, tc := range []struct {
        name, target string
        cap, total int
        active, authorized bool
        scope string
        rejected bool
    }{
        {"loopback-80", "http://127.0.0.1:1/lab/", 80, 160, true, true, "path", false},
        {"loopback-90", "http://127.0.0.1:1/lab/", 90, 240, true, true, "path", false},
        {"loopback-33", "http://127.0.0.1:1/lab/", 33, 160, true, true, "path", false},
        {"private-nonloopback-33", "http://192.168.1.12/lab/", 33, 160, true, true, "path", false},
        {"private-nonloopback-80", "http://192.168.1.12/lab/", 80, 160, true, true, "path", false},
        {"private-nonloopback-81", "http://192.168.1.12/lab/", 81, 160, true, true, "path", false},
        {"private-unapproved-80", "http://192.168.1.12/lab/", 80, 160, true, false, "path", true},
        {"private-unbounded-80", "http://192.168.1.12/lab/", 80, 0, true, true, "path", true},
        {"private-host-scope-80", "http://192.168.1.12/lab/", 80, 160, true, true, "host", true},
        {"public-80", "http://8.8.8.8/lab/", 80, 160, true, true, "path", false},
        {"public-domain-40", "https://base.easari.com/", 40, 240, true, true, "path", false},
        {"unapproved-80", "http://127.0.0.1/lab/", 80, 160, true, false, "path", true},
        {"passive-80", "http://127.0.0.1/lab/", 80, 160, false, true, "path", true},
        {"host-scope-80", "http://127.0.0.1/lab/", 80, 160, true, true, "host", true},
        {"unbounded-80", "http://127.0.0.1/lab/", 80, 0, true, true, "path", true},
        {"insufficient-total-80", "http://127.0.0.1/lab/", 80, 60, true, true, "path", true},
        {"loopback-81", "http://127.0.0.1/lab/", 81, 160, true, true, "path", false},
        {"over-90", "http://127.0.0.1/lab/", 91, 160, true, true, "path", true},
        {"unapproved-90", "http://127.0.0.1/lab/", 90, 240, true, false, "path", true},
        {"https-loopback-80", "https://127.0.0.1/lab/", 80, 160, true, true, "path", false},
    } {
        t.Run(tc.name, func(t *testing.T) {
            _, err := Run(context.Background(), Config{Target: tc.target, MaxActiveRequests: tc.cap, MaxRequests: tc.total, Active: tc.active, AuthorizeLab: tc.authorized, Scope: tc.scope, MaxPages: 1, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir()})
            if tc.rejected && err == nil {t.Fatal("expected admission refusal")}
            if !tc.rejected && err != nil && (strings.Contains(err.Error(), "-max-active-requests") || strings.Contains(err.Error(), "higher active budget")) {t.Fatalf("extended budget unexpectedly refused: %v", err)}
        })
    }
}

func TestP387LoopbackExtendedBudgetEnforced(t *testing.T) {
    server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "text/html; charset=utf-8")
        if r.URL.Path == "/lab/" {
            for i:=0; i<105; i++ {fmt.Fprintf(w, `<a href="/lab/echo%d.php?p%d=a">item</a>`,i,i)}
            return
        }
        fmt.Fprintf(w,"<html>%s</html>",r.URL.RawQuery)
    }))
    defer server.Close()
    report, err := Run(context.Background(), Config{
        Target: server.URL+"/lab/", Scope:"path", Active:true, AuthorizeLab:true,
        MaxActiveRequests:80, MaxRequests:160, MaxPages:110,
        RulesDir:t.TempDir(), WorkflowsDir:t.TempDir(),
    })
    if err != nil {t.Fatal(err)}
    if report.Stats.ActiveRequests <= 32 {t.Fatalf("extended budget was not used, active=%d",report.Stats.ActiveRequests)}
    if report.Stats.ActiveRequests > 80 || report.Stats.RequestsTotal > 160 {t.Fatalf("request ceiling exceeded: %+v",report.Stats)}
}
