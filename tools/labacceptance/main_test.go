package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateBaseFailsClosed(t *testing.T) {
	for _, raw := range []string{"", "http://example.com:8080", "http://localhost:8080", "https://127.0.0.1:8080", "http://127.0.0.1:8080/a", "http://user:pass@127.0.0.1:8080", "http://127.0.0.1", "http://127.0.0.1:8080/?x=y", "http://127.0.0.2:8080"} {
		if err := validateBase(raw); err == nil {
			t.Errorf("accepted unsafe URL: %q", raw)
		}
	}
	if err := validateBase("http://127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
}
func TestRequestBudgetFailsClosed(t *testing.T) {
	r := &runner{base: "http://127.0.0.1:1", client: &http.Client{Timeout: 200 * time.Millisecond}, limit: 0}
	if _, _, _, err := r.get(query("area", "runtime")); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("expected budget rejection, got %v", err)
	}
	if r.requests != 0 {
		t.Fatalf("budget rejection sent request: %d", r.requests)
	}
}
func TestLocalPHPAllFiveAreas(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("PHP binary unavailable; run the CLI against your PHP fixture on Windows")
	}
	_, file, _, _ := runtime.Caller(0)
	fixture := filepath.Join(filepath.Dir(file), "..", "..", "internal", "testfixtures", "php-acceptance", "acceptance-public")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, php, "-S", "127.0.0.1:"+strconvI(port), "-t", fixture)
	// PHP_CLI_SERVER_WORKERS is not supported on Windows. For this local
	// single-client test a worker setting is not needed on any platform.
	// Preserve the environment but strip a caller-supplied workers setting.
	for _, item := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(item), "PHP_CLI_SERVER_WORKERS=") {
			cmd.Env = append(cmd.Env, item)
		}
	}
	var phpOutput bytes.Buffer
	cmd.Stdout = &phpOutput
	cmd.Stderr = &phpOutput
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	base := "http://127.0.0.1:" + strconvI(port)
	ready := false
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		res, e := client.Get(base + "/index.php?area=runtime")
		if e == nil {
			res.Body.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("PHP fixture did not start (%s): %s", php, phpOutput.String())
	}
	jar, _ := cookiejar.New(nil)
	r := &runner{base: base, client: &http.Client{Timeout: 3 * time.Second, Jar: jar}, limit: 22}
	out := run(r)
	if out.Decision != "passed_scoped" {
		t.Fatalf("coverage failed: %+v", out.Checks)
	}
	if out.Requests != 22 || len(out.Checks) != 9 {
		t.Fatalf("unexpected request/check counts: %d / %d", out.Requests, len(out.Checks))
	}
	for _, check := range out.Checks {
		if check.Status != "passed" {
			t.Errorf("%s: %s", check.ID, check.Status)
		}
	}
	if len(out.Limitations) != 5 {
		t.Fatal("missing explicit limitation for each area")
	}
}
func strconvI(x int) string { return fmt.Sprintf("%d", x) }
