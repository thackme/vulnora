package r8authorization

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEligibility(t *testing.T) {
	for _, u := range []string{"http://localhost:8080" + PositivePath, "http://192.168.1.5:8080" + PositivePath, "http://127.0.0.1:8080" + PositivePath + "?action=login", "https://127.0.0.1:8080" + PositivePath} {
		if Eligible(u) {
			t.Fatal(u)
		}
	}
}
func TestPairedFixture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PositivePath && r.URL.Path != NegativePath {
			http.NotFound(w, r)
			return
		}
		_, e := r.Cookie("R8_TEST")
		if r.URL.Query().Get("action") == "login" && r.Method == "POST" {
			w.Header().Add("Set-Cookie", "R8_TEST=alice; Path=/; HttpOnly")
			fmt.Fprint(w, "VULNORA_R8_ALICE_LOGGED_IN")
			return
		}
		if e != nil {
			w.WriteHeader(401)
			return
		}
		if r.URL.Query().Get("owner") == "alice" {
			fmt.Fprint(w, "VULNORA_R8_ALICE_PRIVATE_DUMMY_MARKER")
			return
		}
		if r.URL.Path == NegativePath {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, "VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER")
	}))
	defer srv.Close()
	if !strings.HasPrefix(srv.URL, "http://127.0.0.1:") {
		t.Skip("non-loopback test listener")
	}
	r, e := Run(context.Background(), srv.URL+PositivePath, 2*time.Second)
	if e != nil || r.Outcome != "bounded_cross_owner_access_verified" || r.Requests != 8 {
		t.Fatalf("%+v %v", r, e)
	}
}
