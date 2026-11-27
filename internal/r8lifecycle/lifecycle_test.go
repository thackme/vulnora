package r8lifecycle

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEligibilityFailClosed(t *testing.T) {
	for _, v := range []string{"http://127.0.0.1:8080/", "http://localhost:8080/r8-session-fixture.php", "http://127.0.0.1.evil.test:8080/r8-session-fixture.php", "https://127.0.0.1:8080/r8-session-fixture.php", "http://127.0.0.1:8080/r8-session-fixture.php?action=logout", "http://192.168.1.3:8080/r8-session-fixture.php"} {
		if Eligible(v) {
			t.Fatalf("eligible unsafe URL %s", v)
		}
	}
}
func TestLifecycleControl(t *testing.T) {
	sessions := map[string]bool{}
	counter := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != fixturePath {
			http.NotFound(w, r)
			return
		}
		c, _ := r.Cookie(cookieName)
		id := ""
		if c != nil {
			id = c.Value
		}
		if id == "" {
			counter++
			id = fmt.Sprintf("session-%d", counter)
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/"})
		}
		switch r.URL.Query().Get("action") {
		case "login":
			if r.Method != "POST" {
				w.WriteHeader(405)
				return
			}
			counter++
			next := fmt.Sprintf("session-%d", counter)
			delete(sessions, id)
			sessions[next] = true
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: next, Path: "/"})
			fmt.Fprint(w, "VULNORA_R8_LOGIN_SUCCESS")
		case "logout":
			if r.Method != "POST" {
				w.WriteHeader(405)
				return
			}
			delete(sessions, id)
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
			fmt.Fprint(w, "VULNORA_R8_LOGOUT_SUCCESS")
		default:
			if !sessions[id] {
				w.WriteHeader(401)
				fmt.Fprint(w, "DENIED")
				return
			}
			fmt.Fprint(w, Marker)
		}
	}))
	defer server.Close()
	r, e := Run(context.Background(), server.URL+fixturePath, 2*time.Second)
	if e != nil || r.Outcome != "controls_observed" || !r.SessionRotated || !r.OldSessionReplayDenied || !r.PreLoginReplayDenied || r.Requests != 7 {
		t.Fatalf("R8 result %+v err %v", r, e)
	}
	if strings.Contains(fmt.Sprintf("%+v", r), "session-") {
		t.Fatal("session identifier leaked")
	}
}

// A session ID change by itself is not proof that the old ID was revoked.
// The control must stop before accessing the protected resource or logging out
// if the original pre-login cookie remains authorized.
func TestLifecycleRejectsPreLoginSessionReplay(t *testing.T) {
	sessions := map[string]bool{}
	counter := 0
	logoutPosts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie(cookieName)
		id := ""
		if c != nil {
			id = c.Value
		}
		if id == "" {
			counter++
			id = fmt.Sprintf("session-%d", counter)
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/"})
		}
		switch r.URL.Query().Get("action") {
		case "login":
			counter++
			next := fmt.Sprintf("session-%d", counter)
			// Deliberately vulnerable fixture: both old and new sessions gain access.
			sessions[id] = true
			sessions[next] = true
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: next, Path: "/"})
			fmt.Fprint(w, "VULNORA_R8_LOGIN_SUCCESS")
		case "logout":
			logoutPosts++
			fmt.Fprint(w, "VULNORA_R8_LOGOUT_SUCCESS")
		default:
			if !sessions[id] {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, "DENIED")
				return
			}
			fmt.Fprint(w, Marker)
		}
	}))
	defer server.Close()
	r, err := Run(context.Background(), server.URL+fixturePath, 2*time.Second)
	if err != nil || r.Outcome != "inconclusive" || r.PreLoginReplayDenied || r.Requests != 3 || logoutPosts != 0 {
		t.Fatalf("pre-login replay must fail closed: result=%+v err=%v logoutPOSTs=%d", r, err, logoutPosts)
	}
	if !strings.Contains(r.Reason, "remained authorized") {
		t.Fatalf("missing precise replay rejection reason: %+v", r)
	}
}
