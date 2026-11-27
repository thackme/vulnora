package dvwacmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWindowsCMDSeparatorsRealisticFixture(t *testing.T) {
	for _, execute := range []bool{true, false} {
		t.Run(fmt.Sprint("execute_", execute), func(t *testing.T) {
			sent := []string{}
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/dvwa/security.php":
					fmt.Fprint(w, `<a href="logout.php">Logout</a><b>Security Level:</b> low`)
				case "/dvwa/vulnerabilities/exec/":
					if r.Method == "GET" {
						fmt.Fprint(w, `<form method="post"><input name="ip" type="text"><input name="submit" type="submit" value="submit"></form>`)
						return
					}
					ip := r.PostFormValue("ip")
					sent = append(sent, ip)
					fmt.Fprint(w, "<pre>Pinging 127.0.0.1 with 32 bytes of data:\nReply from 127.0.0.1: bytes=32 time&lt;1ms TTL=128\n")
					if execute {
						if strings.Contains(ip, " & echo VULNORA_CMD_A_") || strings.Contains(ip, " && echo VULNORA_CMD_B_") {
							idx := strings.Index(ip, "VULNORA_CMD_")
							fmt.Fprintf(w, "%s\n", strings.Fields(ip[idx:])[0])
						}
					}
					fmt.Fprint(w, "</pre>")
				default:
					http.NotFound(w, r)
				}
			}))
			defer s.Close()
			t.Setenv("VULNORA_TEST_COMMAND", "PHPSESSID=fixture; security=low")
			res, err := Run(context.Background(), Options{Target: s.URL + "/dvwa/", Security: "low", CookieEnv: "VULNORA_TEST_COMMAND", Authorized: true, Active: true})
			if err != nil || res.Requests != 7 || len(sent) != 4 || !strings.Contains(sent[1], " & echo ") || !strings.Contains(sent[2], " && echo ") || strings.Contains(sent[1], "; echo ") {
				t.Fatalf("bad probes: %+v err=%v sent=%v", res, err, sent)
			}
			expected := "not_demonstrated"
			if execute {
				expected = "confirmed_lab_post_command_interpretation"
			}
			if res.Assessment != expected {
				t.Fatalf("assessment=%q expected=%q probes=%+v", res.Assessment, expected, res.Probes)
			}
		})
	}
}
