package r6sqlite

import "testing"

func TestValidateAllowsAuthorizedLoopbackAnyPort(t *testing.T) {
    for _, target := range []string{"http://127.0.0.1:8080/", "http://127.0.0.1:18138/", "http://127.0.0.1:65000/"} {
        if err := Validate(target, "path", "proof.json", true, true, 100, 30); err != nil {
            t.Fatalf("rejected approved port %s: %v", target, err)
        }
    }
    for _, target := range []string{"http://127.0.0.1:0/", "http://127.0.0.1:65536/", "http://192.168.28.130/dvwa/", "http://localhost:8080/", "https://127.0.0.1:8080/", "http://127.0.0.1:8080/path", "http://127.0.0.1:8080/?q=1"} {
        if err := Validate(target, "path", "proof.json", true, true, 100, 30); err == nil {
            t.Fatalf("accepted non-approved target %s", target)
        }
    }
}
