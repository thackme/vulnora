package r6sqlite

import (
 "testing"
 "path/filepath"
)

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

func TestEmbeddedR6SourceContractForInstalledScanner(t *testing.T) {
    embeddedV, embeddedS, err := SourceContract("")
    if err != nil { t.Fatal(err) }
    sourceV, sourceS, err := SourceContract(filepath.Join("..", "testfixtures", "assessment-lab"))
    if err != nil { t.Fatal(err) }
    if embeddedV != sourceV || embeddedS != sourceS {
        t.Fatalf("embedded R6 contract does not match tracked lab sources")
    }
    if _, _, err := SourceContract(t.TempDir()); err == nil {
        t.Fatal("explicit invalid lab path must not fall back to embedded sources")
    }
}
