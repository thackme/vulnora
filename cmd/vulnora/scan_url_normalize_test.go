package main

import "testing"

func TestNormalizeScanRootURL(t *testing.T) {
    tests := []struct{ input, want string }{
        {"http://127.0.0.1:8080", "http://127.0.0.1:8080/"},
        {"http://127.0.0.1:8080/", "http://127.0.0.1:8080/"},
        {"https://example.com", "https://example.com/"},
        {"http://127.0.0.1:8080/?x=1", "http://127.0.0.1:8080/?x=1"},
        {"http://127.0.0.1:8080?x=1", "http://127.0.0.1:8080/?x=1"},
        {"http://127.0.0.1:8080/dvwa", "http://127.0.0.1:8080/dvwa"},
        {"http://127.0.0.1:8080/dvwa/", "http://127.0.0.1:8080/dvwa/"},
        {"not-a-url", "not-a-url"},
    }
    for _, tt := range tests {
        t.Run(tt.input, func(t *testing.T) {
            if got := normalizeScanRootURL(tt.input); got != tt.want {
                t.Fatalf("normalizeScanRootURL(%q)=%q, want %q", tt.input, got, tt.want)
            }
        })
    }
}

func TestInteractiveScanTargetCanonicalizesRoot(t *testing.T) {
    for _, input := range []string{"http://127.0.0.1:8080", "http://127.0.0.1:8080/"} {
        got, err := cliScanTarget(input)
        if err != nil { t.Fatal(err) }
        if got != "http://127.0.0.1:8080/" {
            t.Fatalf("input %q normalized to %q", input, got)
        }
    }
}
