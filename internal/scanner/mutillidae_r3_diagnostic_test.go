package scanner

import (
    "strings"
    "testing"

    "github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestR3InconclusiveRetainsSafeResponseSignals(t *testing.T) {
    d := contract.MutillidaeUploadDiagnostic{
        Requests: 3, SecurityLevel: "0", Positive: "unknown", Negative: "unknown",
        PositiveSignals: "http=200 move=false filename=false reject=false form=true",
        NegativeSignals: "http=200 move=false filename=false reject=false form=true",
    }
    outcome, reason := mutillidaeR3PolicyOutcome(d)
    if outcome != "inconclusive" || !strings.Contains(reason, "positive=unknown") || !strings.Contains(reason, "negative=unknown") || !strings.Contains(reason, "http=200") || !strings.Contains(reason, "form=true") {
        t.Fatalf("missing safe R3 signals: outcome=%s reason=%s", outcome, reason)
    }
    if strings.Contains(reason, "PHPSESSID") || strings.Contains(reason, "<html") {
        t.Fatal("unsafe response data leaked")
    }
}
