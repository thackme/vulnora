package verification

import (
    "strings"
    "testing"
)

func TestMutillidaeUploadHTMLFormattedResponseClassification(t *testing.T) {
    file := "vulnora-fixed1.png"
    cases := []struct{ label, body, want, signal string }{
        {"accepted with HTML tags", `<p>File moved to:</p><b>C:\\Windows\\Temp\\vulnora-fixed1.png</b>`, "accepted_observed", "move=true"},
        {"rejected with HTML tags", `<p>File extension <b>.invalidext</b> not allowed</p>`, "rejected_observed", "reject=true"},
        {"unproven form", `<p>Upload a File</p><form method="POST"></form>`, "unknown", "form=true"},
        {"unproven move without name", `<p>File moved to C:\\Temp\\other.png</p>`, "unknown", "filename=false"},
    }
    for _, tc := range cases {
        got := mutClassify(200, []byte(tc.body), file)
        if got != tc.want {
            t.Errorf("%s: got %s, want %s", tc.label, got, tc.want)
        }
        signals := mutUploadSignalSummary(200, []byte(tc.body), file)
        if !strings.Contains(signals, tc.signal) {
            t.Errorf("%s: expected %q in %q", tc.label, tc.signal, signals)
        }
    }
    if got := mutClassify(302, []byte(`File moved to vulnora-fixed1.png`), file); got != "unknown" {
        t.Errorf("redirect must not count as acceptance: %s", got)
    }
}
