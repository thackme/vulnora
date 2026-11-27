package verification

import (
	"strings"
	"testing"
)

func TestP240SQLNormalizationPreservesBaselineData(t *testing.T) {
	body := "Record ID: 1001 | Total: 21 | User input: 1"

	got := normalizeSQLReflections(
		body,
		"1' AND '1'='1",
		"1' AND '1'='2",
	)

	if got != body {
		t.Fatalf("ordinary response data was modified: %q", got)
	}
}

func TestP240SQLNormalizationMasksControlledPayloads(t *testing.T) {
	probe := "1' AND '1'='1"
	body := "Record ID: 1001 | Query input: " + probe

	got := normalizeSQLReflections(body, probe)

	if !strings.Contains(got, "Record ID: 1001") {
		t.Fatalf("legitimate result data was lost: %q", got)
	}

	if strings.Contains(got, probe) {
		t.Fatalf("controlled probe reflection was not normalized")
	}

	if !strings.Contains(got, "[INPUT]") {
		t.Fatalf("normalized probe marker missing")
	}
}
