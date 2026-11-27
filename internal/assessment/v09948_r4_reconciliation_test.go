package assessment

import (
	"strings"
	"testing"
)

func TestV09948R4UnifiedReconciliation(t *testing.T) {
	const base = `{
        "target":"http://127.0.0.1:8080/",
        "status":"completed",
        "parameter_assessments":[{
            "workflow":"php-controlled-deserialization-secure",
            "method":"GET",
            "url":"http://127.0.0.1:8080/deser-secure.php",
            "parameter":"data",
            "outcome":"assessed_no_finding",
            "reason":"fixed object, scalar and malformed controls completed; object wakeup marker not observed in this fixture"
        }]
    }`

	cases := []struct {
		name         string
		data         string
		negative     int
		inconclusive int
		reject       bool
	}{
		{
			name:     "valid secure negative",
			data:     base,
			negative: 1,
		},
		{
			name: "incomplete source rejected",
			data: strings.Replace(base,
				`"status":"completed"`,
				`"status":"incomplete"`, 1),
			reject: true,
		},
		{
			name: "missing verification reason",
			data: strings.Replace(base,
				`"reason":"fixed object, scalar and malformed controls completed; object wakeup marker not observed in this fixture"`,
				`"reason":""`, 1),
			inconclusive: 1,
		},
		{
			name: "inconclusive verifier",
			data: strings.Replace(base,
				`"outcome":"assessed_no_finding"`,
				`"outcome":"inconclusive"`, 1),
			inconclusive: 1,
		},
		{
			name: "missing parameter binding",
			data: strings.Replace(base,
				`"parameter":"data"`,
				`"parameter":""`, 1),
			inconclusive: 1,
		},
		{
			name: "missing endpoint",
			data: strings.Replace(base,
				`"url":"http://127.0.0.1:8080/deser-secure.php"`,
				`"url":""`, 1),
			inconclusive: 1,
		},
		{
			name: "vulnerable workflow cannot claim secure negative",
			data: strings.Replace(base,
				`"workflow":"php-controlled-deserialization-secure"`,
				`"workflow":"php-controlled-deserialization-vulnerable"`, 1),
			inconclusive: 1,
		},
		{
			name: "generic workflow cannot claim R4 negative",
			data: strings.Replace(base,
				`"workflow":"php-controlled-deserialization-secure"`,
				`"workflow":"unrelated-workflow"`, 1),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := testReport(t, t.TempDir(), "r4.json", tc.data)

			r, err := BuildUnifiedReport([]string{p}, "")

			if tc.reject {
				if err == nil {
					t.Fatal("incomplete report incorrectly accepted")
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}

			negative := 0
			inconclusive := 0

			for _, e := range r.NegativeControls {
				if e.Category == "Controlled PHP deserialization" {
					negative++
					if e.Classification != "assessed_no_finding" ||
						e.Parameter != "data" ||
						e.SourceFile != "r4.json" ||
						e.EvidenceOrigin != "automated_vulnora_report" {
						t.Fatalf("invalid R4 negative: %+v", e)
					}
				}
			}

			for _, e := range r.Observations {
				if e.Category == "Controlled PHP deserialization" &&
					e.Classification == "inconclusive" {
					inconclusive++
				}
			}

			if negative != tc.negative ||
				inconclusive != tc.inconclusive {
				t.Fatalf(
					"negative=%d want=%d, inconclusive=%d want=%d; report=%+v",
					negative, tc.negative,
					inconclusive, tc.inconclusive, r.Summary,
				)
			}

			if len(r.Confirmed) != 0 {
				t.Fatalf("unexpected confirmed finding: %+v", r.Confirmed)
			}
		})
	}
}

func TestV09948R4ConfirmedFindingPreserved(t *testing.T) {
	p := testReport(t, t.TempDir(), "r4-positive.json", `{
        "target":"http://127.0.0.1:8080/",
        "status":"completed",
        "findings":[{
            "vulnerability_id":"php.unsafe_object_deserialization",
            "name":"Controlled PHP object instantiation during deserialization",
            "status":"confirmed",
            "severity":"medium",
            "url":"http://127.0.0.1:8080/deser-vulnerable.php",
            "evidence":"Fixed harmless lab object wakeup marker",
            "limitations":"No gadget-chain execution established"
        }],
        "parameter_assessments":[{
            "workflow":"php-controlled-deserialization-vulnerable",
            "url":"http://127.0.0.1:8080/deser-vulnerable.php",
            "parameter":"data",
            "outcome":"confirmed",
            "reason":"fixed harmless object wakeup marker observed"
        }]
    }`)

	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(r.Confirmed) != 1 ||
		r.Confirmed[0].VulnerabilityID != "php.unsafe_object_deserialization" ||
		r.Confirmed[0].Classification != "confirmed" ||
		r.Confirmed[0].SourceFile != "r4-positive.json" ||
		len(r.NegativeControls) != 0 {
		t.Fatalf("R4 finding incorrectly reconciled: %+v", r.Summary)
	}
}

func TestV09948R4LegacyReportRemainsInconclusive(t *testing.T) {
	p := testReport(
		t,
		t.TempDir(),
		"deser-secure-v086.json",
		`{"target":"http://127.0.0.1:8080/","status":"completed","findings":[]}`,
	)

	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(r.NegativeControls) != 0 ||
		len(r.Observations) != 1 ||
		r.Observations[0].Classification != "inconclusive" {
		t.Fatalf("legacy R4 evidence incorrectly promoted: %+v", r.Summary)
	}
}
