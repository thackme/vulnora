package main

import "testing"

func TestV09948R5SecureWorkflowEvidenceMapping(t *testing.T) {
	cases := []struct {
		id   string
		want string
	}{
		{"r5-dvwa-command-bounded", "R5"},
		{"php-controlled-command-secure", "R5"},
		{"php-controlled-command-unknown", ""},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			got := liveWorkflowAreas[tc.id]
			if got != tc.want {
				t.Fatalf(
					"workflow %q mapped to %q; want %q",
					tc.id, got, tc.want,
				)
			}
		})
	}
}
