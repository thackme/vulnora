package scanner

import "testing"

func TestR2CGIBudgetAvailable(t *testing.T) {
	tests := []struct {
		name                                           string
		totalUsed, activeUsed, totalLimit, activeLimit int
		want                                           bool
	}{
		{"one request available", 5, 0, 10, 1, true},
		{"active budget exhausted", 5, 1, 10, 1, false},
		{"shared reservation exhausted", 5, 0, 10, 0, false},
		{"total budget exhausted", 10, 0, 10, 20, false},
		{"zero total ceiling forbids", 0, 0, 0, 20, false},
		{"both ceilings available", 5, 2, 10, 3, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := r2CGIBudgetAvailable(tc.totalUsed, tc.activeUsed, tc.totalLimit, tc.activeLimit)
			if got != tc.want {
				t.Fatalf("got %t want %t", got, tc.want)
			}
		})
	}
}
