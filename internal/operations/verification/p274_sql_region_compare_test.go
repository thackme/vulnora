package verification

import (
	"testing"
)

func TestP274RegionComparison(t *testing.T) {
	rule := SQLRegionRule{
		Tag:              "pre",
		ReflectionPrefix: `ID:\s*.*?<br\s*/?>`,
	}

	sample := func(body string) SQLRegionSample {
		return SQLRegionSample{Status: 200, Body: body}
	}

	makePage := func(id, result string) SQLRegionSample {
		return sample(
			`<html><pre>ID: ` + id +
				`<br/>` + result + `</pre></html>`,
		)
	}

	emptyResult := sample(`<html><div>No rows</div></html>`)

	baseline := makePage("1", "First name: admin Last name: admin")
	truth := makePage(
		"1' AND '1'='1",
		"First name: admin Last name: admin",
	)

	cases := []struct {
		name       string
		base       SQLRegionSample
		baseAgain  SQLRegionSample
		truth      SQLRegionSample
		truthAgain SQLRegionSample
		falseOne   SQLRegionSample
		falseTwo   SQLRegionSample
		outcome    string
	}{
		{
			name: "dvwa-like-positive",
			base: baseline, baseAgain: baseline,
			truth: truth, truthAgain: truth,
			falseOne: emptyResult, falseTwo: emptyResult,
			outcome: "observed",
		},
		{
			name: "secure-equivalent",
			base: baseline, baseAgain: baseline,
			truth:      makePage("1' AND '1'='1", "SAME"),
			truthAgain: makePage("1' AND '1'='1", "SAME"),
			falseOne:   makePage("1' AND '1'='2", "SAME"),
			falseTwo:   makePage("1' AND '1'='2", "SAME"),
			outcome:    "not_observed",
		},
		{
			name: "reflection-only",
			base: baseline, baseAgain: baseline,
			truth:      makePage("1' AND '1'='1", "A"),
			truthAgain: makePage("1' AND '1'='1", "A"),
			falseOne:   makePage("1' AND '1'='2", "B"),
			falseTwo:   makePage("1' AND '1'='2", "B"),
			outcome:    "not_observed",
		},
		{
			name: "unstable-false",
			base: baseline, baseAgain: baseline,
			truth: truth, truthAgain: truth,
			falseOne: emptyResult,
			falseTwo: makePage("1' AND '1'='2", "Unexpected"),
			outcome:  "inconclusive",
		},
		{
			name: "missing-true-region",
			base: baseline, baseAgain: baseline,
			truth: emptyResult, truthAgain: emptyResult,
			falseOne: emptyResult, falseTwo: emptyResult,
			outcome: "inconclusive",
		},
		{
			name: "redirect-rejected",
			base: baseline, baseAgain: baseline,
			truth: truth,
			truthAgain: SQLRegionSample{
				Status:     302,
				Redirected: true,
				Body:       "redirect",
			},
			falseOne: emptyResult, falseTwo: emptyResult,
			outcome: "inconclusive",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := CompareSQLRegions(
				rule,
				tc.base, tc.baseAgain,
				tc.truth, tc.truthAgain,
				tc.falseOne, tc.falseTwo,
			)
			if result.Outcome != tc.outcome {
				t.Fatalf("got %+v; want %s", result, tc.outcome)
			}
			if result.DifferentialObserved != (tc.outcome == "observed") {
				t.Fatalf("incorrect observation: %+v", result)
			}
		})
	}
}

func TestP274RejectsUnsafeRegionConfig(t *testing.T) {
	for _, rule := range []SQLRegionRule{
		{Tag: ""},
		{Tag: "../../pre"},
		{Tag: "pre", ReflectionPrefix: `.*`},
		{Tag: "pre", ReflectionPrefix: `(`},
	} {
		_, err := extractSQLRegion(
			`<pre>ID: 1<br/>First name: admin</pre>`,
			rule,
		)
		if err == nil {
			t.Fatalf("unsafe rule accepted: %+v", rule)
		}
	}
}
