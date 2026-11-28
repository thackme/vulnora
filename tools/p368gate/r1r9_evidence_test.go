package main

import "testing"

func recordedScan(target string, assessments []assessment, findings []recordedFinding) extendedScan {
	return extendedScan{Target: target, Status: "completed", Assessments: assessments, Findings: findings}
}

func checkExtended(t *testing.T, s extendedScan) []evidence {
	t.Helper()
	path := fixture(t, s)
	r := report{Sources: map[string]string{}}
	if err := ingest(&r, path, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	return r.Evidence
}

func TestExtendedR1R4R8R9EvidenceDoesNotPromoteFindings(t *testing.T) {
	target := "http://127.0.0.1:8080/"
	a := []assessment{
		{Workflow: "fi-canary", Outcome: "confirmed", URL: target + "fi.php?page=1"},
		{Workflow: "fi-canary", Outcome: "not_observed", URL: target + "fi-secure.php?page=1"},
		{Workflow: "php-controlled-deserialization-vulnerable", Outcome: "confirmed", URL: target + "deser.php"},
		{Workflow: "r8-controlled-authorization", Outcome: "bounded_cross_owner_access_verified", URL: target + "r8.php"},
		{Workflow: "phpinfo-workflow", Outcome: "public_exposure_confirmed", URL: target + "phpinfo.php"},
		{Workflow: "phpinfo-workflow", Outcome: "not_observed", URL: target + "protected/phpinfo.php"},
		{Workflow: "automatic-reflection-triage", Outcome: "observed", URL: target + "index.php"},
	}
	f := []recordedFinding{
		{RuleID: "fi-canary", Status: "confirmed", URL: target + "fi.php"},
		{RuleID: "php-controlled-deserialization-vulnerable", Status: "confirmed", URL: target + "deser.php"},
		{RuleID: "r8-controlled-authorization", Status: "confirmed", URL: target + "r8.php"},
		{RuleID: "phpinfo-verified", DetectedBy: []string{"phpinfo-workflow"}, Status: "confirmed", URL: target + "phpinfo.php"},
	}
	ev := checkExtended(t, recordedScan(target, a, f))
	areas := map[string]int{}
	for _, e := range ev {
		areas[e.Area]++
		if e.Workflow == "automatic-reflection-triage" {
			t.Fatal("reflection incorrectly counted as R9")
		}
	}
	for _, id := range []string{"R1", "R4", "R8", "R9"} {
		if areas[id] == 0 {
			t.Fatalf("missing %s: %+v", id, ev)
		}
	}
}

func TestExtendedEvidenceRejectsUnpairedPositiveAndVersionOnly(t *testing.T) {
	target := "http://127.0.0.1:8080/"
	s := recordedScan(target, []assessment{
		{Workflow: "phpinfo-workflow", Outcome: "public_exposure_confirmed", URL: target + "phpinfo.php"},
		{Workflow: "r8-controlled-authorization", Outcome: "bounded_cross_owner_access_verified", URL: target + "r8.php"},
		{Workflow: "php-controlled-deserialization-vulnerable", Outcome: "confirmed", URL: target + "deser.php"},
	}, []recordedFinding{{RuleID: "php2shell-memory-advisory", Status: "observed", URL: target}})
	ev := checkExtended(t, s)
	if len(ev) != 0 {
		t.Fatalf("unpaired evidence promoted: %+v", ev)
	}
}

func TestExtendedNativeProofExactControls(t *testing.T) {
	r6 := recordedScan("http://127.0.0.1:18138/", nil, nil)
	r6.R6SQLLab = &recordedR6Lab{Status: "confirmed_bounded_sql_query_effect", Scope: "owned_loopback_sqlite_fixture", Exploitability: "bounded_effect_verified", SourceAttested: true, InvalidInputBlocked: true, Requests: 15, RepeatCount: 2, VulnerableBehavior: "baseline_and_true_row_false_no_row_repeated", SecureBehavior: "baseline_row_true_and_false_no_row_repeated"}
	ev := checkExtended(t, r6)
	if len(ev) != 1 || ev[0].Area != "R6" {
		t.Fatalf("native r6 proof not recognized: %+v", ev)
	}
	r6.R6SQLLab.SourceAttested = false
	if err := rejectEmptyNative(t, r6); err == nil {
		t.Fatal("unattested R6 passed evidence gate")
	}
	r7 := recordedScan("http://127.0.0.1:18141/", nil, nil)
	r7.R7TraversalLab = &recordedR7Lab{Status: "confirmed_bounded_directory_escape", Scope: "owned_loopback_php_directory_escape_fixture", Exploitability: "bounded_effect_verified", SourceAttested: true, InsideRootDistinct: true, OutsideRootReadVerified: true, SecureControlBlocked: true, MissingControlBlocked: true, RepeatCount: 2, Requests: 15}
	if ev = checkExtended(t, r7); len(ev) != 1 || ev[0].Area != "R7" {
		t.Fatalf("native r7 proof not recognized: %+v", ev)
	}
	r7.R7TraversalLab.SecureControlBlocked = false
	if err := rejectEmptyNative(t, r7); err == nil {
		t.Fatal("incomplete R7 passed evidence gate")
	}
}

func TestExtendedNegativePHPinfoNotPubliclyConfirmed(t *testing.T) {
	target := "http://127.0.0.1:8080/"
	ev := checkExtended(t, recordedScan(target, []assessment{{Workflow: "phpinfo-workflow", Outcome: "not_observed", URL: target + "phpinfo.php"}}, nil))
	if len(ev) != 1 || ev[0].Category != "anonymous_phpinfo_not_observed" {
		t.Fatalf("negative control missing: %+v", ev)
	}
}

func rejectEmptyNative(t *testing.T, s extendedScan) error {
	t.Helper()
	r := report{Sources: map[string]string{}}
	return ingest(&r, fixture(t, s), map[string]bool{})
}
