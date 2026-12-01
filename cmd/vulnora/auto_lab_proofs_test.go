package main

import "testing"

func TestAutomaticLabProofsExactAuthorizedFixtures(t *testing.T) {
	base := automaticLabProofOptions{Target: "http://127.0.0.1:18138/", Scope: "path", Output: "lab.json", Active: true, Authorized: true, MaxRequests: 120, MaxActive: 60}
	r6, r7 := selectAutomaticLabProofs(base)
	if r6 || r7 {
		t.Fatalf("R6 must be discovered by workflow engine, not CLI: %v,%v", r6, r7)
	}
	base.Target = "http://127.0.0.1:8080/"
	r6, r7 = selectAutomaticLabProofs(base)
	if r6 || !r7 {
		t.Fatalf("R6 8080 must remain workflow-only and R7 8080 must select the approved bounded proof: %v,%v", r6, r7)
	}
	base.Target = "http://127.0.0.1:18141/"
	r6, r7 = selectAutomaticLabProofs(base)
	if r6 || !r7 {
		t.Fatalf("R7 fixture selection: %v,%v", r6, r7)
	}
}

func TestAutomaticLabProofsFailClosed(t *testing.T) {
	base := automaticLabProofOptions{Target: "http://127.0.0.1:18138/", Scope: "path", Output: "lab.json", Active: true, Authorized: true, MaxRequests: 120, MaxActive: 60}
	cases := []struct {
		name   string
		modify func(*automaticLabProofOptions)
	}{
		{"real application", func(o *automaticLabProofOptions) { o.Target = "https://example.org/app/" }},
		{"DVWA stays on standard SQL workflows", func(o *automaticLabProofOptions) { o.Target = "http://192.168.28.130/dvwa/" }},
		{"invalid port", func(o *automaticLabProofOptions) { o.Target = "http://127.0.0.1:0/" }},
		{"target query", func(o *automaticLabProofOptions) { o.Target += "?file=default" }},
		{"wrong scope", func(o *automaticLabProofOptions) { o.Scope = "host" }},
		{"missing output", func(o *automaticLabProofOptions) { o.Output = "" }},
		{"no active consent", func(o *automaticLabProofOptions) { o.Active = false }},
		{"no lab consent", func(o *automaticLabProofOptions) { o.Authorized = false }},
		{"low request budget", func(o *automaticLabProofOptions) { o.MaxRequests = 14 }},
		{"low active budget", func(o *automaticLabProofOptions) { o.MaxActive = 14 }},
		{"cookie", func(o *automaticLabProofOptions) { o.Cookie = "session=secret" }},
		{"session environment", func(o *automaticLabProofOptions) { o.SessionCookieEnv = "SESSION" }},
		{"auth contexts", func(o *automaticLabProofOptions) { o.AuthContexts = "auth.json" }},
		{"session verification", func(o *automaticLabProofOptions) { o.SessionVerifyURL = "http://127.0.0.1:18138/private" }},
		{"mutillidae credentials", func(o *automaticLabProofOptions) { o.MutillidaeUserEnv = "USER" }},
		{"profile", func(o *automaticLabProofOptions) { o.Profile = "profile.json" }},
		{"filtered catalog", func(o *automaticLabProofOptions) { o.WorkflowIDs = "generic-sql-get" }},
		{"native R2 active", func(o *automaticLabProofOptions) { o.R2Native = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := base
			tc.modify(&o)
			r6, r7 := selectAutomaticLabProofs(o)
			if r6 || r7 {
				t.Fatalf("unexpected selection %v,%v", r6, r7)
			}
		})
	}
}

func TestExplicitLabModesRemainExplicit(t *testing.T) {
	for _, tc := range []struct{ r6, r7 bool }{{true, false}, {false, true}} {
		r6, r7 := selectAutomaticLabProofs(automaticLabProofOptions{RequestedR6: tc.r6, RequestedR7: tc.r7})
		if r6 != tc.r6 || r7 != tc.r7 {
			t.Fatalf("changed explicit selection %v,%v", r6, r7)
		}
	}
}
