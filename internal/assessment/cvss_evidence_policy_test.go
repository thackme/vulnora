package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM5P08CVSSPrivilegesFollowAnonymousProof(t *testing.T) {
	evidence := "HTTP 200 HTML response includes PHP Version and phpinfo-specific markers"
	anon := CVSSFindingContext{
		Name: "Exposed PHP configuration page", Status: "confirmed",
		Endpoint: "http://127.0.0.1:8080/phpinfo.php",
		Evidence: evidence + "; Anonymous GET returned HTTP 200 HTML",
	}
	score, reason := FindingCVSSDecision(anon, nil)
	if score == nil || reason != "" || score.Score != 5.3 || !strings.Contains(score.Vector, "/PR:N/") ||
		!strings.Contains(score.Assumptions, "anonymous HTTP GET explicitly verified") {
		t.Fatalf("anonymous phpinfo scenario should be PR:N, score=5.3; got %+v reason=%q", score, reason)
	}
	configured := CVSSFindingContext{
		Name: anon.Name, Status: anon.Status, Endpoint: anon.Endpoint, Evidence: evidence,
		AuthStatus: "authenticated_verified_with_cookie",
	}
	score, reason = FindingCVSSDecision(configured, nil)
	if score == nil || reason != "" || score.Score != 4.3 || !strings.Contains(score.Vector, "/PR:L/") ||
		!strings.Contains(score.Assumptions, "hypothetical low-privilege") {
		t.Fatalf("configured scan requires explicit assumed PR:L, got %+v reason=%q", score, reason)
	}
	configured.AuthStatus = "not-configured"
	score, _ = FindingCVSSDecision(configured, nil)
	if score == nil || score.Score != 5.3 || !strings.Contains(score.Assumptions, "no authentication configured") {
		t.Fatalf("unauthenticated scan should not use hardcoded PR:L: %+v", score)
	}
	legacy := &CVSSRating{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", Score: 4.3, Source: "scanner:conditional-evidence-profile", RatingType: "conditional_scenario_not_verified_impact"}
	score, _ = FindingCVSSDecision(anon, legacy)
	if score == nil || score.Score != 5.3 {
		t.Fatalf("stale scanner-generated PR:L must be recalculated: %+v", score)
	}
}

func TestM5P08ConditionalProfilesRequireVerifiedOwnedLabEffects(t *testing.T) {
	cases := []struct {
		label string
		c CVSSFindingContext
		impact string
	}{
		{"R1-file", CVSSFindingContext{
			Name:"Controlled local file inclusion canary observed", Status:"confirmed",
			RuleID:"fi-canary", Endpoint:"http://127.0.0.1:8080/r1-fi-positive.php?page=default",
			Evidence:"Controlled canary matched for GET parameter \"page\"; marker absent from baseline",
			AuthStatus:"not-configured",
		}, "HYPOTHETICAL sensitive-file impact"},
		{"R7-routed-file", CVSSFindingContext{
			Name:"Controlled local file inclusion canary observed", Status:"confirmed",
			RuleID:"fi-canary", Endpoint:"http://127.0.0.1:8080/traversal-vulnerable.php?file=default",
			Evidence:"Controlled canary matched for GET parameter \"file\"; marker absent from baseline",
			AuthStatus:"not-configured",
		}, "HYPOTHETICAL sensitive-file impact"},
		{"R5-command", CVSSFindingContext{
			Name:"Bounded command interpretation in owned loopback PHP fixture", Status:"confirmed",
			RuleID:"php-controlled-command-vulnerable", Endpoint:"http://127.0.0.1:8080/command-vulnerable.php?input=REDACTED",
			Evidence:"Workflow matched: verified",
			VerifiedEffect:"Owned localhost fixture demonstrated bounded command separator interpretation",
			AuthStatus:"not-configured",
		}, "HYPOTHETICAL unauthorized integrity change"},
		{"R4-deserialization", CVSSFindingContext{
			Name:"Controlled PHP object instantiation during deserialization", Status:"confirmed",
			RuleID:"php-controlled-deserialization-vulnerable", Endpoint:"http://127.0.0.1:8080/deser-vulnerable.php?data=REDACTED",
			Evidence:"Workflow matched: verified",
			VerifiedEffect:"Owned localhost fixture demonstrated bounded PHP object __wakeup execution",
			AuthStatus:"not-configured",
		}, "HYPOTHETICAL unauthorized state change"},
		{"R8-authz", CVSSFindingContext{
			Name:"Controlled cross-account authorization violation in owned PHP fixture", Status:"confirmed",
			RuleID:"r8-controlled-authorization", Endpoint:"http://127.0.0.1:8080/r8-authorization-vulnerable.php",
			Evidence:"isolated Alice session read Bob dummy marker only on positive fixture; patched counterpart denied access; no real account tested",
			VerifiedEffect:"Alice lab session read Bob synthetic document while matched patched fixture denied the access",
			AuthStatus:"not-configured",
		}, "private real-world object sensitivity"},
	}
	for _, tc := range cases {
		t.Run(tc.label,func(t *testing.T) {
			r, why := FindingCVSSDecision(tc.c, nil)
			if r == nil || why != "" || r.Score <= 0 || r.RatingType != "conditional_scenario_not_verified_impact" ||
				!strings.Contains(r.Assumptions, tc.impact) {
				t.Fatalf("positive fixture must have explicit hypothetical assumptions, got %+v reason=%q", r, why)
			}
			if computed, ok := scoreCVSS31(r.Vector); !ok || computed != r.Score {
				t.Fatalf("invalid CVSS base vector %+v", r)
			}
			if tc.label == "R8-authz" && !strings.Contains(r.Vector, "/PR:L/") {
				t.Fatalf("R8 owned session requires low privileges, got %s", r.Vector)
			}
			if tc.label != "R8-authz" {
				other := tc.c
				other.Endpoint = strings.Replace(other.Endpoint, "127.0.0.1", "example.com", 1)
				if x, _ := FindingCVSSDecision(other,nil); x != nil {
					t.Fatalf("non-loopback target must not inherit lab scenario: %+v", x)
				}
			}
			noProof := tc.c
			noProof.Status="potential"
			if x, why := FindingCVSSDecision(noProof, nil); x != nil || why=="" {
				t.Fatalf("potential finding cannot be scored without positive effect: %+v %q", x,why)
			}
		})
	}
}

func TestM5P08NonScoringRationaleSurvivesJSONMarkdownHTML(t *testing.T) {
	input := filepath.Join(t.TempDir(), "scan.json")
	data := `{"target":"http://127.0.0.1:8080/","status":"completed","auth_status":"not-configured","findings":[{"rule_id":"phpinfo-verified","name":"Exposed PHP configuration page","status":"confirmed","severity":"medium","url":"http://127.0.0.1:8080/phpinfo.php","evidence":"HTTP 200 HTML response includes PHP Version and phpinfo-specific markers; Anonymous GET returned HTTP 200 HTML"},{"rule_id":"reflection","name":"Reflected input (XSS requires further verification)","status":"potential","severity":"info","url":"http://127.0.0.1:8080/dynamic-parameters.php","evidence":"Benign marker reflected; HTML metacharacters appear escaped"}]}`
	if err:=os.WriteFile(input,[]byte(data),0600);err!=nil {t.Fatal(err)}
	r,err:=BuildUnifiedReport([]string{input},"")
	if err!=nil {t.Fatal(err)}
	if len(r.Confirmed)!=1 || len(r.Potential)!=1 {t.Fatalf("unexpected findings %d/%d",len(r.Confirmed),len(r.Potential))}
	if r.Confirmed[0].CVSS==nil || r.Confirmed[0].CVSS.Score!=5.3 {t.Fatalf("phpinfo score not recalculated: %+v",r.Confirmed[0].CVSS)}
	if r.Potential[0].CVSS!=nil || !strings.Contains(r.Potential[0].CVSSNotScoredReason, "escaped reflection") {
		t.Fatalf("unscored reason absent from report: %+v",r.Potential[0])
	}
	if len(r.Matrix())!=2 || !strings.Contains(r.Matrix()[1].CVSSNotScoredReason, "escaped reflection") {t.Fatal("matrix did not preserve non-scoring reason")}
	if !strings.Contains(r.Markdown(),"Not scored — Only escaped reflection") {t.Fatal("Markdown missing contextual non-scoring reason")}
	output:=filepath.Join(t.TempDir(),"report.html")
	if err:=WriteHTML(output,r);err!=nil {t.Fatal(err)}
	html,err:=os.ReadFile(output);if err!=nil {t.Fatal(err)}
	if !strings.Contains(string(html),"CVSS not scored:") || !strings.Contains(string(html),"Only escaped reflection") {
		t.Fatal("HTML missing contextual non-scoring reason")
	}
}

func TestM5P08DoNotAssignUnsupportedImpactOrTrustUnknownScore(t *testing.T) {
	unsupported := []CVSSFindingContext{
		{Name:"Reflected input (XSS requires further verification)",Status:"potential",Evidence:"HTML metacharacters appear escaped"},
		{Name:"Repeatable SQL boolean differential on GET parameter",Status:"confirmed",Evidence:"repeatable boolean differential observed"},
		{Name:"Controlled PHP object instantiation during deserialization",Status:"confirmed",RuleID:"php-controlled-deserialization-vulnerable",Endpoint:"http://127.0.0.1:8080/deser-vulnerable.php",Evidence:"Workflow matched: verified"},
		{Name:"Controlled local file inclusion canary observed",Status:"confirmed",RuleID:"fi-canary",Endpoint:"http://127.0.0.1:8080/r1-fi-positive.php",Evidence:"Controlled canary matched"},
		{Name:"Random confirmed issue",Status:"confirmed",Evidence:"something happened"},
	}
	for _, c:=range unsupported{
		s,reason:=FindingCVSSDecision(c,nil)
		if s!=nil || reason=="" {t.Fatalf("unsupported score incorrectly produced %+v with reason %q",s,reason)}
	}
}
