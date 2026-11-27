package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV070FormControlsRedacted(t *testing.T) {
	body := `<form action="/search.php" method="POST" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="DO_NOT_EXPORT_SECRET"><input name="q" type="text" required value="PRIVATE_SEARCH"><input type="submit" name="Submit" value="Go"><input type="file" name="file" disabled><textarea name="message">PRIVATE_MESSAGE</textarea></form>`
	forms := extractForms("http://127.0.0.1/", body)
	if len(forms) != 1 || forms[0].Enctype != "multipart/form-data" || len(forms[0].Controls) != 5 {
		t.Fatalf("unexpected forms: %+v", forms)
	}
	b, e := json.Marshal(forms)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{"DO_NOT_EXPORT_SECRET", "PRIVATE_SEARCH", "PRIVATE_MESSAGE"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("leaked %q", secret)
		}
	}
	roles := map[string]string{}
	for _, c := range forms[0].Controls {
		roles[c.Name] = c.Role
	}
	if roles["csrf_token"] != "support_field" || roles["Submit"] != "submit_control" || roles["q"] != "testable_input" || roles["file"] != "sensitive_input" {
		t.Fatal(roles)
	}
}

func TestV072DistinctFormIdentitiesWithoutValues(t *testing.T) {
	html := `<form action="/submit" method="get"><input name="search" value="SECRET_ONE"></form><form action="/submit" method="get"><input name="search" value="SECRET_TWO"></form>`
	forms := extractForms("http://127.0.0.1:8080/start", html)
	if len(forms) != 2 || forms[0].ID == "" || forms[0].ID == forms[1].ID {
		t.Fatalf("form identities not distinct: %+v", forms)
	}
	if strings.Contains(forms[0].ID+forms[1].ID, "SECRET") {
		t.Fatal("form identity leaked input values")
	}
}
