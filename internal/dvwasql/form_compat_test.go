package dvwasql

import "testing"

func TestApprovedIDFormMarkupVariations(t *testing.T) {
	for _, tt := range []struct {
		name, page string
		allowed    bool
	}{
		{"existing", `<form method="GET"><input name="id"></form>`, true},
		{"csrf_first", `<form action="#" method="get"><input type="hidden" name="user_token" value="x"><p><input type="text" value="1" name="id"></p></form>`, true},
		{"attributes_reversed", `<form id="sql" method='GET'><label>ID</label><input value="1" name='id' type="text"></form>`, true},
		{"post_only", `<form method="POST"><input name="id"></form>`, false},
		{"outside", `<input name="id"><form method="GET"><input name="other"></form>`, false},
		{"nested_other_form", `<form method="POST"><input name="id"></form><form method="GET"><input name="other"></form>`, false},
		{"no_form", `<input name="id">`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasApprovedIDForm(tt.page); got != tt.allowed {
				t.Fatalf("got %v want %v", got, tt.allowed)
			}
		})
	}
}
