package scanner

import "testing"

func TestV041DiscoveryMatchingIsCaseInsensitivePathAndExactParameter(t *testing.T) {
	f := DiscoveryFilter{PathSuffix: "dynamic-parameters.php", Parameter: "search"}
	endpoints := map[string]map[string]bool{
		"http://127.0.0.1/DYNAMIC-PARAMETERS.PHP?search=x": {"search": true, "other": true},
		"http://127.0.0.1/different.php?search=x":          {"search": true},
	}
	matches := discoveryMatches(f, endpoints, []Form{{Action: "http://127.0.0.1/submit.php", Method: "POST", Fields: []string{"search"}}})
	if len(matches) != 1 {
		t.Fatalf("wanted exactly one discovered match, got %v", matches)
	}
	if discoveryCandidateMatches(f, "http://127.0.0.1/dynamic-parameters.php", "Search") {
		t.Fatal("parameter names must match exactly")
	}
	if discoveryCandidateMatches(f, "http://127.0.0.1/submit.php", "search") {
		t.Fatal("wrong endpoint")
	}
}

func TestV041DiscoveredGetFormsOnly(t *testing.T) {
	f := DiscoveryFilter{Parameter: "search", PathSuffix: "search.php"}
	matches := discoveryMatches(f, nil, []Form{
		{Action: "http://127.0.0.1/search.php", Method: "POST", Fields: []string{"search"}},
		{Action: "http://127.0.0.1/search.php", Method: "GET", Fields: []string{"search"}},
	})
	if len(matches) != 1 {
		t.Fatalf("expected only GET form match, got %v", matches)
	}
}
