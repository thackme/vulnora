package advisory

import "testing"

func TestV09926DiscoveredChronology(t *testing.T) {
    a := DiscoveredRecord{ID:"CVE-2025-99999", Summary:"Synthetic entry", Status:"Analyzed", Published:"2025-01-01T00:00:00.000", Modified:"2025-01-02T00:00:00.000"}
    if err := validateDiscovered(Database{Discovered:[]DiscoveredRecord{a}}); err != nil { t.Fatal(err) }
    for _, raw := range []string{"invalid", "2024-01-01T00:00:00Z"} {
        a.Modified = raw
        if err := validateDiscovered(Database{Discovered:[]DiscoveredRecord{a}}); err == nil { t.Fatalf("accepted %s", raw) }
    }
}
