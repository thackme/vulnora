package scanner

import "testing"

func TestV09911RuntimeReviews(t *testing.T) {
	settings := []RuntimeSetting{{Name:"memory_limit",Status:"observed"},{Name:"file_uploads",Status:"observed"},{Name:"post_max_size",Status:"inconclusive"}}
	got := runtimeReviews(settings)
	want := []string{"observed","inconclusive","not_assessed","not_assessed"}
	if len(got)!=len(want) {t.Fatalf("reviews: %+v",got)}
	for i,r := range got {if r.Status!=want[i] || r.Limitations=="" || r.Remediation=="" {t.Errorf("review %d: %+v",i,r)}}
}
