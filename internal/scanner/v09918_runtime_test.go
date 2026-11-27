package scanner

import (
 "strings"
 "testing"
)

func TestV09918UploadProgressPolicy(t *testing.T) {
 settings := []RuntimeSetting{{Name:"session.upload_progress.enabled",Status:"observed",LocalValue:"on"},{Name:"session.upload_progress.cleanup",Status:"observed",LocalValue:"off"}}
 got := runtimeReviews(settings)[2]
 if got.Status!="observed" || !strings.Contains(got.Evidence,"cleanup is disabled") { t.Fatalf("review: %+v",got) }
 settings[1].Status="inconclusive"
 got=runtimeReviews(settings)[2]
 if got.Status!="inconclusive" || strings.Contains(got.Evidence,"cleanup is disabled") { t.Fatalf("ambiguous review: %+v",got) }
}
