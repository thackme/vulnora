package main

import "testing"

func TestPatch19R3UploadWorkflowMappings(t *testing.T) {
    expected := map[string]string{
        "r3-mutillidae-upload-bounded":           "R3",
        "approved-upload-public-retrieval":       "R3",
        "approved-upload-public-retrieval-secure": "R3",
    }

    for id, want := range expected {
        got, ok := liveWorkflowAreas[id]
        if !ok || got != want {
            t.Errorf("workflow %q: got %q, want %q", id, got, want)
        }
    }

    if _, ok := liveWorkflowAreas["untrusted-upload-workflow"]; ok {
        t.Fatal("unknown upload workflow must not be automatically mapped")
    }
}
