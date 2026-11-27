package workflow

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestV012FormEncodingAndObservation(t *testing.T) {
	d := Definition{ID: "form", Kind: "observation", Name: "Form test", Steps: []Step{
		{Use: "http.form_encode", Body: "message=SAFE+TEST&category=demo", SaveAs: "data"},
		{Use: "http.request", Method: "POST", Path: "./echo.php", Header: "Content-Type", Value: "application/x-www-form-urlencoded", BodyInput: "data", SaveAs: "sent"},
		{Use: "response.body_contains", Input: "sent", Value: "SAFE TEST", SaveAs: "ok"},
	}, Result: Result{ConfirmedWhen: "ok", Status: "potential"}}
	var received contract.Request
	ctx := contract.WithRequestFetch(context.Background(), func(_ context.Context, r contract.Request) (contract.Response, error) {
		received = r
		return contract.Response{URL: "http://127.0.0.1/echo.php", Method: r.Method, Status: 200, Body: "SAFE TEST", Headers: http.Header{}}, nil
	})
	f, err := Execute(ctx, d, DefaultRegistry(), nil)
	if err != nil || f == nil || f.Kind != "observation" {
		t.Fatalf("finding=%+v err=%v", f, err)
	}
	if received.Body != "category=demo&message=SAFE+TEST" || received.Method != "POST" {
		t.Fatalf("unexpected request: %+v", received)
	}
	if f.Status != "observed" || len(f.Provides) != 0 {
		t.Fatalf("observation must never provide capability: %+v", f)
	}
}
func TestV012UnsafeObservationRejected(t *testing.T) {
	d := Definition{ID: "bad", Kind: "observation", Name: "Bad", Provides: "controlled_file_read", Steps: []Step{{Use: "http.get", Path: "./", SaveAs: "resp"}, {Use: "response.body_contains", Input: "resp", Value: "ok", SaveAs: "ok"}}, Result: Result{ConfirmedWhen: "ok", Status: "potential"}}
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("observation incorrectly grants capability")
	}
	d.Provides = ""
	d.Result.Status = "confirmed"
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("observation incorrectly confirmed")
	}
}
func TestV012AuthTransition(t *testing.T) {
	r := DefaultRegistry()["response.auth_transition"]
	step := Step{Use: "response.auth_transition", Input: "current", Baseline: "previous"}
	values := map[string]any{"previous": Response{Status: 401}, "current": Response{Status: 200}}
	yes, err := r(step, values, nil, context.Background())
	if err != nil || yes != true {
		t.Fatalf("transition=%v err=%v", yes, err)
	}
	values["previous"] = Response{Status: 200}
	no, err := r(step, values, nil, context.Background())
	if err != nil || no != false {
		t.Fatalf("unexpected transition=%v err=%v", no, err)
	}
}
func TestV012FormEncodingRejectsMalformed(t *testing.T) {
	op := DefaultRegistry()["http.form_encode"]
	_, err := op(Step{Body: "%GG=bad"}, nil, nil, context.Background())
	if err == nil {
		t.Fatal("expected invalid form error")
	}
}
