# Vulnora v0.99.25.1

Explicit dependency edges now produce structured correlation outcomes: related_observations, inconclusive or not_assessed. Evidence must match the reviewed operation, target, endpoint, form and parameter. Missing or inconsistent evidence does not establish a relationship. The evaluator does not issue requests, propagate payloads, change execution order or confirm vulnerabilities. General-purpose conditional execution and exploit chains are not introduced.

## Windows acceptance

Run `go test ./... -count=1`, `go vet ./...`, `go build -o vulnora.exe ./cmd/vulnora` and `go test ./internal/inputinventory -run TestReviewedWorkflow -v -count=1`.

The regression fixture validates a successful same-binding relationship, missing dependent evidence and mismatched target rejection. Windows test results are pending.
