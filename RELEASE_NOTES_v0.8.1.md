# Vulnora v0.8.1: Operation Package Refactor

- Moved registered Go operations out of `internal/workflow/workflow.go` into categorized packages under `internal/operations/`.
- `httpops`: `http.get`, `http.parameter_replace`.
- `response`: `response.header_contains`, `response.body_contains`, `response.status_is`, `response.compare`.
- `php`: `php.error_detect`, `php.version_disclosed`.
- `verification`: `verify.canary`.
- `contract`: shared response, fetch, step and operation types.
- `operations.DefaultRegistry()` assembles the registry; `workflow.DefaultRegistry()` remains supported.
- YAML/JSON workflow operation names and CLI flags unchanged.
- No vulnerability coverage or chaining functionality added in this refactor.
