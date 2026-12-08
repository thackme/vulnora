# Adding an operator

Add an operator when a check needs logic that you can't express by combining existing operators, for example a new way to compare two responses. After that, any workflow can use it.

## 1. Write the function

Operators live under `internal/operations/<group>/`. Every operator has the same signature:

```go
// response/matchers.go
func BodyRegex(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, err := get(s, v)              // the response saved by an earlier step (s.Input)
	if err != nil {
		return nil, err
	}
	re, err := CompilePattern(s.Value)
	if err != nil {
		return nil, err
	}
	return validContent(r) && re.MatchString(body(r)), nil
}
```

- `s` is the step from the workflow file, with fields such as `Input`, `Value`, `Header`, `Parameter` and `Status`.
- `v` holds the results of earlier steps, keyed by `save_as`.
- `fetch` is the only way to send a request. It already enforces scope, redirects and budgets. A passive operator must not call it.
- Return a `bool` for matchers, or a `contract.Response` or URL for request and build steps.

## 2. Register it

```go
// response/register.go
reg["response.body_regex"] = BodyRegex
```

Then add the name to the expected list in `internal/operations/registry_test.go`.

## 3. Give it a safety class and docs

Add an entry to `documented` in `internal/operations/catalog.go`:

```go
"response.body_regex": {Class: ClassPassive, Fields: "input, value (regex)", Returns: "bool", Summary: "Body matches a regular expression."},
```

| Class | Rule |
|---|---|
| `passive` | Never calls `fetch` |
| `build` | Never calls `fetch`; only prepares input for a later step |
| `request` | Ordinary GET through `fetch` |
| `active` | Sends test input or changes state. It must use fixed, non-destructive values, include a negative control, and run only under `-active` (plus a lab approval if it targets a fixture) |

## 4. Validate its fields

In `Definition.Validate` (`internal/workflow/workflow.go`), add a `case` that rejects a step with missing or unsafe fields, so a bad workflow fails at load time and not mid-scan.

If the operator's result may be combined in `confirmed_when` expressions, add it to `expressionMatcher` in `internal/workflow/metadata.go`. Only do this for simple boolean matchers.

## 5. Test it

Add a unit test next to the operator, and a workflow-level test that loads a small YAML file using it. Run:

```bash
go test ./... -count=1
vulnora operators | grep your.operator
```
