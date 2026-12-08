# Writing Vulnora workflows

A workflow is a YAML (or JSON) file that tells Vulnora how to check for one weakness. You compose **operators**, small built-in Go functions, into steps. Adding a file adds a check. You don't need to change any code.

```
operators (Go, built in)  ──►  workflow file (YAML, yours)  ──►  finding in the report
```

## 1. Minimal example

```yaml
id: php-display-errors-on            # unique, lowercase
kind: vulnerability                  # vulnerability | observation | chain
name: PHP errors displayed to visitors
severity: low                        # info | low | medium | high | critical
cwe: CWE-209                         # optional, shown in the report
owasp: A02:2025 Security Misconfiguration
area: R9 Configuration exposure      # R1..R9 assessment area
tags: php, passive
references: https://www.php.net/manual/en/errorfunc.configuration.php
description: What the weakness is and why it matters.
remediation: How to fix it.
steps:
  - use: http.get                    # operator name
    path: ./                         # relative to the scan target
    save_as: page                    # name the result
  - use: response.body_regex
    input: page                      # read the saved response
    value: '(?i)<b>(warning|fatal error)</b>:.{1,300} on line <b>[0-9]+</b>'
    save_as: php_error
result:
  confirmed_when: php_error          # step name or expression (see 4)
  status: potential                  # potential | confirmed | observed
```

Check it, then run it against your lab:

```bash
vulnora workflow-validate my-workflows/php-display-errors.yaml
vulnora scan -u http://127.0.0.1:8080/ -scope path -workflows my-workflows -workflow-ids php-display-errors-on -output test.json
```

Once it works, copy the file into the installed `workflows/` folder so that every scan runs it.

## 2. Finding operators

```bash
vulnora operators                 # everything, with safety class
vulnora operators -class passive  # only matchers that read responses
vulnora operators -json           # machine-readable
```

Every operator has a **safety class**:

| Class | Meaning | Needs |
|---|---|---|
| `passive` | Reads a response that an earlier step already fetched | nothing |
| `build` | Prepares a URL, form or body for a later step | nothing |
| `request` | Sends an ordinary in-scope request (GET) | scope rules |
| `active` | Sends controlled test input or a state-changing request | `-active`, request budget, and lab approval where the operator says so |

Scope, request ceilings and authorization flags apply to every workflow. A workflow file can't turn them off.

## 3. Matchers (passive)

| Operator | Fields | True when |
|---|---|---|
| `response.status_is` | `status: 200` | status equals |
| `response.status_in` | `value: 200,301` | status in list |
| `response.body_contains` / `body_not_contains` | `value` | text present / absent (case-insensitive) |
| `response.body_contains_any` | `value: a \|\| b \|\| c` | any word present |
| `response.body_contains_all` | `value: a \|\| b` | every word present |
| `response.body_regex` | `value: '<regex>'` | body matches (RE2, at most 256 chars; quote it) |
| `response.header_exists` | `header` | header present |
| `response.header_contains` | `header`, `value` | header contains text |
| `response.header_regex` | `header`, `value: '<regex>'` | header matches |
| `response.cookie_httponly` / `cookie_secure` | `value: COOKIE_NAME` | flag set |

Body matchers only count 2xx and 3xx responses, so an error page doesn't produce a false match.

## 4. Conditions

`confirmed_when` can combine boolean matcher results:

```yaml
result:
  confirmed_when: served && !has_csp || served && !has_xfo
```

- `&&` means and, `||` means or, and `!` means not. `&&` binds tighter than `||`. Parentheses aren't supported.
- An expression can use at most 8 terms, and each clause needs at least one positive term.
- Expressions may only combine the generic matchers above. Specialised `verify.*` operators keep their single-name result, because they carry their own controls.

## 5. Choosing a status honestly

- `potential` means the matcher indicates the weakness but doesn't prove impact. This is the right status for most workflows.
- `confirmed` is for a workflow that demonstrates a bounded effect with a control, as the `verify.*` operators do. Reflection, timing or authentication-transition results can't confirm on their own, and validation rejects workflows that try.
- `observed` (with `kind: observation`) is a fact worth recording that isn't a weakness. An observation can't declare a CWE.

## 6. YAML rules for this parser

- Use two-space indentation, and no tabs.
- Only `steps:` and `result:` sections are allowed.
- Quote any value that contains `[ ] { }`, for example regexes. A quoted value is taken literally, so `\d` stays `\d`.
- Lists are comma-separated strings (`tags: php, headers`). Word lists use `||`.
- Unknown fields are rejected, so typos fail loudly.

## 7. Examples

See `examples/workflows/`:

- `missing-security-headers.yaml`: header matchers plus an `&& !` condition
- `php-display-errors.yaml`: regex matcher
- `exposed-composer-files.yaml`: one fixed GET plus status and word-list matchers

For new detection logic that the existing operators can't express, see [ADDING_OPERATORS.md](ADDING_OPERATORS.md).
