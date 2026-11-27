# Vulnora v0.67: Portable Prerequisite Observation and Assessment Request Accounting

## Scope

This release incrementally improves the standard workflow engine without relaxing the explicitly approved, fixed first-class DVWA SQL workflow from v0.66.

### Changes

- New registered Go operation `verify.html_marker`. Takes a previously collected bounded, successful HTML GET response, matches one configured literal application marker, rejects probable login pages, and returns a boolean. It never sends an HTTP request, extracts secrets, or establishes a vulnerability. Workflow validation allows it only in observation workflows with previously available evidence.
- `http.form_get_url` accepts an optional configured submit-field name via `value`, defaulting to `Submit` for backward compatibility. The operation still requires exactly one same-path same-origin GET form, target parameter, and named submit control; ambiguity fails closed.
- The fixed first-class DVWA SQL workflow still requires `id` and its original `Submit` control. The authorized private-network DVWA sequence and SQL controls remain unchanged.
- Workflow scan stats now include `authentication_posts`, `prerequisite_posts`, and `sql_control_gets`, in addition to the existing aggregate `active_requests`. These three counters apply to the dedicated, recognized first-class DVWA workflow transport. They are not a full request taxonomy for every legacy workflow type.
- New read-only `examples/portable-prerequisite/marker-observation.json` and `lab/portable-prerequisite/index.php` fixture demonstrate a non-DVWA HTML prerequisite observation.

### Limitations

- No generic non-DVWA security-state-changing form operation. The `auth.dvwa_security_low` operation remains private-DVWA only.
- No arbitrary remote application authorization or free-form SQL payload execution.
- A marker observation is not authentication proof, SQL injection proof, or a vulnerability.
- The first-class DVWA SQL workflow remains a fixed, allowlisted sequence; future work will need to separate per-application prerequites and input bindings safely.

### Quick checks (Windows)

Start `php -S 127.0.0.1:8080 -t lab`, then:

```powershell
.\vulnora.exe plan -workflows examples/portable-prerequisite
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -auto-probes=false -workflows examples/portable-prerequisite -workflow-ids portable-html-prerequisite-observation -output prerequisite-v067.json
```

Expected for the bundled lab: one `observed` prerequisite, zero active vulnerability probes; other generic scanner rules may produce separate potential findings.

To check the new counters on the already-approved DVWA lab, use the unchanged v0.66 workflow/flags, with configured local credentials, `-authorize-lab`, and `-active`. Expected categories for the prior validated flow are one approved login POST, one approved security-setting POST and four SQL control GETs, but actual results require testing on your own DVWA VM.

## Development checks

- `go test ./...`: passed
- `go vet ./...`: passed
- Windows AMD64 cross-build: passed
- Local PHP smoke: one observation, zero errors
- Real DVWA v0.67 regression validation: pending user lab
