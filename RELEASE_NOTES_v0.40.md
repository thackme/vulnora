# Vulnora v0.40: Integrated Assessment Profiles

## Highlights

- New `-profile profiles/NAME.json` in `plan` and `scan`.
- Bundled `php-lab-basic` and `php-lab-vulnerabilities` profile manifests, grouping multiple existing workflow modules.
- A profile explicitly names each allowed workflow ID and source directory; workflow selection fails closed for unknown IDs.
- The v0.40 profiles are strictly limited to the localhost/loopback lab (`127.0.0.1`, `localhost`, `[::1]`).
- Profiles containing active checks require the operator's explicit `-active` flag.
- Profile scans automatically suppress unrelated built-in automatic reflection probes.
- JSON report includes a `profile.coverage` array with per-check `observed`, `potential`, `confirmed`, `no_match`, `not_assessed`, or chain outcome as applicable.
- `no_match` **does not** prove absence of vulnerability; it says only that the configured check supplied no matching evidence.
- No new exploit payloads or verification operations. Prior checks are retained.

## Offline planning

```powershell
.\vulnora.exe plan -profile profiles/php-lab-basic.json
.\vulnora.exe plan -profile profiles/php-lab-vulnerabilities.json
```

## Run the basic profile (PHP dev server must be running)

```powershell
php -S 127.0.0.1:8080 -t lab
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -profile profiles/php-lab-basic.json -output profile-basic.json
```

## Run the vulnerability-verification profile

Requires PDO SQLite for the SQL fixture. Verify with `php -r "print_r(PDO::getAvailableDrivers());"`.

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -profile profiles/php-lab-vulnerabilities.json -output profile-vulns.json
```

`-profile` is mutually exclusive with `-workflows` and `-workflow-ids`. The `plan` command makes no network requests. Profile definitions are explicit and local, not automatically inferred from a website. Active GET requests implemented through existing `http.get` operations may not increment the legacy `active_requests` counter; consult `workflow_requests` and coverage for scope of activity.

## Verification

`go test ./...`, `go vet ./...`, Windows cross-compilation and localhost PHP basic-profile smoke test passed. The SQL fixture needs a PHP runtime with PDO SQLite; the container PHP lacks that driver. Windows validation remains outstanding.
