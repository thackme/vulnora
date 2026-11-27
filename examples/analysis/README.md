# Opt-in PHP-aware analysis workflow (v0.10)

Use `-workflows examples/analysis` to scan **only** the PHP information page signature example. It is deliberately not loaded in addition to `workflows` by default, because these are alternative workflow directories.

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -workflows examples/analysis -output analysis.json
```

The signature requires multiple phpinfo indicators, returns a **potential** finding only, and does not grant verified capabilities. The existing `/fi/` lab has no `phpinfo.php` and should not generate a phpinfo finding.

When running this optional workflow with the default legacy JSON rules, you may see two potential findings describing the same phpinfo page. This is a known deduplication limitation, **not** two independently verified exposures.
