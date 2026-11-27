# Vulnora v0.73.1: source page query validation fix

- Fix request-templates failing with `invalid form source page` for discovered pages containing legitimate query parameters (for example, `/dynamic-parameters.php?search=hello`).
- Form source pages may contain query strings while request endpoints retain strict query-free validation.
- Existing form-ID, origin, fragment, approval, and read-only runtime validation safeguards remain in place.
- Added regression test for query-bearing form pages and fragment rejection.
- No active vulnerability probes or form submissions added.

## Reuse existing reports
After replacing the executable, you can reuse the fresh `inventory-v073.json` and `plan-v073.json` produced by v0.73. Regenerate `templates-v073.json`, then run `request-prepare` and `request-runtime-check`.
