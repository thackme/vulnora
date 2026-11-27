# Vulnora v0.42: Mapped Input Categories and Honest Coverage

- Adds explicit discovery mapping metadata: `category`, `confidence`, `reason`.
- Categories supported: `reflection`, `file_path_input`, `identifier_input`; these are routing hints, **not proven vulnerabilities**.
- `plan -profile` displays category and confidence without sending requests.
- Coverage records `applicability_confidence` and `applicability_reason` separately from `outcome`.
- Mapped workflows require exact GET parameter, approved path suffix, loopback target and `-active`.
- Includes three harmless GET reflection workflows in `profiles/php-lab-mapped-get.json` and `lab/mapping/` fixture.
- `not_applicable` and `no_match` continue to be distinct; POST inputs remain unprobed.
- No production exploitability inference or automatic broad scanning.
