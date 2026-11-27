# v0.99.16 — Integration and regression gate

Source update for v0.99.15. Preserve existing reports and local configuration. The Windows integration script runs uncached Go tests, vet and build, then strictly consolidates 36 expected reports offline. It checks generator version, source and summary counts, and records SHA-256 hashes of inputs, outputs and executable. It refuses existing output names; use another prefix for repeat runs.

Run `./Validate-VulnoraRelease-v09916.ps1` from PowerShell. The local tests may use loopback fixtures; consolidation does not scan targets or refresh advisories. Review the generated HTML and print to PDF, check risk and provenance, and compare all nine investigation areas and six modules in CDAC_REQUIREMENTS_TRACEABILITY.md. Passing integration does not automatically approve v1.0.0. Missing source reports are fatal. Legacy observations and negative controls preserve their original scope.

Windows execution and mentor acceptance are pending. R2, R3, R7 and R8 limitations, R4 explicit controls, discovered advisory applicability, and PDF review are still tracked; do not interpret a successful script as evidence that these are resolved.
