# Vulnora v0.36: Controlled PHP command-injection lab

- Added `verify.command_injection_lab`, with exactly three fixed benign GET inputs and loopback-only fixture verification.
- Added vulnerable and secure PHP fixtures. Vulnerable fixture deliberately concatenates a bounded input into `shell_exec('echo ' . $input)`, while secure fixture never invokes a shell.
- Requires `-active`; automatic scanning of arbitrary command injection parameters is not supported.
- Redacts injected `input` values from confirmed finding URLs. Scanner request-history URLs may still include them; avoid enabling sensitive target testing.
- Proof covers interpretation of a fixed command separator and harmless echo marker, **not arbitrary command execution**.
- The PHP `shell_exec` function must be enabled; restricted PHP builds may return a non-confirmed result.
