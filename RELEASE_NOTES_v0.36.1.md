# Vulnora v0.36.1: Windows command-output compatibility patch

- Normalize CRLF/CR line endings and trim per-line whitespace for the fixed localhost command-injection proof.
- Preserve strict two-line verification (`VULNORA_CMD_BASE` then `VULNORA_CMD_EXEC_2026`); reject raw reflected command strings and extra output lines.
- Add Windows-style, Unix-style, reflection-negative and extra-line regression tests.
- No new vulnerability categories or arbitrary command execution payloads.

Validation: `go test ./...`, `go vet ./...`, Windows AMD64 build passed. The patch's Windows end-to-end behavior must be verified on the user's PHP localhost fixture.
