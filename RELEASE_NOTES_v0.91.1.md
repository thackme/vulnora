# Vulnora v0.91.1: Session-verification compatibility fix

- Corrects a false session-verification failure when an authenticated protected page contains a password input (as in Mutillidae II). The previous generic `looksLikeLogin` heuristic rejected these pages even when the authenticated-only verification marker was present.
- Continues to require a 2xx authenticated response with the configured marker, an in-scope response at the original verification path, and a successful anonymous control without the marker. An anonymous response containing the marker still fails closed.
- Adds regression tests for authenticated pages with password inputs and anonymous marker false positives.
- No change to core YAML/JSON workflow architecture, operator registry, PHP advisory data or vulnerability verification logic.

## Verification
Repeat the existing `scan` command with `-session-cookie-env`, `-session-verify-url`, and `-session-verify-marker`. Configure a currently valid cookie before invoking the scanner. No credentials are included in reports or packages.
