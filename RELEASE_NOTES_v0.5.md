# Vulnora v0.5 release notes

- Added explicit, controlled PHP file inclusion canary testing (`-fi-canary`, `-fi-marker` alongside `-active`).
- Added GET form parameter probing without submitting POST forms.
- Added exclusions for sensitive GET actions, including login, logout, setup, security settings, and CSRF changes.
- Added `file_inclusion_requests` under scan statistics.
- Shared 20-request budget for active reflection and file inclusion checks.
- Added local PHP test fixture and Go regression tests.
- All previously implemented crawl, scope, authentication-cookie, phpinfo and JSON functionality retained.

Note: These are controlled diagnostic checks, not arbitrary file disclosure or remote code execution exploits.
