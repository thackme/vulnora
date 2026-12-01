# Security and responsible testing

Vulnora must only be used on systems the operator owns or is authorized to assess.

The `lab/` applications deliberately include vulnerable PHP endpoints and are **not production software**. Launch them only on loopback or an isolated authorized network.

Do not commit secrets, real credentials, session cookies, sensitive response bodies, customer results or runtime evidence. Reports should preserve the tool's sanitized evidence rules. Active uploads, authorization tests and native runtime tests need scope-specific approval.

Security fixes should include bounded positive/negative controls and fail-closed behavior. No version-only advisory match proves remote exploitability.
