# Vulnora v0.38: Controlled cross-vulnerability chain

This release adds a **lab-only evidence-backed dependency** from a controlled file-read weakness to a distinct SQL query-injection weakness. The intermediate gate value must be extracted from a lab-controlled file outside the web root and is never written into reports. The second SQL test uses fixed read-only boolean probes, without dumping or modifying records. A secure path fixture blocks the chain before stage two. A parameterized SQL fixture blocks the second stage despite a successful first-stage file read. This is an intentionally constructed lab chain, **not proof of production exploit chaining, administrator access, arbitrary-file access, or RCE**.

The workflow is explicitly opted into with `-active`, and the 16-step chain shape and localhost endpoints are validated. A new `chain_assessments` report section keeps verified or blocked chains separate from individual vulnerability findings. `gate` query values are redacted from reporting surfaces. Three reusable operations: `response.chain_token_extract`, `http.chain_token_bind`, `verify.chain_dependency`.

Run `php -S 127.0.0.1:8080 -t lab` from the project root. The fixture requires the PHP PDO SQLite extension.

- Vulnerable: `vulnora scan -u http://127.0.0.1:8080/ -scope path -active -auto-probes=false -workflows examples/php-cross-chain -output cross-chain.json`
- Secure file read: use `examples/php-cross-chain-secure-read`
- Secure SQL binding: use `examples/php-cross-chain-secure-sql`

The secret is stored in `chain-private/chain-key.txt` outside the `lab/` document root. Keep the original folder layout when extracting the package.
