# Vulnora v0.33: Controlled PHP Deserialization Assessment

- New `verify.php_deserialization_canary` operation: only checks a fixed, harmless, property-free local PHP class and three independently controlled responses.
- Vulnerable and secure PHP fixtures demonstrate `__wakeup` marker execution versus `allowed_classes: false`.
- Explicit `-active` required for security-sensitive GET verification; three probes count toward active budget.
- Missing or empty explicitly specified workflow directories now fail closed with an actionable error.
- Findings are constrained to controlled PHP object instantiation; never claim gadget-chain exploitation or RCE.

Run: `vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -auto-probes=false -workflows examples/php-deserialization -output php-deserialization.json`
Secure control: `-workflows examples/php-deserialization-secure`.
