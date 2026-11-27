# Vulnora v0.34 : Controlled SQL Boolean Verification

- Added `verify.php_sql_boolean` (operation 45) using four fixed read-only controls against a lab row.
- Added vulnerable SQL concatenation and secure parameterized-query PHP fixtures, both using in-memory PDO SQLite.
- This lab requires PHP `pdo_sqlite`: run `php -r "var_dump(PDO::getAvailableDrivers());"` to verify. If unavailable the fixture responds HTTP 503; this is not a failed vulnerability check.
- Active probes require `-active`; fixed allowlisted values only; controlled workflow evidence uses body hashes and statuses.
- No data extraction, stacked queries, time delays, SQL writes, or broad arbitrary targets.
- Usage: `vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -auto-probes=false -workflows examples/php-sql-boolean -output sql.json`
- Secure control: replace workflow path with `examples/php-sql-boolean-secure`.
