# P389 R8 bounded authorization proof

The disposable PHP fixture includes a deliberately vulnerable Alice/Bob document endpoint and an independently patched endpoint. The scanner verifies both with isolated cookie jars and exactly eight bounded requests under an explicit approval gate. This demonstrates only the owned dummy-document cross-account read, not session hijack or access to real user records.

The automatic workflow `r8-controlled-authorization.json` is discovered from the installed workflow directory; the special validator is fail-closed without an exact discovered loopback fixture, active authorization, no ambient credentials, `VULNORA_R8_AUTHZ_APPROVED=YES`, and available request budget. It never exports cookies or response bodies. Non-lab targets skip it.

Use `scan_lab.py` to set the disposable fixture approval and run the paired test. The local positive/negative fixture matrix grows from 9/7 to 10/8 because R8 now contains a separate verified authorization violation scenario. The PHP CLI must have PDO SQLite for the SQL positive fixture to pass.

This is not proof of real-world authorization bypass on DVWA or a production PHP application. Those require their own approved test accounts, role boundaries and reproducible cross-authorization evidence.
