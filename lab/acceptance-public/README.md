# Local acceptance fixture (R2/R3/R4/R7/R8)

Run only with `php -S 127.0.0.1:8080 -t lab/acceptance-public` from the repository root.
This fixture explicitly rejects requests not served by the PHP CLI server from loopback.
`acceptance-temporary` is created for one benign upload test and is cleaned by the test tool.

The `traversal` case reads a fixed outside-web-directory canary and refuses arbitrary paths.
The fixture proves filesystem boundary behavior in this controlled PHP app, not arbitrary path traversal in an external target.
The upload fixture proves public retrievability of an inert `.txt` file, not PHP code execution.
The runtime case observes actual SAPI/configuration, not stale-state, memory corruption or PHP2Shell applicability.
