P368 — consolidated R2/R4/R8 functional acceptance repair

Actual behavioral change: R8 isolated session lifecycle now independently replays the ORIGINAL pre-login cookie after session rotation, as well as replaying the post-login cookie after logout. The original cookie must be rejected; failure ends the test as inconclusive without POSTing logout. Result contains no cookie values.

Request ceilings/reservations updated consistently from six to seven active HTTP requests. Exact loopback fixture, opt-in authorization, no ambient authenticated session, no redirects, and finite budget remain mandatory.

R2: existing CGI and session-upload-progress tests passed; no unsafe native PHP memory exploitability is inferred. R4: existing bounded object/scalar/malformed POST tests passed; object wakeup is not a gadget-chain exploit. Neither R2 nor R4 production exploitability is claimed complete.

Complete suite, vet, Linux and Windows builds: PASS.
Real bundled PHP R8 lifecycle integration: PASS, controls_observed, 7 active HTTP requests, 0 errors.

Apply: extract this ZIP at repository root, preserving folders, replacing matching files.
Windows: go test ./... -count=1; go vet ./...; go build -o vulnora.exe ./cmd/vulnora

For authorized disposable PHP lab only:
- start php -S 127.0.0.1:8080 -t lab
- set VULNORA_R8_LIFECYCLE_APPROVED=YES (PowerShell $env:VULNORA_R8_LIFECYCLE_APPROVED="YES")
- scan exact http://127.0.0.1:8080/r8-session-fixture.php with -active -authorize-lab -scope path -max-requests 15 -max-active-requests 10.

No 31/31 acceptance or v0.99.48 release claim is made. Track B real PHP native prerequisites require independent evidence and mentor acceptance.
