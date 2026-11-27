P368 — Attach the verified Windows SQLite two-stage chain to the ORIGINAL v0.99.48 acceptance manifest

Copy the files in this archive to your existing Vulnora repository, retaining directory structure.

From D:\EST_Test\EST_3\vulnora in PowerShell:

go run ./tools/p368chainattach -chain ".\p368-chain-windows-sqlite.json" -manifest ".\release\v09948-deployments-p368.json"

go run ./tools/v09948full -root "." -report "evidence-consolidated-v09936.json" -scope "release/v1-scope.json" -deployments "release/v09948-deployments-p368-chain.json" -output "p368-v09948-chain-review.json"

$r = Get-Content ".\p368-v09948-chain-review.json" -Raw | ConvertFrom-Json
$r | Select-Object decision,live_evidence_verified
$r.areas | Where-Object { $_.id -in @('R1','R6') } | Select-Object id,acceptance,@{Name='ChainControls';Expression={@($_.live_evidence | Where-Object evidence_kind -eq 'chain_control').Count}}

Expected: 7 total deployments; one independently hash-validated lab chain attached as a controlled observation to R1 and R6, NOT as general exploitability or release acceptance.

The chain attachment command will refuse to overwrite existing files. Use the original input manifest exactly as shown above.

It does NOT automatically mark R2 native memory, R4 gadget-chain, or any of 31 requirements accepted.

Tests already executed on source: go test ./... -count=1; go vet ./...; Linux and Windows builds.
