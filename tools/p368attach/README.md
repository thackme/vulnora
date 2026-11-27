# P368: attach bounded R3/R4/R8 live evidence to original v0.99.48 acceptance

This is an **offline** evidence attachment step. It does not scan networks, modify the historical manifest, claim exploitability, or approve scope requirements. It verifies all three completed loopback reports, retains their original bytes, SHA-256 binds each copied report and bundle, and adds a separate manifest.

From the Vulnora repository root in Windows PowerShell:

```powershell
go run ./tools/p368attach `
  -r3 ".\p368-r3-retrieval.json" `
  -r4 ".\p366-r4-positive.json" `
  -r8 ".\p368-r8-lifecycle.json"
```

If the latest pre-upload-baseline R3 report was saved under another name, pass that filename via `-r3`. A successful run generates at the repository root: `p368-attached-r3.json`, `p368-attached-r4.json`, `p368-attached-r8.json`, `p368-attached-live-bundle.json`, and `release/v09948-deployments-p368.json`. Existing original evidence and `release/v09948-deployments.json` are unchanged. The command refuses to overwrite prior attached outputs; remove those generated files only when intentionally re-attaching updated originals.

Then run the **original** acceptance audit using the separate manifest:

```powershell
go run ./tools/v09948full `
  -root "." `
  -report "evidence-consolidated-v09936.json" `
  -scope "release/v1-scope.json" `
  -deployments "release/v09948-deployments-p368.json" `
  -output "p368-v09948-updated-review.json"
```

Check R3, R4, R8 live evidence and the outcome:

```powershell
$r = Get-Content .\p368-v09948-updated-review.json -Raw | ConvertFrom-Json
$r.decision
$r.areas | Where-Object { $_.id -in @('R3','R4','R8') } | Select-Object id,acceptance,@{n='LiveCount';e={@($_.live_evidence).Count}} | Format-Table
```

R3 accepted outcomes: `retrieval_observed` or `policy_controls_observed`. R4 accepted outcome: `observed` (inert wakeup only). R8 accepted outcome: `controls_observed` (isolated lifecycle fixture only). Other statuses fail attachment rather than being upgraded to evidence.

**Not closed by this patch:** R2 memory-corruption exploitability, R4 gadget chains, cross-runtime applicability, and the original 31 independent acceptance decisions. `review_required` is the expected, truthful conclusion until acceptance criteria are met.
