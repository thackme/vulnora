Vulnora v0.99.48: read-only Mutillidae gap observations + R5/R6 result reconciliation
Merge vulnora/ into the existing project folder.

Run:
 go test ./... -count=1
 go vet ./...
 go run ./tools/v09948gaps -base http://192.168.28.130 -allow-host 192.168.28.130 -authorize-lab -prior ./v09948-real-assessment.json -timeout 45s -output ./v09948-gaps-review.json

This produces 4 read-only GET observations and includes previous operator conclusions verbatim. No uploads, deserialization payloads, command injection, SQL payloads, or traversal payloads are sent by this new tool. R4 explicitly remains not assessed. All areas remain review_required for release acceptance. The preceding R5 passed_scoped result is NOT vulnerability confirmation.
