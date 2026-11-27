# P389 R2 — ASan allocation provenance at consumer entry

**Purpose:** Determine whether ASan's runtime knows that the retained PHP filename allocation was already freed when the same FPM worker begins the third (no-session) request.

This is a *read-only allocation-metadata check*, not an exploit or manufactured UAF. It uses the existing valid three-request harness and preserves previous evidence under separate paths.

## Build and run (PowerShell)

From `D:\EST_Test\EST_3\vulnora\lab\p389-r2-native-uaf`:

```powershell
docker build -f .\Dockerfile.r2-asan-provenance `
  -t vulnora-p389-php-8.3.36-r2provenance:latest .

powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\Run-P389-R2-ASanProvenance.ps1
```

The build recompiles only the session source from `vulnora-p389-php-8.3.36-r2origin:latest`; do not rebuild the base PHP image.

Output: `evidence\r2-asan-provenance-8.3.36\r2-provenance-result.json` and `artifacts\sessions\native-asan-provenance.log`.

## Evidence policy

- `asan_free_provenance_candidate_review_required`: ASan returned a free stack for the retained address at third-request initialization. Review attribution and whether the allocation was reused; this does **not** prove invalid access.
- `asan_allocation_tracked_no_free_trace`: ASan tracks allocation, but cannot identify its free at that boundary; UAF not established.
- `asan_allocator_did_not_track_allocation_lifetime`: ASan cannot resolve the allocation, so the free-history query is inconclusive. This is expected for memory-managed allocators or untracked regions.
- `not_verified_invalid_or_missing_trace`: invalid run or three request-boundary markers not present.

No pointer values, script names, heap bytes, or stack frames are exported. `__asan_get_alloc_stack` and `__asan_get_free_stack` collect only frame counts; no pointer dereferencing or forced frees occur. Zero ASan reports is not proof of safety. `native_uaf_evidence` remains based on a genuine attributable sanitizer report, not the metadata result.

The instrumentation was statically checked. A Windows Docker run is still required to validate the result.
