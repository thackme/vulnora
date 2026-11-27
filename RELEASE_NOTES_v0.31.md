# Vulnora v0.31: Controlled PHP Upload Assessment

- Added `http.multipart_encode`: strictly bounded, fixed-name text-only multipart proof, with a deterministic boundary.
- Added `verify.upload_retrieval`: checks prior absence, approved POST acceptance and subsequent GET retrieval of a harmless marker.
- Explicit endpoints in `examples/php-upload` and `examples/php-upload-secure` are the only new submission workflows; generic POST discovery remains disabled.
- Added intentionally vulnerable and secure PHP fixtures under `lab/upload-vulnerable` and `lab/upload-secure`.
- Added `verification_sources` to normalized assessment results so consolidated findings retain each contributing workflow ID.
- Does not attempt script execution, arbitrary file uploads, content-type bypass, or upload of executable files.
- Lab fixtures only: never run these demonstrations on an unapproved production system.
