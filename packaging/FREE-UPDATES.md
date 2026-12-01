# Free cryptographically verified Vulnora MSI updates

Vulnora can authenticate GitHub Release MSI updates without a paid Windows
Authenticode certificate. This is **not** Windows publisher signing: Microsoft
may display **Unknown Publisher** and SmartScreen may warn. Instead, Vulnora
pins a release-signing certificate fingerprint in its installed trust
configuration, verifies a detached RSA/SHA-256 CMS signature over the release
metadata, verifies the MSI SHA-256 digest listed inside the signed metadata,
checks the Windows Installer product/upgrade identity, and uses Windows Installer.

This is a release update channel, not permission to install arbitrary binaries.
The original installation must be independently authenticated. Installing a
forged unsigned MSI can also install a forged trust anchor. Never instruct users
to bypass security warnings for an installer obtained from an untrusted source.

## 1. Generate the publisher-controlled release key (Windows)

Run locally:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\packaging\windows\new-release-identity.ps1
```

Choose and securely store a strong password. The script writes a private
`vulnora-release-key.pfx` and a **public** `vulnora-release-public.cer` in
`%USERPROFILE%\Vulnora-Release-Identity` by default and prints a
40-character certificate SHA-1 thumbprint. Fingerprints are identity selectors;
the actual CMS signing algorithm is RSA/SHA-256.

**Never commit, attach, email or send the PFX/password.** Keep a secure offline
backup. A stolen release signing key allows an attacker to sign an MSI update.
Losing the key means clients with the previous pinned identity cannot trust a
replacement without a secure key-rotation/bootstrap procedure.

## 2. Configure protected GitHub Actions environment

In Repository Settings → Environments → `release`, configure approval
requirements (where supported) and limit deployments to `main`. Add **environment
secrets**:

- `VULNORA_RELEASE_PFX_B64`: Base64 of the PFX file (not the exported public CER)
- `VULNORA_RELEASE_PFX_PASSWORD`: the PFX password
- `VULNORA_RELEASE_CERT_THUMBPRINT`: exact 40-character certificate fingerprint

Example of copying PFX bytes to clipboard **locally** (never print them):

```powershell
$pfxPath = "$env:USERPROFILE\Vulnora-Release-Identity\vulnora-release-key.pfx"
[Convert]::ToBase64String([IO.File]::ReadAllBytes($pfxPath)) | Set-Clipboard
```

GitHub secrets have size limits. Do not work around those limits by exposing
private key content in repository files, logs, workflow inputs or public Actions
artifacts. An environment's approval rules should protect the signing key.

The ordinary `native-packages.yml` build is still a development artifact.
To test development MSIs with the same release identity, configure the public
fingerprint as a repository or environment secret accessible to that workflow.
Never give development workflow access to the **private** signing key.

## Release candidate testing (before official v1.0.0)

The free MSI publishing workflow also accepts `v1.0.0-rc.N` tags
(`N` from 1 to 200) pointing to the exact current `main` commit.

For `v1.0.0-rc.1`, it builds **MSI version `0.100.1`**, below stable
`1.0.0` but above `0.99.x` development MSIs, and publishes the installer
and CMS metadata as a GitHub **prerelease**. The signed metadata includes
`release_tag: "v1.0.0-rc.1"` to record the human-facing tag.

Prereleases are deliberately excluded from the current `vulnora update`
stable channel. Download the RC MSI from GitHub Releases for manual testing;
its installed manifest and MSI product version report `0.100.1`. A later
stable `1.0.0` can upgrade it normally. Do not retag or overwrite prereleases:
publish `rc.2` if the first candidate needs a fix.

Use the unified **Publish Vulnora Release (Windows + Linux)** workflow from
`main` for `v1.0.0-rc.2` and later RCs. The previous rc.1 was Windows-only. For RC tags only, the workflow can
create the tag automatically at the verified `main` commit, after the MSI
signing and installation checks pass. Stable versions still require a
pre-existing tag. The same protected `release` environment secrets are required. The first RC is a development candidate, not a
declaration that mentor review or the 31/31 acceptance gate have passed.

## 3. Keep release acceptance and licensing gates

Do not publish `v1.0.0` until Vulnora's required R1–R9, cross-platform,
31/31 acceptance, mentor review and approved project `LICENSE` are complete.
The publishing workflow requires a stable version tag pointing at the
**current main commit** and a `LICENSE` file.

Once accepted, tag the exact commit:

```powershell
git checkout main
git pull --ff-only origin main
go test ./... -count=1
git tag -a v1.0.0 -m "Vulnora V1 official release"
git push origin v1.0.0
```

## 4. Publish the release (without paying for Authenticode)

Open GitHub Actions → **Publish Vulnora Release (Windows + Linux)**
(workflow file: `.github/workflows/release-vulnora.yml`). Choose `main`,
enter `v1.0.0` (or `v1.0.0-rc.2` for RC testing), and approve the protected
`release` environment. **Both platform builds must succeed** before a
single complete Release is published.

After tests, the workflow builds an MSI, creates signed release metadata with
the protected PFX, checks the signature, installs and removes the MSI in CI, and
publishes the three Windows assets along with four Linux assets (DEB, RPM, Linux JSON metadata, Linux CMS signature):

- `Vulnora-Setup-1.0.0-x64.msi`
- `vulnora-release.json`
- `vulnora-release.p7s`

The manifest is UTF-8 JSON with `repository`, `version`, `filename`, and
`sha256`. The detached CMS signature authenticates its **exact bytes**.

Release publication is atomic at the workflow level: a draft is published only after both platform jobs pass; the final release is made public only after seven assets are verified. A partially failed draft is not an official public release.

## 5. Initial trusted installation and subsequent updates

For the **first** signed-metadata release, users manually obtain the MSI and
verify its provenance against the publisher's pinned public certificate identity
through an independent, trusted channel. It is not safe to rely solely on a
checksum hosted beside an unsigned initial installer. The initial MSI is still
not Windows Authenticode-signed and may display Unknown Publisher.

Future signed-metadata releases made with the same key can be checked with:

```powershell
vulnora check-update
vulnora update
vulnora version
vulnora doctor -full
```

`check-update` verifies the signed release manifest. `update` verifies it,
downloads the MSI, confirms its signed hash, and hands control to an
independent elevated verification process. The elevated process verifies again,
copies the MSI into a protected staging directory, verifies the protected copy,
then invokes Windows Installer. An unsigned MSI still requires Windows UAC.
`update --yes` skips only the application prompt.

To test a **real update**, release a second independently approved version,
such as `v1.0.1`, while `v1.0.0` is installed on a test Windows VM.

If the existing installation has no pinned release key (older development MSI),
a new verified MSI must be installed manually once; the updater fails closed.

## 6. Known limitations

- No Microsoft Authenticode trust or SmartScreen reputation is created by free
  metadata signatures; the Windows Unknown Publisher warning is expected.
- Never use an unsigned development artifact as an unverified trust bootstrap.
- The release private key is accessible to the approved release job while in use.
  GitHub branch protection and environment reviewers should constrain that job.
- Signing-certificate rotation is not implemented. Do not overwrite the
  certificate pin without an authenticated migration procedure.
- The free release workflow is intentionally separate from the optional paid
  Authenticode workflow; don't publish a stable release lacking the signed CMS
  manifest, or CLI updates cannot verify it.
- Windows MSI updates still require administrative permission. Linux
  DEB/RPM updates remain under their native package managers.
