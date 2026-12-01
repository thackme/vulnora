# Vulnora Linux native packages, full setup, and verified updates

Linux DEB/RPM packages live under /opt/vulnora with the /usr/bin/vulnora entry point.
GitHub Actions builds the package, runs an APT installation/doctor smoke test, and
publishes package assets from the pinned version tag to an official GitHub Release.
The project license is Apache-2.0.

## First trust bootstrap
Obtain the official Linux DEB/RPM and matching signed metadata from the verified
Vulnora GitHub Release. Establish the initial installer's identity independently;
the first package cannot authenticate itself. After verifying provenance install:

    sudo apt install ./vulnora_0.100.2-1_amd64.deb

or for RPM-based distributions:

    sudo dnf install ./vulnora-0.100.2-1.x86_64.rpm

Actual filenames are shown in the release assets. Do not use a development
GitHub Actions artifact as a signing-key bootstrap: those packages omit the pin.

## Update channel

    vulnora check-update
    vulnora check-update --prerelease
    sudo vulnora update --prerelease
    sudo vulnora update --prerelease --yes

Stable updates are the default. Prereleases are opt-in. The updater obtains
the Linux signed metadata + detached CMS signature, validates the embedded
certificate against the installed fingerprint, verifies detached CMS signature
with that exact signer and the release tag, checks package SHA256, and
hands the already verified package to APT/DNF. Installing always requires
root permissions; the download cache is private to the updater process.
It does not modify APT/DNF-managed paths itself. Repositories are not yet set
up; `apt upgrade vulnora` will not discover GitHub Releases by itself.

Existing v0.99.0 development packages have no trusted release key.
Install an independently verified official Linux package manually once.
Never copy a fingerprint from a package you're trying to authenticate.

## Full dependencies

On new official DEB/RPM installations, APT/DNF resolves system tools
(Git, Go, Node.js 22+, npm/npx, Python, PHP and SQLite support) as
declared package dependencies. The post-install hook installs the pinned
Playwright package and Playwright-managed Chromium under /var/lib/vulnora.

The installation hook does **not** run another APT/DNF process while its
package manager holds the lock. Browser downloads require internet access
and compatible Linux shared libraries. If those optional resources cannot
be obtained, the package remains installed and reports explicit warnings.

    vulnora doctor -full

Doctor is strictly diagnostic. Install missing system packages through
APT/DNF based on its output; reinstall an independently verified Vulnora
package to rerun the browser provisioning hook if necessary. No separate
`vulnora setup --full` command is required or supported.

Do not run `apt autoremove` as a dependency repair shortcut.

## Publishing Linux RC packages

1. Merge and verify the Linux updater + packaging changes.
2. Run **Publish Vulnora Release (Windows + Linux)** from `main` with
   `v1.0.0-rc.2` (which maps to numeric package version `0.100.2`).
3. The unified workflow builds/tests MSI and DEB/RPM, signs their release
   metadata, and collects all seven release assets before publishing.
4. If either platform fails, **no GitHub Release is published**.
5. The approved workflow creates a missing RC tag after both builds pass,
   then publishes a draft with all assets and makes it public after checking
   that all seven uploaded correctly. Never overwrite a published release:
   use `rc.3` for further fixes.

v1.0.0-rc.1 was published before Linux release support and remains
Windows-only. The Linux workflow refuses to backfill it with a different source.
