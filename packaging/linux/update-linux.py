#!/usr/bin/env python3
"""Authenticated DEB/RPM GitHub release updates, installed by native package managers."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

API = "https://api.github.com/repos/thackme/vulnora/releases"
REPO = "thackme/vulnora"
PIN_PATH = pathlib.Path("/opt/vulnora/update-trust.json")
MANIFEST = pathlib.Path("/opt/vulnora/manifest.json")
ASSET_META = "vulnora-linux-release.json"
ASSET_SIG = "vulnora-linux-release.p7s"
MAX_METADATA = 8192
MAX_SIGNATURE = 65536
MAX_PACKAGE = 300 * 1024 * 1024


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def version_tuple(version):
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Invalid numeric Vulnora package version")
    return tuple(map(int, version.split(".")))


def get_json(url):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "Vulnora-Linux-Updater"})
    with urllib.request.urlopen(req, timeout=25) as response:
        return json.load(response)


def find_release(prerelease):
    if not prerelease:
        try:
            r = get_json(API + "/latest")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise
        return r if not r.get("prerelease") and not r.get("draft") else None
    for r in get_json(API + "?per_page=40"):
        if not r.get("draft") and r.get("prerelease") and re.fullmatch(r"v1\.0\.0-rc\.[1-9][0-9]*", r.get("tag_name", "")):
            return r
    return None


def asset_url(release, filename):
    matches = [x for x in release.get("assets", []) if x.get("name") == filename]
    if len(matches) != 1:
        raise ValueError("Missing or duplicated GitHub release asset: " + filename)
    url = matches[0]["browser_download_url"]
    parsed = urllib.parse.urlparse(url)
    expected = "/thackme/vulnora/releases/download/" + release["tag_name"] + "/" + filename
    if parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.path != expected or parsed.query or parsed.fragment:
        raise ValueError("Untrusted release asset URL")
    return url


def download(url, target, limit):
    req = urllib.request.Request(url, headers={"User-Agent": "Vulnora-Linux-Updater"})
    with urllib.request.urlopen(req, timeout=120) as response, open(target, "xb") as dest:
        size = 0
        while True:
            chunk = response.read(128 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise ValueError("Release asset size exceeds limit")
            dest.write(chunk)


def fingerprint(cert_path):
    out = subprocess.check_output(["openssl", "x509", "-in", str(cert_path), "-noout", "-fingerprint", "-sha1"], text=True)
    return re.sub(r"[^A-F0-9]", "", out.split("=", 1)[1].upper())


def verify_metadata(metadata, signature, pin, work):
    # OpenSSL independently verifies the detached CMS signature. Trust is pinned
    # to the certificate's exact fingerprint, not the public CA trust store.
    certs = work / "signer.pem"
    with certs.open("wb") as dest:
        command("openssl", "pkcs7", "-inform", "DER", "-in", str(signature), "-print_certs", stdout=dest)
    # Pin exactly one extracted public certificate. Never pass the entire
    # embedded certificate bundle to OpenSSL as a trust candidate: an attacker
    # could otherwise add the pinned certificate alongside a forged signer.
    pinned_cert = work / "pinned-signer.pem"
    with pinned_cert.open("wb") as dest:
        command("openssl", "x509", "-in", str(certs), "-outform", "PEM", stdout=dest)
    if fingerprint(pinned_cert) != pin:
        raise ValueError("Release metadata certificate does not match installed signing pin")
    command("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature),
            "-content", str(metadata), "-nointern", "-certfile", str(pinned_cert), "-noverify", "-out", os.devnull, stdout=subprocess.DEVNULL)
    signed = json.loads(metadata.read_bytes().decode("utf-8"))
    if signed.get("repository") != REPO:
        raise ValueError("Signed Linux release metadata has wrong repository")
    version_tuple(signed.get("version"))
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?", signed.get("release_tag", "")):
        raise ValueError("Invalid signed release tag")
    for ext in ("deb", "rpm"):
        entry = signed.get(ext)
        if not isinstance(entry, dict):
            raise ValueError("Missing signed Linux " + ext + " information")
        if not re.fullmatch(r"vulnora[_-][A-Za-z0-9._+-]+\." + ext, entry.get("filename", "")):
            raise ValueError("Invalid signed Linux package filename")
        if not re.fullmatch(r"[a-f0-9]{64}", entry.get("sha256", "")):
            raise ValueError("Invalid signed SHA256")
    return signed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("check", "update"))
    parser.add_argument("--prerelease", action="store_true")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args()
    if args.action == "check" and args.yes:
        parser.error("--yes applies only to updates")
    if sys.platform != "linux":
        raise ValueError("Linux updater is Linux-only")
    installed = json.loads(MANIFEST.read_text())
    if installed.get("package_manager") != "native":
        raise ValueError("Linux package updater requires APT/DNF installation")
    current = version_tuple(installed["version"])
    release = find_release(args.prerelease)
    if release is None:
        print("No matching official Vulnora GitHub Release is published.")
        return
    # Stable and prerelease use separate opt-in channels, never auto-cross.
    tag = release["tag_name"]
    if args.prerelease:
        if not re.fullmatch(r"v1\.0\.0-rc\.[1-9][0-9]*", tag):
            raise ValueError("Unexpected release candidate")
    elif not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Unexpected stable release tag")
    trust = json.loads(PIN_PATH.read_text())
    pin = re.sub(r"\s", "", str(trust.get("release_signer_thumbprint", ""))).upper()
    if not re.fullmatch(r"[0-9A-F]{40}", pin):
        raise ValueError("No trusted release signing certificate pinned. Install an independently verified release DEB/RPM first.")
    if not shutil_which("openssl"):
        raise ValueError("OpenSSL is required for authenticated Linux updates")
    with tempfile.TemporaryDirectory(prefix="vulnora-update-") as tmp:
        work = pathlib.Path(tmp)
        meta = work / ASSET_META
        sig = work / ASSET_SIG
        download(asset_url(release, ASSET_META), meta, MAX_METADATA)
        download(asset_url(release, ASSET_SIG), sig, MAX_SIGNATURE)
        signed = verify_metadata(meta, sig, pin, work)
        if signed["release_tag"] != tag:
            raise ValueError("Signed release tag does not match GitHub release")
        target = version_tuple(signed["version"])
        if target <= current:
            print(f"Vulnora is current. Installed: {installed['version']} | Latest: {signed['version']}")
            return
        print(f"Verified Vulnora update: {installed['version']} -> {signed['version']} ({tag})")
        if args.action == "check":
            print("Run sudo vulnora update" + (" --prerelease" if args.prerelease else "") + " to install.")
            return
        if os.geteuid() != 0:
            raise ValueError("Native package upgrades require root: run sudo vulnora update")
        if not args.yes and input("Install this verified upgrade with the system package manager? [y/N] ").lower() not in ("y", "yes"):
            print("Update cancelled")
            return
        if shutil_which("apt-get"):
            ext = "deb"
        elif shutil_which("dnf"):
            ext = "rpm"
        else:
            raise ValueError("Only APT and DNF are supported")
        entry = signed[ext]
        package = work / entry["filename"]
        download(asset_url(release, entry["filename"]), package, MAX_PACKAGE)
        actual = hashlib.sha256(package.read_bytes()).hexdigest()
        if actual != entry["sha256"]:
            raise ValueError("Package SHA256 does not match signed metadata")
        # TemporaryDirectory is mode 0700; running as root keeps package immutable
        # to unprivileged accounts while the package manager consumes it.
        if ext == "deb":
            command("apt-get", "install", "-y", str(package))
        else:
            command("dnf", "install", "-y", str(package))
        print("Native Linux package upgrade completed.")
        # Keep the Full toolchain healthy across updates without hiding a
        # successful package upgrade when optional dependencies need repair.
        doctor = subprocess.run(["/usr/bin/vulnora", "doctor", "-full"], check=False)
        if doctor.returncode:
            print("The optional Full toolchain needs dependency repair.")
            repair = args.yes
            if not repair:
                repair = input("Run full dependency setup now? [y/N] ").lower() in ("y", "yes")
            if repair:
                setup = subprocess.run(["/usr/bin/vulnora", "setup", "--full"], check=False)
                if setup.returncode:
                    print("Core package upgraded, but full setup failed. Retry: sudo vulnora setup --full", file=sys.stderr)
            else:
                print("You can repair later with: sudo vulnora setup --full")
        else:
            print("Full developer/test dependencies are healthy.")


def shutil_which(name):
    import shutil
    return shutil.which(name)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print("Vulnora update error: " + str(exc), file=sys.stderr)
        sys.exit(1)
