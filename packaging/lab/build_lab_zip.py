#!/usr/bin/env python3
"""Build the standalone Vulnora PHP laboratory ZIP from tracked source files."""
import argparse
import pathlib
import subprocess
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
INCLUDED = ("lab/", "lab-tools/Reset-R3Lab.ps1", "start_lab.bat", "start_lab.sh")
EXCLUDED = ("/__pycache__/", "/.pytest_cache/",)

def build(output: pathlib.Path) -> None:
    names = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--", "lab", "lab-tools/Reset-R3Lab.ps1", "start_lab.bat", "start_lab.sh"]
    ).decode("utf-8").split("\0")
    entries = sorted({name for name in names if name and (name.startswith("lab/") or name in INCLUDED[1:])})
    if not entries or not {"lab/index.php", "start_lab.bat", "start_lab.sh"}.issubset(entries):
        raise SystemExit("Required lab source files missing")
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in entries:
            if any(item in "/" + name for item in EXCLUDED):
                continue
            source = ROOT / name
            if not source.is_file() or source.is_symlink():
                raise SystemExit("Refusing non-file or symlink: " + name)
            archive.write(source, "vulnora-lab/" + name)
        archive.write(ROOT / "packaging/lab/README.md", "vulnora-lab/README.md")
    with zipfile.ZipFile(output) as archive:
        bad = archive.testzip()
        if bad:
            raise SystemExit("ZIP CRC failure: " + bad)
    print("Wrote", output)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=pathlib.Path, required=True)
    build(parser.parse_args().output)
