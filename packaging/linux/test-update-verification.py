#!/usr/bin/env python3
"""Offline regression for detached CMS release metadata and pinned signer."""
import importlib.util
import json
import pathlib
import subprocess
import tempfile

here=pathlib.Path(__file__).parent
spec=importlib.util.spec_from_file_location("linux_updater",here/"update-linux.py")
updater=importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)

def call(*args):
    subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d)
    key=root/"key.pem"
    cert=root/"cert.pem"
    meta=root/"vulnora-linux-release.json"
    sig=root/"vulnora-linux-release.p7s"
    call("openssl","req","-x509","-newkey","rsa:2048","-sha256","-days","1","-nodes",
         "-keyout",str(key),"-out",str(cert),"-subj","/CN=Vulnora Test Signing")
    data={"repository":"thackme/vulnora","version":"0.100.2","release_tag":"v1.0.0-rc.2",
          "deb":{"filename":"vulnora_0.100.2-1_amd64.deb","sha256":"a"*64},
          "rpm":{"filename":"vulnora-0.100.2-1.x86_64.rpm","sha256":"b"*64}}
    meta.write_text(json.dumps(data),encoding="utf-8")
    call("openssl","cms","-sign","-binary","-md","sha256","-in",str(meta),
         "-signer",str(cert),"-inkey",str(key),"-outform","DER","-out",str(sig))
    pin=updater.fingerprint(cert)
    assert len(pin)==40
    parsed=updater.verify_metadata(meta,sig,pin,root)
    assert parsed["version"]=="0.100.2"
    try:
        updater.verify_metadata(meta,sig,"0"*40,root)
    except ValueError:
        pass
    else:
        raise AssertionError("Wrong certificate fingerprint accepted")
    meta.write_text(meta.read_text()+" ",encoding="utf-8")
    try:
        updater.verify_metadata(meta,sig,pin,root)
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("Tampered detached metadata accepted")
print("Linux signed metadata integrity and pin tests passed")
