#!/usr/bin/env python3
"""Finalize a release package and sign its canonical per-asset manifest."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from sign_apk import RELEASE_PUBLIC_KEY, sign_apk

PROJECT = "MagiTrickle/mt-c"
VERSION = r"[0-9]+(?:\.[0-9]+){1,3}"
SAFE_TARGET = re.compile(r"[a-z0-9][a-z0-9_.-]*")


def package_identity(name):
    match = re.fullmatch(rf"mt-c_({VERSION})-(r?)([1-9][0-9]*)_(.+)\.(ipk|apk)", name)
    if not match or (match[2] and match[5] != "apk"):
        raise ValueError("package name does not contain a canonical release identity")
    version, revision, suffix, package_format = match[1], int(match[3]), match[4], match[5]
    if suffix.startswith("entware_") and package_format == "ipk":
        platform = firmware = "entware"
        target = suffix.removeprefix("entware_")
        architecture = target.removesuffix("_kn")
    else:
        # The build matrix also publishes APKs for rolling OpenWrt snapshots.
        openwrt = re.fullmatch(rf"openwrt-({VERSION}|snapshot)_([a-z0-9][a-z0-9_.-]*)", suffix)
        if not openwrt or (openwrt[1] == "snapshot" and package_format != "apk"):
            raise ValueError("package name has an unsupported firmware/target suffix")
        platform = "openwrt"
        firmware = "openwrt-" + openwrt[1]
        target = architecture = openwrt[2]
    if not SAFE_TARGET.fullmatch(target) or not SAFE_TARGET.fullmatch(architecture):
        raise ValueError("package name has an unsafe target identity")
    return dict(version=version, revision=revision, platform=platform, firmware=firmware,
                target=target, architecture=architecture, format=package_format)


def release_manifest(name, channel, payload):
    if channel not in ("stable", "preview"):
        raise ValueError("release channel must be stable or preview")
    identity = package_identity(name)
    fields = [
        ("schema", "mt-c-release-manifest-v1"),
        ("project", PROJECT),
        ("channel", channel),
        ("version", identity["version"]),
        ("revision", str(identity["revision"])),
        ("platform", identity["platform"]),
        ("firmware", identity["firmware"]),
        ("target", identity["target"]),
        ("architecture", identity["architecture"]),
        ("format", identity["format"]),
        ("asset", name),
        ("size", str(len(payload))),
        ("sha256", hashlib.sha256(payload).hexdigest()),
    ]
    return ("".join(f"{key}={value}\n" for key, value in fields)).encode("ascii")


def validate_release_tag(name, tag):
    identity = package_identity(name)
    expected = f"{identity['version']}-rev{identity['revision']}"
    allowed = {expected}
    if identity["revision"] == 1:
        allowed.add(identity["version"])
    if tag.removeprefix("v") not in allowed:
        raise ValueError("release tag does not match the package version/revision")


def sign_release(package, private_key, channel, apk_tool=None, public_key=RELEASE_PUBLIC_KEY):
    manifest = package.with_name(package.name + ".manifest")
    signature = manifest.with_name(manifest.name + ".sig")
    if manifest.exists() or signature.exists():
        raise ValueError("refusing to replace existing release manifest companions")
    with tempfile.TemporaryDirectory(dir=package.parent) as directory:
        work = Path(directory)
        key = work / "signing.pem"
        key.touch(mode=0o600)
        key.write_bytes(private_key)
        public = work / "release.pem"
        public.write_bytes(public_key)
        staged = work / package.name
        if package.suffix == ".apk":
            if not apk_tool:
                raise ValueError("--apk-tool is required for APK packages")
            sign_apk(apk_tool, package, staged, private_key, public_key)
        else:
            shutil.copyfile(package, staged)
        staged_manifest = work / manifest.name
        staged_manifest.write_bytes(release_manifest(package.name, channel, staged.read_bytes()))
        staged_signature = work / signature.name
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", key,
                        "-out", staged_signature, staged_manifest], check=True)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", public,
                        "-signature", staged_signature, staged_manifest], check=True)
        staged.replace(package)
        staged_manifest.replace(manifest)
        staged_signature.replace(signature)
    return manifest, signature


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--apk-tool")
    parser.add_argument("--channel", choices=("stable", "preview"), required=True)
    parser.add_argument("--release-tag", required=True)
    args = parser.parse_args()
    key = os.environ.pop("BUILD_KEY_APK_SEC", "").strip()
    if not key:
        parser.error("BUILD_KEY_APK_SEC is required to publish packages")
    if args.package.suffix not in (".ipk", ".apk"):
        parser.error("package must be an IPK or APK")
    try:
        validate_release_tag(args.package.name, args.release_tag)
        sign_release(args.package, (key + "\n").encode(), args.channel, args.apk_tool)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release signing failed: {error}\n")


if __name__ == "__main__":
    main()
