#!/usr/bin/env python3
"""Sign a final release package and emit its verified detached signature."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from sign_apk import RELEASE_PUBLIC_KEY, sign_apk


def sign_release(package, private_key, apk_tool=None):
    signature = package.with_name(package.name + ".sig")
    with tempfile.TemporaryDirectory(dir=package.parent) as directory:
        work = Path(directory)
        key = work / "signing.pem"
        key.touch(mode=0o600)
        key.write_bytes(private_key)
        public = work / "release.pem"
        public.write_bytes(RELEASE_PUBLIC_KEY)
        staged = work / package.name
        if package.suffix == ".apk":
            if not apk_tool:
                raise ValueError("--apk-tool is required for APK packages")
            sign_apk(apk_tool, package, staged, private_key, RELEASE_PUBLIC_KEY)
        else:
            shutil.copyfile(package, staged)
        staged_signature = work / signature.name
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", key,
                        "-out", staged_signature, staged], check=True)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", public,
                        "-signature", staged_signature, staged], check=True)
        staged.replace(package)
        staged_signature.replace(signature)
    return signature


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--apk-tool")
    args = parser.parse_args()
    key = os.environ.pop("BUILD_KEY_APK_SEC", "").strip()
    if not key:
        parser.error("BUILD_KEY_APK_SEC is required to publish packages")
    if args.package.suffix not in (".ipk", ".apk"):
        parser.error("package must be an IPK or APK")
    try:
        sign_release(args.package, (key + "\n").encode(), args.apk_tool)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release signing failed: {error}\n")


if __name__ == "__main__":
    main()
