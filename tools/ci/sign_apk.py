#!/usr/bin/env python3
"""Sign an SDK-built APK and verify it against the intended public key."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


# https://bin.magitrickle.dev/packages/openwrt/snapshots-apk/magitrickle.pub.pem
RELEASE_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv9mleNnFrh4DSKs4G6ZTlqACRNO9
/tt9OYLWXtOIuJec/thiqBJ6B6iKp50sSEi8+6DJ7H7T9c1PwmrVbIL9Lg==
-----END PUBLIC KEY-----
"""


def sign_apk(tool, source, destination, private_key, public_key):
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        work = Path(directory)
        key = work / "signing.pem"
        key.touch(mode=0o600)
        key.write_bytes(private_key)
        keys = work / "keys"
        keys.mkdir()
        (keys / "magitrickle.pem").write_bytes(public_key)
        # adbsign rewrites its input and can return success on error.
        signed = work / "signed.apk"
        shutil.copyfile(source, signed)
        subprocess.run([tool, "adbsign", "--allow-untrusted", "--reset-signatures",
                        "--sign", key, signed], check=True)
        subprocess.run([tool, "--keys-dir", keys.resolve(), "verify", signed], check=True)
        signed.replace(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk_tool")
    parser.add_argument("package", type=Path)
    args = parser.parse_args()
    key = os.environ.pop("BUILD_KEY_APK_SEC", "").strip()
    if not key:
        parser.error("BUILD_KEY_APK_SEC is required to publish APKs")
    sign_apk(args.apk_tool, args.package, args.package, (key + "\n").encode(), RELEASE_PUBLIC_KEY)


if __name__ == "__main__":
    main()
