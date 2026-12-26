#!/usr/bin/env python3
"""Use NO_DEPS only if the SDK can still emit the exact package ABI suffixes."""
from pathlib import Path
import re
import sys


def ready(sdk):
    pkginfo, = (sdk / "staging_dir").glob("target-*/pkginfo")
    metadata = (sdk / "tmp/.packageinfo").read_text()
    packages = {}
    for block in re.split(r"(?m)^Package: ", metadata)[1:]:
        name, _, fields = block.partition("\n")
        if name in packages:
            packages[name] = None
        else:
            packages[name] = dict(re.findall(r"(?m)^(ABI-Version|Depends): (.*)$", fields))

    mt = packages.get("mt-c")
    if not mt or not mt.get("Depends"):
        return False
    checked = 0
    for token in mt["Depends"].split():
        name = token.removeprefix("+")
        package = packages.get(name)
        if package is None or not re.fullmatch(r"[a-zA-Z0-9_.+-]+", name):
            return False
        # OpenWrt's GetABISuffix reads these files when packaging mt-c.
        abi = package.get("ABI-Version")
        path = pkginfo / f"{name}.version"
        if abi or path.exists():
            if not abi or path.read_text().strip() != abi:
                return False
            checked += 1
    return checked > 0


if __name__ == "__main__":
    try:
        sys.exit(0 if ready(Path.cwd()) else 1)
    except (OSError, ValueError):
        sys.exit(1)
