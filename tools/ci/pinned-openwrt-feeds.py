#!/usr/bin/env python3
"""Stage fresh OpenWrt feed pins without checking out the default branch first."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

PIN = re.compile(
    r"src-git (?:(--root=package) )?(base|packages|luci) "
    r"(https://git\.openwrt\.org/[\w./-]+\.git)\^([0-9a-f]{40})"
)


def pinned(config):
    for line in config.splitlines():
        match = PIN.fullmatch(line)
        if match:
            yield match.groups()


def prefetch(feeds, pins):
    feeds.mkdir(exist_ok=True)
    for rooted, name, url, sha in pins:
        link = feeds / name
        dest = feeds / (name + "_root") if rooted else link
        if any(path.exists() or path.is_symlink() for path in (link, dest)):
            continue
        # scripts/feeds reuses pinned Git trees. Publish only complete checkouts.
        with tempfile.TemporaryDirectory(dir=feeds) as tmp:
            tree = Path(tmp) / name
            clone = subprocess.run([
                "git", "-c", "advice.detachedHead=false", "clone", "--quiet",
                "--depth=1", "--no-tags", "--revision=" + sha, url, tree,
            ])
            if clone.returncode or (rooted and not (tree / "package").is_dir()):
                print(f"Using SDK checkout for {name}", flush=True)
                continue
            tree.rename(dest)
            if rooted:
                link.symlink_to(dest.name + "/package")
            print(f"Staged pinned feed {name} at {sha}", flush=True)


def verify(feeds, pins):
    # A failed SDK fetch can leave a default-branch clone behind on retry.
    for _, name, _, sha in pins:
        actual = subprocess.check_output(
            ["git", "-C", feeds / name, "rev-parse", "HEAD"], text=True
        ).strip()
        if actual != sha:
            raise SystemExit(f"{name} feed at {actual}, expected {sha}")


if __name__ == "__main__":
    action = {"prefetch": prefetch, "verify": verify}[sys.argv[1]]
    action(Path("feeds"), pinned(Path("feeds.conf").read_text()))
