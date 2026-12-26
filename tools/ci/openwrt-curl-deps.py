#!/usr/bin/env python3
"""Use the SDK's default curl graph only when the extra variant is isolated."""
from pathlib import Path
import re
import subprocess
import sys


def default_curl_deps():
    config = set(Path(".config").read_text().splitlines())
    required = {"CONFIG_PACKAGE_libcurl=m", "CONFIG_PACKAGE_libcurl-gnutls=m", "CONFIG_LIBCURL_MBEDTLS=y"}
    if not required.issubset(config):
        return None

    # The SDK combines dependencies across all variants of a source recipe.
    metadata = Path("tmp/.packageinfo").read_text()
    default, count = re.subn(r"(?ms)^Package: libcurl-gnutls\n.*?^@@\n", "", metadata)
    graph = Path("tmp/.packagedeps").read_text()
    root = "$(curdir)/feeds/packages/curl/"
    if count != 1 or graph.count(root + "variants += ") != 2:
        return None

    # Only the sibling's registration and unconditional dependencies may disappear.
    prefix = root + "compile += "
    line, = (line for line in graph.splitlines() if line.startswith(prefix))
    extra = ("$(curdir)/feeds/base/zlib/compile $(curdir)/feeds/packages/gnutls/compile "
             "$(curdir)/feeds/packages/libidn2/compile ")
    if line.count(extra) != 1:
        return None
    reduced = line.replace(extra, "")
    deps = reduced.removeprefix(prefix).strip()
    if not deps:
        return None
    for lib in ("mbedtls", "zlib"):
        flag = "CONFIG_LIBCURL_" + lib.upper()
        edge = f"$(if $({flag}),$(curdir)/feeds/base/{lib}/compile)"
        if flag + "=y" in config and f" {edge} " not in f" {deps} ":
            return None

    expected = graph.replace(line, reduced)
    for entry in ("package-$(CONFIG_PACKAGE_libcurl-gnutls) += feeds/packages/curl\n",
                  root + "variants += $(if $(CONFIG_PACKAGE_libcurl-gnutls),gnutls)\n"):
        if expected.count(entry) != 1:
            return None
        expected = expected.replace(entry, "")
    actual = subprocess.check_output(
        ["./scripts/package-metadata.pl", "mk", "/dev/stdin"], input=default, text=True,
    )
    if actual == expected:
        return deps


if __name__ == "__main__":
    try:
        deps = default_curl_deps()
    except (OSError, ValueError, subprocess.CalledProcessError):
        sys.exit(1)
    if not deps:
        sys.exit(1)
    print(deps)
