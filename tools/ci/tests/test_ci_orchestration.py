#!/usr/bin/env python3
"""Guard parallel builds, complete test coverage and per-package publication."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"


def workflow(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def release_upload_step():
    return workflow("build.yml").split(
        "      - name: Upload package to release\n", 1
    )[1].split("\n      - name:", 1)[0]


class TestCIOrchestration(unittest.TestCase):
    def test_checks_remain_independent_of_package_publication(self):
        ci = workflow("ci.yml")
        jobs = (
            ("frontend_assets", "build-frontend.yml"),
            ("backend", "check-c.yml"),
            ("netfilter", "check-netfilter.yml"),
            ("package_contracts", "check-packaging.yml"),
            ("packages", "build.yml"),
        )
        packages = ci.split("  packages:\n", 1)[1]
        for job, source in jobs:
            self.assertIn(f"  {job}:\n", ci)
            self.assertIn(f"uses: ./.github/workflows/{source}", ci)
        self.assertEqual(
            [line.strip() for line in packages.splitlines() if line.strip().startswith("needs:")],
            ["needs: frontend_assets"],
        )
        self.assertNotIn("  publish:\n", ci)
        self.assertNotIn("gh release upload", ci)
        self.assertIn("contents: write", packages)
        self.assertEqual(ci.count("contents: write"), 1)
        build = workflow("build.yml")
        matrix_job = build.split("  build:\n", 1)[1]
        self.assertIn("contents: write", matrix_job)
        self.assertIn("fail-fast: false", matrix_job)
        self.assertIn("needs: prepare", matrix_job)
        self.assertIn("  pull_request:", ci)
        self.assertIn("  release:", ci)
        self.assertIn("  workflow_dispatch:", ci)

    def test_children_do_not_race_or_cancel_their_caller(self):
        ci = workflow("ci.yml")
        self.assertIn("cancel-in-progress: true", ci)
        for name in (
            "check-c.yml", "check-netfilter.yml",
            "check-packaging.yml", "build.yml", "build-frontend.yml",
        ):
            content = workflow(name)
            self.assertIn("  workflow_call:", content)
            self.assertNotIn("  pull_request:", content)
            self.assertNotIn("  push:", content)
            self.assertNotIn("cancel-in-progress: true", content)
        self.assertNotIn("  release:", workflow("build.yml"))
        self.assertNotIn("  workflow_dispatch:", workflow("build.yml"))

    def test_packages_remain_downloadable_from_pr(self):
        build = workflow("build.yml")
        self.assertIn("Upload package artifact 1", build)
        self.assertIn("actions/upload-artifact@v6", build)
        upload = build.split("      - name: Upload package artifact 1\n", 1)[1].split("\n      - name:", 1)[0]
        self.assertNotIn("github.event_name", upload)
        self.assertIn("steps.package_outputs.outputs.package_1_path != ''", upload)
        self.assertIn("if-no-files-found: error", build)

    def test_real_emulator_runs_for_pr_and_push(self):
        build = workflow("build.yml")
        mode = "(github.event_name == 'push' || github.event_name == 'pull_request')"
        gate = build.split("RUN_OPENWRT: ", 1)[1].splitlines()[0]
        self.assertIn(mode, gate)
        self.assertIn("matrix.cudy_model != ''", gate)
        runner = build.split("  build:\n", 1)[1].split("runs-on: ", 1)[1].split("permissions:", 1)[0]
        self.assertIn(mode, runner)
        self.assertIn("&& (matrix.kn_model != '' || matrix.cudy_model != '')", runner)
        self.assertIn("&& 'ubuntu-26.04' || 'ubuntu-24.04'", runner)
        both = "env.RUN_OPENWRT == 'true' || env.RUN_KEENETIC == 'true'"
        self.assertIn("submodules: ${{ " + both + " }}", build)
        self.assertIn("if: " + both + "\n        uses: ./src/frontend", build)
        self.assertEqual(build.count("if: " + both), 2)
        self.assertEqual(build.count("if: env.RUN_OPENWRT == 'true'"), 5)
        self.assertIn("--baseline-package", build)
        self.assertIn("--bootstrap-package", build)
        self.assertIn("tools/ci/router-emulator-smoke.py", build)
        self.assertIn("Prepare published baseline and current WebUI update candidate", build)
        self.assertIn("--baseline-release", build)
        self.assertIn("tools/ci/router_emulator_updates.py", build)
        # A fabricated old release can hide compatibility bugs. Repacking is
        # allowed only for the deliberate failing-hook package, after a real
        # published baseline and a freshly SDK-built candidate were selected.
        prepare = build.split("      - name: Prepare published baseline and current WebUI update candidate\n", 1)[1].split("\n      - name:", 1)[0]
        self.assertNotIn("tools/ci/build-upgrade-fixture.py", prepare)
        self.assertIn("--hook-failure-package", build)
        self.assertIn('"$test_root/hook-failure-package.json" --hook-failure', build)
        self.assertIn('"$SDK_DIR/staging_dir/host/bin/fakeroot" python3 tools/ci/build-upgrade-fixture.py', build)
        self.assertNotIn('            fakeroot python3 tools/ci/build-upgrade-fixture.py', build)
        for kind, version in (("bootstrap", "999.999.998"), ("signed", "999.999.999")):
            self.assertIn(f'--output "$test_root/candidate-{kind}" --version {version} --revision 1', prepare)
            self.assertIn(f'"$test_root/candidate-{kind}"/mt-c_{version}-*."$PACKAGE_EXT"', prepare)
        self.assertIn("PRESET: cudy-${{ matrix.cudy_model }}", build)
        self.assertIn("PROFILE: cudy_${{ matrix.cudy_model }}", build)
        self.assertNotIn("matrix.openwrt_version ==", build)
        self.assertNotIn("playwright install", build)
        self.assertIn("command -v google-chrome || command -v chromium", build)
        self.assertIn('echo "CHROME_PATH=$chrome_path" >> "$GITHUB_ENV"', build)
        self.assertIn("Upload router-emulator smoke evidence", build)

    def test_emulators_run_in_the_matching_package_job_without_matrix_barrier(self):
        build = workflow("build.yml")
        self.assertNotIn("needs: build", build)
        self.assertNotIn("  keenetic:\n", build)
        gate = build.split("RUN_KEENETIC: ", 1)[1].splitlines()[0]
        self.assertIn("(github.event_name == 'push' || github.event_name == 'pull_request')", gate)
        self.assertIn("matrix.kn_model != ''", gate)
        tests = build.split("      - name: Upload package artifact 1\n", 1)[1].split(
            "      - name: Upload package to release\n", 1
        )[0]
        self.assertNotIn("actions/download-artifact", tests)
        self.assertNotIn("secrets.", tests)
        self.assertNotIn("continue-on-error", tests)
        self.assertNotIn("spatiumstas/action-router-emulator@", build)
        self.assertIn("uses: ./.github/actions/start-keenetic", tests)
        self.assertIn("model: ${{ matrix.kn_model }}", tests)
        self.assertIn("fip-url: ${{ matrix.kn_fip }}", tests)
        self.assertIn("KN_TARGET: ${{ matrix.name }}", tests)
        self.assertIn('--suffix "entware_${KN_TARGET}.ipk"', tests)
        action = (ROOT / ".github/actions/start-keenetic/action.yml").read_text(encoding="utf-8")
        self.assertRegex(action, r"spatiumstas/action-router-emulator@[a-f0-9]{40}\b")
        self.assertIn("preset: keenetic-kn-${{ inputs.model }}", action)
        for output in ("ssh-key", "ssh-port"):
            ref = "${{ steps.router.outputs." + output + " }}"
            self.assertIn("value: " + ref, action)
            self.assertIn(ref, tests)
        self.assertEqual(tests.count("if: env.RUN_KEENETIC == 'true'"), 2)
        self.assertIn("PACKAGE: ${{ steps.package_outputs.outputs.package_1_path }}", tests)
        self.assertIn('python3 tools/ci/keenetic_feed.py node tools/ci/keenetic-smoke.mjs '
                      '.build/keenetic/baseline.ipk "$PACKAGE"', tests)
        self.assertIn("test_keenetic_feed.py", workflow("check-packaging.yml"))
        self.assertIn("tools/ci/router-emulator-smoke.py", tests)

    def test_declared_matrix_cannot_succeed_without_a_package(self):
        build = workflow("build.yml")
        self.assertIn("tools/ci/build-matrix.py", build)
        self.assertIn('--summary "$GITHUB_STEP_SUMMARY"', build)
        self.assertNotIn("  discover:", build)
        self.assertNotIn("expected_absent", build)
        self.assertNotIn("sdk_available=false", build)
        self.assertNotIn("SNAPSHOT_ONLY_ARCHS", build)
        self.assertIn("a supported combination must produce the correct package", build)
        self.assertIn("No SDK selected for the declared target", build)

    def test_each_platform_checks_binary_and_package_identity(self):
        build = workflow("build.yml")
        for platform in ("entware", "openwrt"):
            self.assertIn(f"tools/ci/check-package-elf.py --platform {platform}", build)
        self.assertIn('--expected-architecture "${{ matrix.entware_arch }}"', build)
        self.assertEqual(build.count('--expected-architecture "${{ matrix.name }}"'), 1)
        self.assertIn('tools/ci/check-openwrt-ipk-scripts.sh "$package" "${{ matrix.name }}"', build)
        self.assertIn('--apk-tool "$sdk_dir/staging_dir/host/bin/apk"', build)
        contracts = workflow("check-packaging.yml")
        for test in ("test_package_elf.py", "test_build_matrix.py", "test_openwrt_package_identity.py"):
            self.assertIn(test, contracts)

    def test_keenetic_matrix_rows_validate_native_package_architecture(self):
        # Real SDK results keep the native package Architecture even though
        # the artifact name and compiled feature selection use the _kn flavor.
        # Execute the workflow's actual checker call on IPK fixtures with
        # that observed metadata, rather than only asserting a YAML string.
        spec = importlib.util.spec_from_file_location(
            "entware_ipk_fixture", ROOT / "tools/ci/tests/test_entware_ipk.py"
        )
        fixture_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture_module)
        fixture = fixture_module.EntwareIPKTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        matrix = json.loads(subprocess.check_output(
            [sys.executable, str(ROOT / "tools/ci/build-matrix.py")], text=True,
        ))
        keenetic = [row for row in matrix if row["platform"] == "entware" and row["name"].endswith("_kn")]
        self.assertTrue(keenetic)
        build = workflow("build.yml")
        start = build.index("            python3 tools/ci/check-entware-ipk.py")
        command = textwrap.dedent(build[start:build.index("\n\n", start)])
        for row in keenetic:
            with self.subTest(target=row["name"]):
                self.assertEqual(row["entware_arch"], row["name"].removesuffix("_kn"))
                fixture.create_package(architecture=row["entware_arch"])
                original = fixture.input.read_bytes()
                script = command
                for key, value in row.items():
                    script = script.replace("${{ matrix." + key + " }}", value)
                result = subprocess.run(
                    ["bash", "-eu", "-c", script], cwd=ROOT,
                    env={**os.environ, "package": str(fixture.input)},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(fixture.input.read_bytes(), original)


    def test_real_emulator_evidence_is_retained_for_success_and_failure(self):
        netfilter = workflow("check-netfilter.yml")
        nf_upload = netfilter.split(
            "      - name: Preserve failing test logs\n", 1
        )[1]
        self.assertIn("        if: failure()\n", nf_upload)
        self.assertIn("name: netfilter-recovery-legacy-nft", nf_upload)
        self.assertIn("path: src/backend-c/recovery-*.log", nf_upload)

        build = workflow("build.yml")
        em_upload = build.split(
            "      - name: Upload router-emulator smoke evidence\n", 1
        )[1].split("\n      - name:", 1)[0]
        self.assertIn("        if: always() && !cancelled() &&", em_upload)
        self.assertIn("router-emulator-smoke-", em_upload)
        self.assertIn("retention-days: 7", em_upload)
        self.assertIn("baseline-release.json", em_upload)
        self.assertIn("hook-failure-package.json", em_upload)
        self.assertIn("/work/logs/", em_upload)
        self.assertNotIn("/update-fixture/", em_upload)
        self.assertNotIn("update-signing.key", em_upload)

        package_upload = build.split(
            "      - name: Upload package artifact 1\n", 1
        )[1].split("\n      - name:", 1)[0]
        self.assertNotIn("if: failure()", package_upload)
        self.assertIn("actions/upload-artifact@v6", package_upload)
        self.assertIn("if-no-files-found: error", package_upload)

    def test_entware_registry_contract_is_still_checked(self):
        self.assertIn("test_ghcr_login.py", workflow("check-packaging.yml"))
        self.assertIn("Authenticate Entware builder registry", workflow("build.yml"))

    def test_all_release_packages_are_signed_before_upload(self):
        ci, build = workflow("ci.yml"), workflow("build.yml")
        release = "(github.event_name == 'release' || github.event_name == 'workflow_dispatch')"
        self.assertIn(f"{release} && secrets.BUILD_KEY_APK_SEC || ''", ci)
        self.assertEqual(build.count("secrets.BUILD_KEY_APK_SEC"), 1)
        signing = build.split("      - name: Sign and verify release package\n")[1].split("\n      - name:", 1)[0]
        self.assertIn(f"if: github.event_name == 'release' || github.event_name == 'workflow_dispatch'", signing)
        self.assertIn("BUILD_KEY_APK_SEC: ${{ secrets.BUILD_KEY_APK_SEC }}", signing)
        self.assertIn("PACKAGE: ${{ steps.package_outputs.outputs.package_1_path }}", signing)
        self.assertIn('python3 tools/ci/sign_release.py "$PACKAGE" --channel "$channel"', signing)
        self.assertIn('--release-tag "$RELEASE_TAG"', signing)
        self.assertIn("gh api --header 'Accept: application/vnd.github+json'", signing)
        self.assertIn("if [ '${{ matrix.package_ext }}' = apk ]", signing)
        self.assertNotIn("continue-on-error", signing)
        self.assertLess(build.index("tools/ci/check-openwrt-apk.py"), build.index(signing))
        for upload in ("Upload package artifact 1", "Upload package to release"):
            self.assertLess(build.index(signing), build.index(upload))
        release_upload = build.split("      - name: Upload package to release\n")[1]
        self.assertIn('gh release upload "$RELEASE_TAG" "$PACKAGE" "$MANIFEST" "$SIGNATURE"', release_upload)

    def test_update_verification_key_and_tool_are_packaged(self):
        public_key = ROOT / "files/common/usr/share/magitrickle/keys/magitrickle.pem"
        self.assertIn("BEGIN PUBLIC KEY", public_key.read_text())
        root_make = (ROOT / "Makefile").read_text()
        self.assertIn("openssl-util", root_make)
        for relative, destination in (
            ("tools/ci/openwrt-package/Makefile", "/usr/share/magitrickle/keys/magitrickle.pem"),
            ("tools/ci/entware-package/Makefile", "/opt/usr/share/magitrickle/keys/magitrickle.pem"),
        ):
            recipe = (ROOT / relative).read_text()
            self.assertIn("+openssl-util", recipe)
            self.assertIn(destination, recipe)
        self.assertNotIn("/etc/apk/keys/magitrickle.pem",
                         (ROOT / "tools/ci/openwrt-package/Makefile").read_text())

    def test_release_apk_signing_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "mt-c.apk"
            package.write_bytes(b"original SDK package")
            tool = Path(directory) / "apk"
            tool.write_text("""#!/bin/sh
set -eu
test -z "${BUILD_KEY_APK_SEC+x}"
case "$1" in
  adbsign) echo signed >> "$6" ;;
  --keys-dir) test -s "$2/magitrickle.pem" && test "$3" = verify && echo rejected && exit 1 ;;
esac
""")
            tool.chmod(0o700)
            for secret in ("", "test-only-private-key"):
                with self.subTest(key_present=bool(secret)):
                    result = subprocess.run(
                        [sys.executable, ROOT / "tools/ci/sign_apk.py", tool, package],
                        env={**os.environ, "BUILD_KEY_APK_SEC": secret},
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    if secret:
                        self.assertIn("rejected", result.stdout)
                        self.assertNotIn(secret, result.stdout + result.stderr)
                    else:
                        self.assertIn("BUILD_KEY_APK_SEC is required", result.stderr)
                    self.assertEqual(package.read_bytes(), b"original SDK package")
                    self.assertEqual(set(Path(directory).iterdir()), {tool, package})

    def test_manifest_signing_is_atomic_on_verification_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "mt-c_1.2.3-1_entware_aarch64-3.10.ipk"
            package.write_bytes(b"original package")
            tool = root / "openssl"
            tool.write_text("""#!/bin/sh
set -eu
case " $* " in
  *" -sign "*)
    while [ "$1" != -out ]; do shift; done
    printf signature > "$2"
    ;;
  *" -verify "*) exit 1 ;;
  *) exit 2 ;;
esac
""")
            tool.chmod(0o700)
            result = subprocess.run(
                [sys.executable, ROOT / "tools/ci/sign_release.py", package,
                 "--channel", "stable", "--release-tag", "1.2.3"],
                env={**os.environ, "PATH": str(root), "BUILD_KEY_APK_SEC": "test-only-private-key"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(package.read_bytes(), b"original package")
            self.assertFalse((root / (package.name + ".manifest")).exists())
            self.assertFalse((root / (package.name + ".manifest.sig")).exists())

    def test_release_manifest_binds_final_asset_identity_and_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "mt-c_1.2.3-r2_openwrt-25.12.6_aarch64_cortex-a53.apk"
            package.write_bytes(b"final signed APK bytes")
            tool = root / "openssl"
            tool.write_text("""#!/bin/sh
set -eu
case " $* " in
  *" -sign "*) while [ "$1" != -out ]; do shift; done; printf signature > "$2" ;;
  *" -verify "*) exit 0 ;;
  *) exit 2 ;;
esac
""")
            tool.chmod(0o700)
            result = subprocess.run(
                [sys.executable, ROOT / "tools/ci/sign_release.py", package,
                 "--channel", "preview", "--release-tag", "1.2.3-rev2",
                 "--apk-tool", "/bin/true"],
                env={**os.environ, "PATH": str(root), "BUILD_KEY_APK_SEC": "test-only-private-key"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            manifest = (root / (package.name + ".manifest")).read_text()
            for line in ("project=MagiTrickle/mt-c", "channel=preview", "version=1.2.3",
                         "revision=2", "platform=openwrt", "firmware=openwrt-25.12.6",
                         "target=aarch64_cortex-a53", "architecture=aarch64_cortex-a53",
                         "format=apk", f"asset={package.name}"):
                self.assertIn(line + "\n", manifest)
            self.assertIn(f"size={package.stat().st_size}\n", manifest)
            self.assertIn(f"sha256={hashlib.sha256(package.read_bytes()).hexdigest()}\n", manifest)

    def test_release_upload_follows_each_packages_own_checks(self):
        ci = workflow("ci.yml")
        self.assertIn("Existing release tag to rebuild and populate", ci)
        packages = ci.split("  packages:\n", 1)[1]
        self.assertIn("release_tag: ${{ github.event.release.tag_name || inputs.release_tag || '' }}", packages)
        build = workflow("build.yml")
        inputs = build.split("jobs:\n", 1)[0]
        self.assertIn("      release_tag:\n", inputs)
        upload = release_upload_step()
        self.assertIn("if: github.event_name == 'release' || github.event_name == 'workflow_dispatch'", upload)
        self.assertIn("RELEASE_TAG: ${{ inputs.release_tag }}", upload)
        self.assertIn("PACKAGE: ${{ steps.package_outputs.outputs.package_1_path }}", upload)
        self.assertIn("GH_TOKEN: ${{ github.token }}", upload)
        for override in ("always()", "failure()", "cancelled()", "continue-on-error"):
            self.assertNotIn(override, upload)
        upload_position = build.index("      - name: Upload package to release\n")
        for check in (
            "tools/ci/check-package-elf.py --platform entware",
            "tools/ci/check-package-elf.py --platform openwrt",
            "tools/ci/check-entware-ipk.py",
            "tools/ci/check-openwrt-ipk-scripts.sh",
            "tools/ci/check-openwrt-apk.py",
            "Install and test IPK/APK in router emulator",
        ):
            self.assertLess(build.index(check), upload_position)


    def test_only_shared_version_resolution_fetches_history(self):
        assets = workflow("build-frontend.yml")
        version, bundle = assets.split("\n  bundle:\n", 1)
        self.assertIn("fetch-depth: 0", version)
        self.assertIn("fetch-tags: true", version)
        self.assertIn("_return_export_dynamic_env", version)
        for checkout in (workflow("build.yml"), bundle):
            self.assertNotIn("fetch-depth: 0", checkout)
            self.assertNotIn("_return_export_dynamic_env", checkout)
            self.assertIn("name: frontend-version", checkout)

    def test_every_package_uses_the_shared_platform_bundle(self):
        build = workflow("build.yml")
        self.assertNotIn("make build_frontend", build)
        self.assertIn("frontend-${{ endsWith(matrix.name, '_kn') && 'keenetic' || 'generic' }}", build)
        self.assertIn("name: frontend-version", build)
        self.assertIn("test -s src/frontend/dist/index.html", build)
        self.assertIn(". .build/package.env", build)
        assets = workflow("build-frontend.yml")
        self.assertIn("--${{ matrix.variant }}-frontend", assets)
        self.assertIn("_return_export_dynamic_env", assets)

    def test_webui_uses_the_pinned_submodule_and_both_c_targets(self):
        modules = (ROOT / ".gitmodules").read_text()
        self.assertIn("path = src/frontend", modules)
        self.assertIn("url = https://github.com/MagiTrickle/webui.git", modules)
        assets = workflow("build-frontend.yml")
        self.assertEqual(assets.count("submodules: true"), 1)
        self.assertIn("variant: generic\n            target: mt-c\n", assets)
        self.assertIn("variant: keenetic\n            target: mt-c-keenetic\n", assets)
        self.assertIn("target: ${{ matrix.target }}", assets)
        self.assertIn("reuse: true", assets)
        self.assertIn('make -C src/frontend set-version OUT_DIR="$PWD/$FRONTEND"', assets)
        self.assertNotIn("--remote", assets)

    def test_bundles_and_emulator_use_the_action_from_the_gitlink(self):
        for name in ("build.yml", "build-frontend.yml"):
            content = workflow(name)
            self.assertIn("uses: ./src/frontend\n", content)
            for duplicate in ("setup-bun", "bun install", "bun run build", "setup-node", "setup-deno", "npm ci", "npx "):
                self.assertNotIn(duplicate, content)

    def test_prerelease_after_history_rewrite(self):
        with tempfile.TemporaryDirectory(prefix="version-base-") as directory:
            def git(*args):
                subprocess.run(
                    ["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.invalid", *args],
                    cwd=directory, check=True, capture_output=True,
                )

            def metadata():
                result = subprocess.run(
                    ["make", "-s", "-f", str(ROOT / "Makefile"), "_return_export_dynamic_env"],
                    cwd=directory, check=True, capture_output=True, text=True,
                )
                return dict(line.split("=", 1) for line in result.stdout.splitlines())

            git("init", "--quiet", "-b", "main")
            source = Path(directory) / "source"
            source.write_text("released")
            git("add", "source")
            git("commit", "-m", "published")
            git("tag", "0.9.3")
            # Same files, different commit ID. This checkout is not a release.
            git("commit", "--amend", "-m", "rewritten")
            self.assertEqual(metadata()["PKG_VERSION_PRERELEASE"], "0.9.4")
            source.write_text("new work")
            git("commit", "-am", "development")
            # A larger tag on unrelated content must not set the version.
            git("checkout", "--orphan", "other")
            source.write_text("unrelated")
            git("commit", "-am", "unrelated")
            self.assertEqual(metadata()["PKG_VERSION_PRERELEASE"], "0.0.0")
            git("tag", "9.9.9")
            git("checkout", "main")
            env = metadata()
            self.assertEqual(env["TAG"], "''")
            self.assertRegex(env["PKG_VERSION"], r"^0\.9\.4~git[0-9]{14}\.[0-9a-f]+$")
            self.assertRegex(env["PKG_VERSION_APK"], r"^0\.9\.4_pre[0-9]{14}$")

            git("tag", "-a", "0.9.4-rev2", "-m", "next release")
            env = metadata()
            self.assertEqual((env["PKG_VERSION"], env["PKG_REVISION"]), ("0.9.4", "2"))
            git("commit", "--amend", "-m", "rewritten next release")
            self.assertEqual(metadata()["PKG_VERSION_PRERELEASE"], "0.9.5")
            git("tag", "0.9.5")
            git("commit", "--allow-empty", "-m", "next development")
            self.assertEqual(metadata()["PKG_VERSION_PRERELEASE"], "0.9.6")

    def test_release_source_guard_rejects_a_different_or_missing_tag(self):
        assets = workflow("build-frontend.yml")
        step = assets.split("      - name: Verify release source\n", 1)[1].split(
            "      - name: Resolve shared build metadata", 1
        )[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        self.assertIn("github.event.release.tag_name || inputs.release_tag", step)
        self.assertIn("release_tag: ${{ inputs.release_tag || '' }}", workflow("ci.yml"))
        with tempfile.TemporaryDirectory(prefix="release-source-") as directory:
            def git(*args):
                return subprocess.run(
                    ["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.invalid", *args],
                    cwd=directory, check=True, capture_output=True, text=True
                )
            git("init", "--quiet")
            git("commit", "--allow-empty", "--quiet", "-m", "tagged source")
            git("tag", "old-release")
            git("commit", "--allow-empty", "--quiet", "-m", "current source")
            git("tag", "current-release")
            for tag, succeeds in (("current-release", True), ("old-release", False), ("missing-release", False), ("", False)):
                with self.subTest(tag=tag):
                    result = subprocess.run(
                        ["bash", "-e", "-c", script], cwd=directory,
                        env={**os.environ, "RELEASE_TAG": tag}, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)


class TestReleaseUploadCommand(unittest.TestCase):
    """Execute the actual workflow shell without making a GitHub request."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="release-upload-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.calls = self.directory / "calls.jsonl"
        executable = self.directory / "gh"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "with open(os.environ['UPLOAD_CALLS'], 'a') as calls:\n"
            "    calls.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "raise SystemExit(int(os.environ.get('UPLOAD_EXIT_CODE', '0')))\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)
        self.script = textwrap.dedent(release_upload_step().split("        run: |\n", 1)[1])
        self.env = {
            **os.environ,
            "PATH": f"{self.directory}{os.pathsep}{os.environ['PATH']}",
            "UPLOAD_CALLS": str(self.calls),
            "GH_TOKEN": "test-token",
            "GITHUB_REPOSITORY": "owner/repository",
            "RELEASE_TAG": "0.8.7.6",
        }

    def run_upload(self, package, **env):
        return subprocess.run(
            ["bash", "-e", "-c", self.script], cwd=self.directory,
            env={**self.env, "PACKAGE": str(package), "MANIFEST": f"{package}.manifest",
                 "SIGNATURE": f"{package}.manifest.sig", **env},
            capture_output=True, text=True, timeout=10,
        )

    def make_signed_fixture(self, package):
        package.write_bytes(b"checked package")
        Path(f"{package}.manifest").write_bytes(b"manifest")
        Path(f"{package}.manifest.sig").write_bytes(b"signature")

    def upload_calls(self):
        if not self.calls.exists():
            return []
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def test_uploads_only_its_own_package_and_companions_and_allows_replacement(self):
        # A second package in the same directory must never be uploaded by
        # this matrix job. Spaces remain within their original arguments.
        (self.directory / "unrelated.ipk").write_bytes(b"another architecture")
        for extension in ("ipk", "apk"):
            with self.subTest(extension=extension):
                package = self.directory / f"mt-c package.{extension}"
                self.make_signed_fixture(package)
                tag = f"release tag {extension}"
                for _ in range(2):
                    result = self.run_upload(package, RELEASE_TAG=tag)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                expected = [
                    "release", "upload", tag, str(package),
                    f"{package}.manifest", f"{package}.manifest.sig",
                    "--repo", "owner/repository", "--clobber",
                ]
                self.assertEqual(self.upload_calls()[-2:], [expected, expected])

    def test_missing_tag_or_missing_or_empty_package_never_calls_github(self):
        package = self.directory / "valid.ipk"
        self.make_signed_fixture(package)
        empty = self.directory / "empty.apk"
        self.make_signed_fixture(empty)
        empty.write_bytes(b"")
        for filename, tag in (
            (package, ""),
            (self.directory / "missing.ipk", "0.8.7.6"),
            (empty, "0.8.7.6"),
            ("", "0.8.7.6"),
        ):
            with self.subTest(package=str(filename), tag=tag):
                result = self.run_upload(filename, RELEASE_TAG=tag)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.upload_calls(), [])

    def test_missing_or_empty_companion_prevents_upload(self):
        package = self.directory / "checked.ipk"
        for suffix in (".manifest", ".manifest.sig"):
            self.make_signed_fixture(package)
            companion = Path(f"{package}{suffix}")
            companion.write_bytes(b"")
            self.assertNotEqual(self.run_upload(package).returncode, 0)
            companion.unlink()
            self.assertNotEqual(self.run_upload(package).returncode, 0)
        self.assertEqual(self.upload_calls(), [])

    def test_upload_failure_fails_the_package_job(self):
        package = self.directory / "checked.apk"
        self.make_signed_fixture(package)
        result = self.run_upload(package, UPLOAD_EXIT_CODE="27")
        self.assertEqual(result.returncode, 27, result.stdout + result.stderr)
        self.assertEqual(len(self.upload_calls()), 1)


if __name__ == "__main__":
    unittest.main()
