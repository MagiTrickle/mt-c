#!/usr/bin/env python3
"""Run the Keenetic init script with isolated process-command fixtures.

Its PATH redirects process, firewall and module commands to fixtures.
They record service actions without inspecting or signalling host services.
The sleep and uptime fixtures make the production polling loops run quickly.
"""

import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[3]
INIT = ROOT / "files/entware_kn/etc/init.d/S99magitrickle"


class EntwareInitTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="mt-c-kn-init-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.addCleanup((self.directory / "finished").touch)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        tables = '''#!/bin/sh
[ "$*" = "-t raw_out -S POSTROUTING" ] || exit 2
[ -f "$ENTWARE_INIT_TEST_ROOT/${0##*/}" ]
'''
        scripts = {
            "iptables": tables,
            "ip6tables": tables,
            "insmod": '''#!/bin/sh
[ "${1##*/}" = ip6table_raw.ko ] && [ -f "$ENTWARE_INIT_TEST_ROOT/module" ] || exit 1
touch "$ENTWARE_INIT_TEST_ROOT/ip6tables"
''',
            "pidof": '''#!/bin/sh
[ "$1" = magitrickled ] || exit 2
[ -f "$ENTWARE_INIT_TEST_ROOT/running" ] || exit 1
if [ -f "$ENTWARE_INIT_TEST_ROOT/stopping" ] &&
   [ "$(cat "$ENTWARE_INIT_TEST_ROOT/clock")" -ge "${ENTWARE_INIT_REPLACED_AT:-9999}" ]; then
    echo 4243
    exit 0
fi
printf '4242\\n'
''',
            "killall": '''#!/bin/sh
[ "$1" = magitrickled ] || exit 2
printf 'stop\\n' >> "$ENTWARE_INIT_TEST_ROOT/actions"
[ "${ENTWARE_INIT_STOP_FAIL:-0}" = 1 ] && exit 1
if [ -n "$ENTWARE_INIT_STOP_AT" ]; then
    touch "$ENTWARE_INIT_TEST_ROOT/stopping"
    exit 0
fi
rm -f "$ENTWARE_INIT_TEST_ROOT/running"
''',
            "magitrickled": '''#!/bin/sh
printf 'start\\n' >> "$ENTWARE_INIT_TEST_ROOT/actions"
echo "$MT_KN_EGRESS_GUARD" > "$ENTWARE_INIT_TEST_ROOT/guard"
printf '%s\\n' "$@" > "$ENTWARE_INIT_TEST_ROOT/daemon-args"
[ "${ENTWARE_INIT_DAEMON_FAIL:-0}" = 1 ] && exit 1
touch "$ENTWARE_INIT_TEST_ROOT/running"
while [ -d "$ENTWARE_INIT_TEST_ROOT" ] && [ ! -f "$ENTWARE_INIT_TEST_ROOT/finished" ]; do
    /bin/sleep 0.05
done
''',
            "cut": '''#!/bin/sh
clock="$ENTWARE_INIT_TEST_ROOT/clock"
uptime=$(cat "$clock")
printf '%s\\n' "$uptime"
''',
            "socat": '''#!/bin/sh
request=$(mktemp "$ENTWARE_INIT_TEST_ROOT/request.XXXXXX") || exit 2
cat > "$request"
[ -f "$ENTWARE_INIT_TEST_ROOT/running" ] || exit 1
printf 'probe\\n' >> "$ENTWARE_INIT_TEST_ROOT/actions"
uptime=$(cat "$ENTWARE_INIT_TEST_ROOT/clock")
if [ "$uptime" -lt "${ENTWARE_INIT_SOCKET_AT:-0}" ]; then
    exit 1
elif [ "$uptime" -lt "${ENTWARE_INIT_READY_AT:-301}" ]; then
    printf 'HTTP/1.1 503 Service Unavailable\\r\\n'
else
    printf 'HTTP/1.1 %s\\r\\n' "${ENTWARE_INIT_HTTP_STATUS:-204 No Content}"
fi
''',
            "logger": "#!/bin/sh\nexit 0\n",
            "precmd": '''#!/bin/sh
printf 'precmd\\n' >> "$ENTWARE_INIT_TEST_ROOT/actions"
''',
            "postcmd": '''#!/bin/sh
printf 'postcmd\\n' >> "$ENTWARE_INIT_TEST_ROOT/actions"
''',
            "preargs": '''#!/bin/sh
printf 'preargs\\n' >> "$ENTWARE_INIT_TEST_ROOT/actions"
exec "$@"
''',
            "sleep": '''#!/bin/sh
clock="$ENTWARE_INIT_TEST_ROOT/clock"
printf '%s\\n' "$(( $(cat "$clock") + ${ENTWARE_INIT_CLOCK_STEP:-1} ))" > "$clock"
if [ -d "$ENTWARE_INIT_TEST_ROOT/fdinfo" ]; then
    now=$(cat "$clock")
    pos=1024
    if [ -f "$ENTWARE_INIT_TEST_ROOT/advance" ]; then
        until_clock=${ENTWARE_INIT_STALL_AT:-9999}
        pos=$(( (now < until_clock ? now : until_clock) * 1024 ))
    fi
    printf 'pos: %s\\nflags: 0\\n' "$pos" > "$ENTWARE_INIT_TEST_ROOT/fdinfo/8"
    if [ "$now" -ge "${ENTWARE_INIT_CLOSE_CONFIG_AT:-9999}" ]; then
        rm -f "$ENTWARE_INIT_TEST_ROOT/fd/8"
    fi
    if [ "${ENTWARE_INIT_INDEX_GROWING:-0}" = 1 ]; then
        printf 'Name: magitrickled\\nVmRSS:\\t %s kB\\n' "$((now * 128))" > "$ENTWARE_INIT_TEST_ROOT/status"
    fi
fi
if [ -f "$ENTWARE_INIT_TEST_ROOT/stopping" ] &&
   [ -S "$ENTWARE_INIT_TEST_ROOT/routing.sock" ] &&
   [ "$(cat "$clock")" -ge "${ENTWARE_INIT_UNLINK_AT:-9999}" ]; then
    mv "$ENTWARE_INIT_TEST_ROOT/routing.sock" "$ENTWARE_INIT_TEST_ROOT/closed.sock"
fi
if [ -f "$ENTWARE_INIT_TEST_ROOT/stopping" ] &&
   [ "$(cat "$clock")" -ge "$ENTWARE_INIT_STOP_AT" ]; then
    rm -f "$ENTWARE_INIT_TEST_ROOT/running" "$ENTWARE_INIT_TEST_ROOT/stopping"
    if [ -S "$ENTWARE_INIT_TEST_ROOT/closed.sock" ]; then
        mv "$ENTWARE_INIT_TEST_ROOT/closed.sock" "$ENTWARE_INIT_TEST_ROOT/routing.sock"
    fi
fi
if [ -S "$ENTWARE_INIT_TEST_ROOT/pending.sock" ] &&
   [ "$(cat "$clock")" -ge "$ENTWARE_INIT_BIND_AT" ]; then
    mv "$ENTWARE_INIT_TEST_ROOT/pending.sock" "$ENTWARE_INIT_TEST_ROOT/routing.sock"
fi
# The regression reproducer can stop the daemon while the former detached
# boot worker sleeps, then release its next iteration without a timing race.
if [ "${ENTWARE_INIT_HOLD_RETRY_SLEEP:-0}" = 1 ] && [ "$1" = 5 ]; then
    while [ -d "$ENTWARE_INIT_TEST_ROOT" ] && [ ! -f "$ENTWARE_INIT_TEST_ROOT/release-retry" ]; do
        /bin/sleep 0.01
    done
fi
exec /bin/sleep 0.02
''',
        }
        for name, body in scripts.items():
            path = self.bin / name
            path.write_text(body)
            path.chmod(0o755)

        path_assignment = "PATH=" + shlex.quote(str(self.bin) + ":/usr/bin:/bin")
        script, count = re.subn(r"^PATH=.*$", path_assignment,
                                INIT.read_text(), count=1, flags=re.MULTILINE)
        self.assertEqual(1, count, "test must isolate the init script's process commands")
        self.socket_path = self.directory / "routing.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(self.socket_path))
        script, count = re.subn(r"^SOCKET_PATH=.*$", "SOCKET_PATH=" + shlex.quote(str(self.socket_path)),
                                script, count=1, flags=re.MULTILINE)
        self.assertEqual(1, count)
        self.script = self.directory / "S99magitrickle"
        self.script.write_text(script)
        (self.directory / "clock").write_text("301\n")
        for file in ("actions", "iptables", "ip6tables"):
            (self.directory / file).touch()
        self.env = dict(os.environ, ENTWARE_INIT_TEST_ROOT=str(self.directory))
        self.env.pop("MT_KN_EGRESS_GUARD", None)
        self.env.pop("ENTWARE_INIT_STOP_FAIL", None)
        self.env.pop("ENTWARE_INIT_STOP_AT", None)
        self.env.pop("ENTWARE_INIT_READY_AT", None)
        self.env.pop("ENTWARE_INIT_CLOCK_STEP", None)
        self.env.pop("ENTWARE_INIT_DAEMON_FAIL", None)
        self.env.pop("ENTWARE_INIT_SOCKET_AT", None)
        self.env.pop("ENTWARE_INIT_HTTP_STATUS", None)
        self.env.pop("ENTWARE_INIT_HOLD_RETRY_SLEEP", None)
        self.env.pop("ENTWARE_INIT_UNLINK_AT", None)
        self.env.pop("ENTWARE_INIT_REPLACED_AT", None)
        self.env.pop("PRECMD", None)
        self.env.pop("POSTCMD", None)

    def service_action(self, action, *, running, stop_fails=False):
        if running:
            (self.directory / "running").touch()
        self.env["ENTWARE_INIT_STOP_FAIL"] = "1" if stop_fails else "0"
        result = subprocess.run(["/bin/sh", str(self.script), action],
                                env=self.env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=20)
        for request in self.directory.glob("request.*"):
            self.assert_netfilter_status_request(request.read_bytes())
        actions = (self.directory / "actions").read_text().splitlines()
        return result, actions

    def assert_netfilter_status_request(self, request):
        head, separator, body = request.partition(b"\r\n\r\n")
        self.assertEqual(b"\r\n\r\n", separator, "HTTP headers must end with CRLF CRLF")
        lines = head.split(b"\r\n")
        self.assertEqual(b"POST /api/v1/system/hooks/netfilterd HTTP/1.1", lines[0])
        headers = {}
        for line in lines[1:]:
            self.assertNotIn(b"\r", line, "HTTP headers must use CRLF line endings")
            self.assertNotIn(b"\n", line, "HTTP headers must use CRLF line endings")
            name, colon, value = line.partition(b":")
            self.assertEqual(b":", colon, "HTTP header is missing its colon")
            name = name.lower()
            self.assertNotIn(name, headers, "duplicate HTTP header")
            headers[name] = value.strip()
        self.assertEqual(b"localhost", headers.get(b"host"))
        self.assertEqual(b"application/json", headers.get(b"content-type"))
        self.assertEqual(b"close", headers.get(b"connection"))
        self.assertNotIn(b"transfer-encoding", headers)
        length = headers.get(b"content-length", b"")
        self.assertTrue(length.isdigit(), "Content-Length must be a byte count")
        self.assertEqual(len(body), int(length), "Content-Length must match the JSON bytes")
        self.assertEqual({"action": "status"}, json.loads(body))

    def restart(self, **kwargs):
        return self.service_action("restart", **kwargs)

    def test_guard_enabled_by_default_with_both_hooks(self):
        result, _ = self.service_action("start", running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("1", (self.directory / "guard").read_text().strip())

    def test_guard_loads_missing_module_on_restart(self):
        (self.directory / "ip6tables").unlink()
        (self.directory / "module").touch()
        result, _ = self.restart(running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("1", (self.directory / "guard").read_text().strip())

    def test_missing_hook_disables_guard_for_both_families(self):
        (self.directory / "iptables").unlink()
        result, _ = self.restart(running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("0", (self.directory / "guard").read_text().strip())

    def test_inherited_value_cannot_disable_supported_guard(self):
        self.env["MT_KN_EGRESS_GUARD"] = "0"
        result, _ = self.service_action("start", running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("1", (self.directory / "guard").read_text().strip())

    def test_inherited_value_cannot_force_unsupported_guard(self):
        (self.directory / "ip6tables").unlink()
        self.env["MT_KN_EGRESS_GUARD"] = "1"
        result, actions = self.restart(running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["stop", "start", "probe"], actions)
        self.assertEqual("0", (self.directory / "guard").read_text().strip())

    def test_failed_stop_cannot_report_restart_success_or_attempt_start(self):
        result, actions = self.restart(running=True, stop_fails=True)
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertEqual(["stop"], actions)
        self.assertTrue((self.directory / "running").exists())
        self.assertIn("failed", result.stdout)
        self.assertNotIn("already running", result.stdout)
        self.assertIn("cannot signal", result.stdout)
        self.assertEqual(301, int((self.directory / "clock").read_text()))

    def test_restart_waits_for_large_daemon_cleanup_before_starting(self):
        self.env["ENTWARE_INIT_STOP_AT"] = "342"
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "3"
        result, actions = self.restart(running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["stop", "start", "probe"], actions)
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 342)

    def test_accepted_signal_still_has_a_bounded_shutdown_deadline(self):
        self.env["ENTWARE_INIT_STOP_AT"] = "392"
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.restart(running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("shutdown timed out after 90s", result.stdout)
        self.assertEqual(["stop"], actions)
        self.assertEqual(391, int((self.directory / "clock").read_text()))
        self.assertTrue((self.directory / "running").exists())

    def test_closed_socket_gives_the_old_daemon_one_cleanup_window(self):
        self.env.update(ENTWARE_INIT_STOP_AT="421", ENTWARE_INIT_UNLINK_AT="331",
                        ENTWARE_INIT_CLOCK_STEP="15")
        result, actions = self.restart(running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["stop", "start", "probe"], actions)
        self.assertEqual(421, int((self.directory / "clock").read_text()))

    def test_cleanup_wait_still_expires_while_the_socket_is_absent(self):
        self.env.update(ENTWARE_INIT_STOP_AT="482", ENTWARE_INIT_UNLINK_AT="331",
                        ENTWARE_INIT_CLOCK_STEP="15")
        result, actions = self.restart(running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("shutdown timed out after 180s", result.stdout)
        self.assertEqual(["stop"], actions)
        self.assertEqual(481, int((self.directory / "clock").read_text()))

    def test_missing_socket_at_signal_time_is_not_shutdown_progress(self):
        self.socket_path.unlink()
        self.env.update(ENTWARE_INIT_STOP_AT="421", ENTWARE_INIT_CLOCK_STEP="15")
        result, actions = self.restart(running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("shutdown timed out after 90s", result.stdout)
        self.assertEqual(["stop"], actions)

    def test_replaced_process_cannot_extend_its_shutdown_wait(self):
        self.env.update(ENTWARE_INIT_STOP_AT="421", ENTWARE_INIT_UNLINK_AT="331",
                        ENTWARE_INIT_CLOCK_STEP="15", ENTWARE_INIT_REPLACED_AT="361")
        result, actions = self.restart(running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("shutdown timed out after 90s", result.stdout)
        self.assertEqual(["stop"], actions)

    def test_replacement_cannot_inherit_the_old_process_cleanup_window(self):
        self.env.update(ENTWARE_INIT_STOP_AT="451", ENTWARE_INIT_UNLINK_AT="331",
                        ENTWARE_INIT_CLOCK_STEP="15", ENTWARE_INIT_REPLACED_AT="406")
        result, actions = self.restart(running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertEqual(406, int((self.directory / "clock").read_text()))
        self.assertEqual(["stop"], actions)

    def test_successful_restart_stops_before_starting(self):
        result, actions = self.restart(running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["stop", "start", "probe"], actions)
        self.assertTrue((self.directory / "running").exists())

    def test_restart_of_stopped_service_starts_without_stop(self):
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["start", "probe"], actions)
        self.assertTrue((self.directory / "running").exists())

    def test_restart_waits_for_routing_after_process_appears(self):
        self.env["ENTWARE_INIT_READY_AT"] = "304"
        result, actions = self.restart(running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["stop", "start"], actions[:2])
        self.assertIn("probe", actions[2:])
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 304)

    def test_foreground_start_waits_for_routing(self):
        self.env["ENTWARE_INIT_READY_AT"] = "304"
        result, actions = self.service_action("start", running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("start", actions[0])
        self.assertIn("probe", actions)
        self.assertNotIn("stop", actions)
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 304)

    def test_start_waits_for_existing_process_without_launching_another(self):
        self.env["ENTWARE_INIT_READY_AT"] = "304"
        result, actions = self.service_action("start", running=True)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual({"probe"}, set(actions))
        self.assertIn("already running", result.stdout)
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 304)

    def test_explicit_restart_waits_during_early_boot(self):
        (self.directory / "clock").write_text("20\n")
        self.env["ENTWARE_INIT_READY_AT"] = "23"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("start", actions[0])
        self.assertIn("probe", actions)
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 23)

    def test_early_boot_start_waits_for_routing_without_a_retry_worker(self):
        (self.directory / "clock").write_text("20\n")
        self.env["ENTWARE_INIT_READY_AT"] = "23"
        result, actions = self.service_action("start", running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(1, actions.count("start"))
        self.assertIn("probe", actions)
        self.assertIn("done", result.stdout)
        self.assertNotIn("in loop", result.stdout)
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 23)
        self.assertLess(int((self.directory / "clock").read_text()), 80)

    def test_early_boot_start_honors_launch_arguments_and_hooks(self):
        (self.directory / "clock").write_text("20\n")
        self.env["ENTWARE_INIT_READY_AT"] = "20"
        self.env["PRECMD"] = str(self.bin / "precmd")
        self.env["POSTCMD"] = str(self.bin / "postcmd")
        self.script.write_text(self.script.read_text()
                               .replace('PREARGS=""', 'PREARGS="preargs"')
                               .replace('ARGS=""', 'ARGS="--config /test/config.yaml"'))
        result, actions = self.service_action("start", running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["precmd", "preargs", "start", "probe", "postcmd"], actions)
        self.assertEqual(["--config", "/test/config.yaml"],
                         (self.directory / "daemon-args").read_text().splitlines())

    def test_early_boot_start_reports_failure_without_respawning(self):
        (self.directory / "clock").write_text("20\n")
        self.env["ENTWARE_INIT_DAEMON_FAIL"] = "1"
        result, actions = self.service_action("start", running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertEqual(["start"], actions)
        self.assertIn("daemon exited before routing was ready", result.stdout)
        self.assertLess(int((self.directory / "clock").read_text()), 80)

    def test_early_boot_start_reports_readiness_timeout_and_keeps_recovery_running(self):
        (self.directory / "clock").write_text("20\n")
        self.env["ENTWARE_INIT_READY_AT"] = "1000"
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.service_action("start", running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertEqual(1, actions.count("start"))
        self.assertIn("probe", actions)
        self.assertIn("timed out after 60s", result.stdout)
        self.assertTrue((self.directory / "running").exists())
        self.assertEqual(80, int((self.directory / "clock").read_text()))

    def test_stop_after_early_boot_start_cannot_be_undone_by_a_retry_worker(self):
        # On the old path, start's parent exits before the boot worker. Hold
        # its first retry at uptime 300, stop the daemon, then release the
        # worker. It must not launch a second daemon after an explicit stop.
        (self.directory / "clock").write_text("299\n")
        self.env["ENTWARE_INIT_READY_AT"] = "299"
        self.env["ENTWARE_INIT_HOLD_RETRY_SLEEP"] = "1"
        start = subprocess.Popen(["/bin/sh", str(self.script), "start"],
                                 env=self.env, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, start_new_session=True)

        def clean_start_group():
            # Only this fixture's isolated session; never a host service.
            try:
                os.killpg(start.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            start.communicate(timeout=5)

        self.addCleanup(clean_start_group)
        self.assertEqual(0, start.wait(timeout=5))
        deadline = time.monotonic() + 5
        while not (self.directory / "running").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue((self.directory / "running").exists(), "daemon was not launched")

        result, _ = self.service_action("stop", running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        (self.directory / "release-retry").touch()
        start.communicate(timeout=5)
        actions = (self.directory / "actions").read_text().splitlines()
        self.assertEqual(1, actions.count("start"), actions)
        self.assertEqual(1, actions.count("stop"), actions)
        self.assertFalse((self.directory / "running").exists())

    def test_restart_reports_timeout_when_process_never_serves_routing_api(self):
        self.env["ENTWARE_INIT_READY_AT"] = "1000"
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.restart(running=False)
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertEqual("start", actions[0])
        self.assertIn("probe", actions)
        self.assertIn("failed", result.stdout)
        self.assertIn("timed out after 60s", result.stdout)
        self.assertTrue((self.directory / "running").exists())
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 361)

    def assert_readiness_response_is_rejected(self, status):
        self.env["ENTWARE_INIT_HTTP_STATUS"] = status
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("probe", actions)
        self.assertIn("timed out after 60s", result.stdout)
        self.assertTrue((self.directory / "running").exists())

    def test_settings_only_recovery_cannot_report_routing_ready(self):
        self.assert_readiness_response_is_rejected("404 Not Found")

    def test_readiness_server_error_cannot_report_success(self):
        self.assert_readiness_response_is_rejected("500 Internal Server Error")

    def test_malformed_success_status_cannot_report_success(self):
        self.assert_readiness_response_is_rejected("2040 Invalid Status")

    def test_legacy_daemon_200_is_rejected_after_one_probe(self):
        self.env["ENTWARE_INIT_HTTP_STATUS"] = "200 OK"
        result, actions = self.service_action("start", running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertEqual(["probe"], actions)
        self.assertEqual(301, int((self.directory / "clock").read_text()))
        self.assertIn("does not support netfilter status checks", result.stdout)
        self.assertIn("update and restart required", result.stdout)
        self.assertNotIn("already running", result.stdout)

    def test_existing_process_without_readiness_cannot_report_start_success(self):
        self.env["ENTWARE_INIT_READY_AT"] = "1000"
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.service_action("start", running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertEqual({"probe"}, set(actions))
        self.assertNotIn("already running", result.stdout)

    def test_restart_retries_when_socket_cannot_be_reached(self):
        self.env["ENTWARE_INIT_SOCKET_AT"] = "304"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual("start", actions[0])
        self.assertGreaterEqual(int((self.directory / "clock").read_text()), 304)

    def test_slow_initial_load_leaves_time_for_routing(self):
        self.env["ENTWARE_INIT_SOCKET_AT"] = "436"
        self.env["ENTWARE_INIT_READY_AT"] = "481"
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(1, actions.count("start"))
        self.assertEqual(481, int((self.directory / "clock").read_text()))

    def test_pending_routing_cannot_extend_the_second_deadline(self):
        self.env["ENTWARE_INIT_SOCKET_AT"] = "376"
        self.env["ENTWARE_INIT_READY_AT"] = "1000"
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("routing readiness timed out after 60s", result.stdout)
        self.assertEqual(1, actions.count("start"))
        self.assertEqual(436, int((self.directory / "clock").read_text()))

    def test_socket_at_last_startup_poll_gets_time_to_answer(self):
        self.socket_path.rename(self.directory / "pending.sock")
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        self.env["ENTWARE_INIT_BIND_AT"] = "481"
        self.env["ENTWARE_INIT_SOCKET_AT"] = "496"
        self.env["ENTWARE_INIT_READY_AT"] = "511"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(1, actions.count("start"))
        self.assertEqual(3, actions.count("probe"))
        self.assertEqual(511, int((self.directory / "clock").read_text()))

    def test_first_response_after_fresh_bind_cannot_reset_routing_deadline(self):
        self.socket_path.rename(self.directory / "pending.sock")
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        self.env["ENTWARE_INIT_BIND_AT"] = "466"
        self.env["ENTWARE_INIT_SOCKET_AT"] = "496"
        self.env["ENTWARE_INIT_READY_AT"] = "1000"
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("routing readiness timed out after 60s", result.stdout)
        self.assertEqual(1, actions.count("start"))
        self.assertEqual(4, actions.count("probe"))
        self.assertEqual(526, int((self.directory / "clock").read_text()))

    def mock_config_read(self, *, moving=True, config=True, separate=False):
        # The init process normally reads fdinfo for its own child's config.
        # Drive those reads from the test clock, without relying on scheduling.
        (self.directory / "fd").mkdir()
        (self.directory / "fdinfo").mkdir()
        conf = self.directory / "config.yaml"
        compact = self.directory / "config.mtc"
        if separate:
            conf.write_text("@config.mtc\n")
            compact.touch()
        else:
            conf.touch()
        state = compact if separate else conf
        (self.directory / "fd" / "8").symlink_to(state if config else self.directory / "clock")
        if moving:
            (self.directory / "advance").touch()
        self.script.write_text(self.script.read_text()
                               .replace("/proc/$routing_pid/fd", str(self.directory / "fd"))
                               .replace("/proc/$routing_pid/status", str(self.directory / "status"))
                               .replace("/opt/var/lib/magitrickle/config.yaml", str(conf))
                               .replace("/opt/var/lib/magitrickle/config.mtc", str(compact)))
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"

    def test_large_config_read_gets_time_to_finish_then_awaits_http_204(self):
        self.mock_config_read()
        self.assert_large_read_reaches_ready()

    def test_separate_compact_read_gets_the_same_startup_budget(self):
        self.mock_config_read(separate=True)
        self.assert_large_read_reaches_ready()

    def assert_large_read_reaches_ready(self):
        self.socket_path.rename(self.directory / "pending.sock")
        self.env["ENTWARE_INIT_BIND_AT"] = "511"
        self.env["ENTWARE_INIT_READY_AT"] = "541"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["start", "probe", "probe", "probe"], actions)
        self.assertEqual(541, int((self.directory / "clock").read_text()))

    def test_fast_read_followed_by_slow_index_build(self):
        self.mock_config_read()
        self.socket_path.rename(self.directory / "pending.sock")
        self.env["ENTWARE_INIT_CLOSE_CONFIG_AT"] = "346"
        self.env["ENTWARE_INIT_BIND_AT"] = "556"
        self.env["ENTWARE_INIT_READY_AT"] = "571"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["start", "probe", "probe"], actions)

    def test_growing_index_gets_time_after_config_has_closed(self):
        self.mock_config_read()
        self.socket_path.rename(self.directory / "pending.sock")
        self.env["ENTWARE_INIT_CLOSE_CONFIG_AT"] = "421"
        self.env["ENTWARE_INIT_INDEX_GROWING"] = "1"
        self.env["ENTWARE_INIT_BIND_AT"] = "871"
        self.env["ENTWARE_INIT_READY_AT"] = "901"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["start", "probe", "probe", "probe"], actions)

    def test_index_growth_cannot_extend_routing_deadline(self):
        self.mock_config_read()
        self.env["ENTWARE_INIT_CLOSE_CONFIG_AT"] = "421"
        self.socket_path.rename(self.directory / "pending.sock")
        self.env["ENTWARE_INIT_INDEX_GROWING"] = "1"
        self.env["ENTWARE_INIT_BIND_AT"] = "871"
        self.env["ENTWARE_INIT_READY_AT"] = "2000"
        result, _ = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("routing readiness timed out after 60s", result.stdout)
        self.assertEqual(931, int((self.directory / "clock").read_text()))

    def test_index_growth_has_a_hard_limit(self):
        self.mock_config_read()
        self.env["ENTWARE_INIT_CLOSE_CONFIG_AT"] = "421"
        self.env["ENTWARE_INIT_INDEX_GROWING"] = "1"
        self.socket_path.unlink()
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("startup timed out after 720s", result.stdout)
        self.assertEqual(["start"], actions)
        self.assertEqual(1021, int((self.directory / "clock").read_text()))

    def test_continued_config_read_can_outlast_initial_extension(self):
        self.mock_config_read()
        self.socket_path.rename(self.directory / "pending.sock")
        self.env["ENTWARE_INIT_CLOSE_CONFIG_AT"] = "706"
        self.env["ENTWARE_INIT_BIND_AT"] = "916"
        self.env["ENTWARE_INIT_READY_AT"] = "946"
        result, actions = self.restart(running=False)
        self.assertEqual(0, result.returncode, result.stdout)
        self.assertEqual(["start", "probe", "probe", "probe"], actions)
        self.assertEqual(946, int((self.directory / "clock").read_text()))

    def test_reading_config_does_not_allow_an_unbounded_start(self):
        self.mock_config_read()
        self.socket_path.unlink()
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("startup timed out after 720s", result.stdout)
        self.assertEqual(["start"], actions)
        self.assertEqual(1021, int((self.directory / "clock").read_text()))

    def test_config_that_stopped_moving_before_late_samples_gets_only_one_extension(self):
        self.mock_config_read()
        self.env["ENTWARE_INIT_STALL_AT"] = "481"
        self.socket_path.unlink()
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("startup timed out after 360s", result.stdout)
        self.assertEqual(["start"], actions)
        self.assertEqual(661, int((self.directory / "clock").read_text()))

    def test_stalled_config_read_keeps_normal_deadline(self):
        self.mock_config_read(moving=False)
        self.env["ENTWARE_INIT_INDEX_GROWING"] = "1"
        self.socket_path.unlink()
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertEqual(["start"], actions)
        self.assertEqual(481, int((self.directory / "clock").read_text()))

    def test_reading_unrelated_file_does_not_extend_startup(self):
        self.mock_config_read(config=False)
        self.socket_path.unlink()
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertEqual(["start"], actions)
        self.assertEqual(481, int((self.directory / "clock").read_text()))

    def test_missing_socket_has_a_bounded_startup_wait_without_socat(self):
        self.socket_path.unlink()
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.restart(running=False)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("startup timed out after 180s", result.stdout)
        self.assertEqual(["start"], actions)
        self.assertFalse(list(self.directory.glob("request.*")))
        self.assertEqual(481, int((self.directory / "clock").read_text()))

    def test_existing_process_without_socket_keeps_short_deadline(self):
        self.socket_path.unlink()
        self.env["ENTWARE_INIT_CLOCK_STEP"] = "15"
        result, actions = self.service_action("start", running=True)
        self.assertEqual(255, result.returncode, result.stdout)
        self.assertIn("routing readiness timed out after 60s", result.stdout)
        self.assertEqual([], actions)
        self.assertEqual(361, int((self.directory / "clock").read_text()))

    def test_failed_daemon_exits_before_readiness_deadline(self):
        self.env["ENTWARE_INIT_DAEMON_FAIL"] = "1"
        result, actions = self.restart(running=False)
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertEqual(["start"], actions)
        self.assertIn("daemon exited before routing was ready", result.stdout)
        self.assertLess(int((self.directory / "clock").read_text()), 361)


if __name__ == "__main__":
    unittest.main()
