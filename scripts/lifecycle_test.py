"""Exercise the public CLI and worker socket protocol with isolated real processes."""
import concurrent.futures
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest


BIN = Path(sys.argv.pop(1)).resolve()
SLEEP = "/bin/sleep 120"


def eventually(check, timeout=8):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {check}")


def read_log(path):
    # The active path can disappear between rename and reopening the file.
    try:
        return path.read_text()
    except FileNotFoundError:
        return ""


def request(path, body, response=True):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(10)
        connection.connect(str(path))
        connection.sendall(json.dumps(body).encode() + b"\n")
        if response:
            with connection.makefile("rb") as f:
                return json.loads(f.readline())


def install_sleep_worker(path):
    path.write_text('#!/bin/sh\n: > "$0.ready"\nexec /bin/sleep "$@"\n')
    path.chmod(0o755)


def exists(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


class DaemonTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.app = f"smoke-{os.getpid()}"
        self.env = dict(os.environ, TMPDIR=temp.name, FIRESTARTER_APP_NAME=self.app)
        self.control = self.root / f"{self.app}-control.socket"

    def start(self, config, *args):
        self.config = self.root / "config.toml"
        self.config.write_text(config)
        log = (self.root / "daemon.log").open("wb")
        self.addCleanup(log.close)
        self.daemon = subprocess.Popen(
            [BIN, "run", "-c", self.config, *args], env=self.env, start_new_session=True, cwd=self.root,
            stdout=log, stderr=subprocess.STDOUT,
        )
        self.addCleanup(self.cleanup_processes)
        eventually(lambda: self.control.is_socket() or self.daemon.poll() is not None)
        self.assertIsNone(self.daemon.poll(), (self.root / "daemon.log").read_bytes()[-4000:])

    def cleanup_processes(self):
        try:
            os.killpg(self.daemon.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.daemon.wait(timeout=5)

    def cli(self, *args, check=True):
        return subprocess.run([BIN, *args], env=self.env, capture_output=True,
                              text=True, check=check, timeout=15)

    def status(self, name):
        response = request(self.control, {"command_type": "ctrl_worker", "worker": name, "pid": 0,
                                         "command": {"command": "worker:status", "pid": 0}})
        if response["status"] != "ok":
            return None, []
        pids = json.loads(re.search(r"processes (\[.*?\])", response["message"])[1])
        return response["pid"], pids

    def stop(self):
        self.cli("stop")
        self.assertEqual(self.daemon.wait(timeout=8), 0)
        self.assertFalse(self.control.exists())
        with self.assertRaises(ProcessLookupError):
            os.killpg(self.daemon.pid, 0)

    def test_mismatched_broadcast_commands_do_not_change_workers(self):
        self.start(f'[a]\nexec_start = "{SLEEP}"\n[b]\nexec_start = "{SLEEP}"')
        before = [self.status(name) for name in ("a", "b")]
        for outer, inner in (("status", "worker:inc"), ("stop", "worker:status")):
            responses = request(self.control, {"command_type": outer, "pid": 0,
                                "command": {"command": inner, "pid": 0}})
            self.assertEqual([r["status"] for r in responses], ["error", "error"])
            self.assertEqual([self.status(name) for name in ("a", "b")], before)
        self.assertIn("[a] active", self.cli("status").stdout)
        self.stop()

    def test_prefixed_daemon_socket(self):
        self.control = self.root / "custom.sock"
        spec = f"unix::{self.control}"
        self.start(f'[w]\nexec_start = "{SLEEP}"', "-d", spec)
        self.assertIn("w", self.cli("list", "-d", spec).stdout)
        self.assertIn("[w] active", self.cli("status", "-d", spec).stdout)
        self.cli("stop", "-d", spec)
        self.assertEqual(self.daemon.wait(timeout=8), 0)
        self.assertFalse(self.control.exists())

    def test_relative_control_socket_for_manual_ack(self):
        work = self.root / "work"
        work.mkdir()
        script = self.root / "ack.py"
        script.write_text(
            "import os, socket, time\n"
            "with socket.socket(socket.AF_UNIX) as s:\n"
            "    s.connect(os.environ['TEST_SOCK_PATH'])\n"
            """    s.sendall(b'{"command":"worker:ack","pid":0}\\n')\n"""
            "open('ready', 'w').close()\ntime.sleep(120)\n"
        )
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\nworking_directory = "{work}"\n'
                   'control_socket = "unix::./custom.sock"\nenvironment_base_name = "TEST"\nack = "manual"')
        _, old = self.status("w")
        self.assertEqual(len(old), 1)
        eventually((work / "ready").exists)
        self.cli("ctrl", "w", "upgrade")
        _, new = self.status("w")
        self.assertEqual(len(new), 1)
        self.assertFalse(exists(old[0]))
        self.stop()
        self.assertFalse((self.root / "custom.sock").exists())

    def test_no_shared_sockets_override_stale_counts(self):
        self.env["LISTEN_FDS"] = "4"
        script = self.root / "counts.py"
        script.write_text("import os, time\nfrom pathlib import Path\n"
                          "Path('counts').write_text(os.environ['LISTEN_FDS'] + ':' + os.environ['TEST_FD_COUNT'])\n"
                          "time.sleep(120)\n")
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\nenvironment_base_name = "TEST"\n'
                   'environments = ["TEST_FD_COUNT=2"]')
        counts = self.root / "counts"
        eventually(lambda: counts.exists() and counts.stat().st_size)
        self.assertEqual(counts.read_text(), "0:0")
        self.stop()

    def test_scaling_restart_and_timer_upgrade(self):
        self.start(f'[w]\nexec_start = "{SLEEP}"\nnumprocesses = 2\nrestart = "always"')
        self.assertIn("w", self.cli("list").stdout)
        monitor, original = self.status("w")
        self.assertEqual(len(original), 2)
        self.cli("ctrl", "w", "inc")
        _, scaled = self.status("w")
        self.assertEqual(len(scaled), 3)
        self.cli("ctrl", "w", "dec")
        self.assertEqual(self.status("w")[1], original)
        eventually(lambda: not exists(scaled[-1]))
        for command in ("restart", "upgrade"):
            self.cli("ctrl", "w", command)
            _, current = self.status("w")
            self.assertEqual(len(current), 2)
            self.assertFalse(any(map(exists, original)))
            original = current
        self.cli("ctrl", "w", "stop")
        eventually(lambda: not self.status("w")[1])
        self.cli("ctrl", "w", "start")
        self.assertEqual(self.status("w")[0], monitor)
        self.assertEqual(len(self.status("w")[1]), 2)
        self.stop()

    def test_monitor_ownership_and_lazy_socket_activation(self):
        sock = self.root / "shared.sock"
        output = self.root / "opened"
        script = self.root / "listen.py"
        script.write_text(
            "import os, socket, time\n"
            "assert os.environ['LISTEN_FDS'] == '1' and os.environ['TEST_FD_0'] == '3'\n"
            "sock = socket.socket(fileno=3)\n"
            "client, _ = sock.accept()\nclient.sendall(b'ready')\nclient.close()\n"
            "assert os.environ['TEST_WATCH_FILE'] == os.environ['FIRESTARTER_WATCH_FILE']\n"
            "from pathlib import Path\n"
            f"Path({str(output)!r}).write_text(os.environ['TEST_WATCH_FILE'])\ntime.sleep(120)\n"
        )
        self.start(f'[a]\nexec_start = "{SLEEP}"\n[b]\nexec_start = "{sys.executable} {script}"\n'
                   f'socket_address = ["{sock}"]\nenvironment_base_name = "TEST"\nlive_check_timeout = 60')
        monitor_a, workers_a = self.status("a")
        monitor_b, workers_b = self.status("b")
        self.assertEqual(workers_b, [])
        self.assertNotEqual(monitor_a, monitor_b)
        # A second run failing to bind must leave both live groups reachable.
        self.assertNotEqual(self.cli("run", "-c", self.config, check=False).returncode, 0)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect(str(sock))
            self.assertEqual(client.recv(5), b"ready")
        eventually(output.exists)
        self.assertTrue(Path(output.read_text()).is_file())
        os.kill(monitor_a, signal.SIGHUP)
        eventually(lambda: self.status("a")[0] not in (monitor_a, None))
        self.assertFalse(any(map(exists, workers_a)))
        self.assertEqual(self.status("b")[0], monitor_b)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            for result in pool.map(lambda _: self.cli("list").stdout, range(16)):
                self.assertIn("b", result)
        self.assertNotEqual(self.cli("ctrl", "missing", "status", check=False).returncode, 0)
        self.stop()
        self.assertFalse(sock.exists())
        self.assertFalse(Path(output.read_text()).exists())

    def test_manual_upgrade_requires_a_real_ack_per_worker(self):
        log = self.root / "worker.log"
        err = self.root / "worker.err"
        self.start(f'[w]\nexec_start = """/bin/sh -c "echo started; echo diagnostic >&2; exec {SLEEP}" """\n'
                   f'numprocesses = 2\nack = "manual"\nstdout_log = "size:1024:2:{log}"\n'
                   f'stderr_log = "size:1024:2:{err}"')
        _, old = self.status("w")
        with subprocess.Popen([BIN, "ctrl", "w", "upgrade"], env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as upgrade:
            try:
                eventually(lambda: log.exists() and log.read_text().count("started") == 4)
                eventually(lambda: err.read_text().count("diagnostic") == 4)
                # Log readiness cannot retire an old worker. Wait for the monitor to
                # consume a plain status request during the pending upgrade, too.
                monitor = self.root / f"{self.app}-w.socket"
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.settimeout(5)
                    probe.connect(str(monitor))
                    probe.sendall(b'{"command":"worker:status","pid":0}\n')
                    self.assertEqual(probe.recv(1), b"")
                self.assertTrue(all(map(exists, old)))
                self.assertIsNone(upgrade.poll())
                for sig in (None, "SIGTERM"):
                    request(monitor, {"command": "worker:ack", "pid": 0, "signal": sig}, False)
                stdout, stderr = upgrade.communicate(timeout=8)
                self.assertEqual(upgrade.returncode, 0, (stdout, stderr))
            finally:
                if upgrade.poll() is None:
                    upgrade.kill()
        self.assertFalse(any(map(exists, old)))
        self.assertEqual(len(self.status("w")[1]), 2)
        self.stop()

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses /proc to synchronize signals")
    def test_manual_ack_cannot_retire_the_last_worker_after_replacement_exit(self):
        log = self.root / "started"
        self.start(f'[w]\nexec_start = """/bin/sh -c "echo $$; exec {SLEEP}" """\n'
                   f'ack = "manual"\nstdout_log = "size:4096:1:{log}"')
        monitor, old = self.status("w")
        eventually(lambda: log.exists() and log.read_text().splitlines() == [str(old[0])])

        def state(pid):
            return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]

        with subprocess.Popen([BIN, "ctrl", "w", "upgrade"], env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as upgrade:
            try:
                eventually(lambda: len(log.read_text().splitlines()) == 2)
                replacement = int(log.read_text().splitlines()[1])
                # Make the exit and ACK visible to the monitor in the same cycle.
                os.kill(monitor, signal.SIGSTOP)
                try:
                    eventually(lambda: state(monitor) == "T")
                    os.kill(replacement, signal.SIGKILL)
                    eventually(lambda: state(replacement) == "Z")
                    request(self.root / f"{self.app}-w.socket",
                            {"command": "worker:ack", "pid": replacement}, False)
                finally:
                    os.kill(monitor, signal.SIGCONT)
                stdout, stderr = upgrade.communicate(timeout=8)
                self.assertEqual(upgrade.returncode, 0, (stdout, stderr))
            finally:
                if upgrade.poll() is None:
                    upgrade.kill()
        self.assertEqual(self.status("w")[1], old)
        self.assertTrue(exists(old[0]))
        self.stop()

    def test_timer_upgrade_drains_startup_logs_before_retiring_old_worker(self):
        script = self.root / "startup.py"
        ready = self.root / "started"
        log = self.root / "startup.log"
        script.write_text(
            "from pathlib import Path\nimport sys, time\n"
            f"marker = Path({str(ready)!r})\n"
            "if marker.exists():\n"
            "    sys.stdout.buffer.write(b'x' * 2097152)\n"
            "    sys.stdout.flush()\n"
            "    sys.exit(1)\n"
            "marker.touch()\ntime.sleep(120)\n"
        )
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\nack_timeout = 2\n'
                   f'stdout_log = "size:4194304:1:{log}"')
        eventually(ready.exists)
        _, old = self.status("w")
        self.cli("ctrl", "w", "upgrade")
        self.assertEqual(log.stat().st_size, 2097152)
        self.assertEqual(self.status("w")[1], old)
        self.assertTrue(all(map(exists, old)))
        self.stop()

    def test_restart_and_no_ack_upgrade_reap_retiring_workers(self):
        script = self.root / "ignore.py"
        log = self.root / "ready.log"
        script.write_text("import signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                          "print('ready', flush=True)\nsignal.pause()\n")
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\nack = "none"\n'
                   f'ack_signal = "SIGTERM"\nstdout_log = "size:4096:1:{log}"')
        for count, command in enumerate(("restart", "upgrade"), start=1):
            self.cli("ctrl", "w", "inc")
            eventually(lambda: log.exists() and log.read_text().count("ready") == 2 * count)
            old = self.status("w")[1]
            self.cli("ctrl", "w", "dec")
            self.cli("ctrl", "w", command)
            self.assertFalse(any(map(exists, old)), command)
            self.assertEqual(len(self.status("w")[1]), 1)
        self.stop()

    def test_failed_replacement_keeps_serving_old_worker(self):
        executable = self.root / "local-sleep"
        install_sleep_worker(executable)
        self.start(f'[w]\nworking_directory = "{self.root}"\nexec_start = "local-sleep 120"')
        monitor, old = self.status("w")
        eventually(Path(str(executable) + ".ready").exists)
        executable.unlink()
        self.assertNotEqual(self.cli("ctrl", "w", "upgrade", check=False).returncode, 0)
        self.assertEqual(self.status("w"), (monitor, old))
        self.assertTrue(all(map(exists, old)))
        self.stop()

    def test_respawn_retries_a_temporarily_missing_executable(self):
        executable = self.root / "service"
        install_sleep_worker(executable)
        self.start(f'[w]\nexec_start = "{executable} 120"\nrestart = "always"\ngiveup = 8')
        _, old = self.status("w")
        eventually(Path(str(executable) + ".ready").exists)
        executable.unlink()
        os.kill(old[0], signal.SIGTERM)
        eventually(lambda: not self.status("w")[1])
        install_sleep_worker(executable)
        new = eventually(lambda: self.status("w")[1])
        self.assertNotEqual(new, old)
        self.stop()

    def test_auto_upgrade_after_atomic_executable_replacement(self):
        program = self.root / "program"
        replacement = self.root / "replacement"
        for path in (program, replacement):
            path.write_text("#!/bin/sh\nexec /bin/sleep 120\n")
            path.chmod(0o755)
        os.utime(replacement, (1000000000, 1000000000))
        self.start(f'[w]\nexec_start = "{program}"\nauto_upgrade = true\nack_timeout = 0')
        monitor, old = self.status("w")
        replacement.replace(program)
        eventually(lambda: self.status("w")[1] != old)
        self.assertEqual(self.status("w")[0], monitor)
        self.assertFalse(any(map(exists, old)))
        self.stop()

    def test_scheduled_upgrader_timeout_and_recovery(self):
        # The scheduling interval is shorter than the timeout. A running helper
        # must retain its start time and be reaped before the following attempt.
        helper = self.root / "upgrader"
        marker = self.root / "first-pid"
        helper.write_text(f'#!/bin/sh\nif [ ! -e "{marker}" ]; then\n'
                          f'  echo $$ > "{marker}"\n  exec /bin/sleep 120\nfi\n'
                          'head -c 131072 /dev/zero\n')
        helper.chmod(0o755)
        self.start(f'[w]\nexec_start = "{SLEEP}"\nupgrader = "{helper}"\n'
                   'upgrader_active_sec = 1\nupgrader_timeout = 2\nack_timeout = 0')
        _, old = self.status("w")
        eventually(lambda: marker.exists() and marker.stat().st_size)
        timed_out_pid = int(marker.read_text())
        eventually(lambda: not exists(timed_out_pid))
        eventually(lambda: self.status("w")[1] != old, timeout=10)
        self.assertFalse(any(map(exists, old)))
        self.stop()

    def test_expired_log_rotates_on_first_write_without_clobbering_backups(self):
        active = self.root / "worker.log"
        backup = self.root / "worker.log.20010909014640"
        unrelated = self.root / "worker.log.00000000000000"
        active.write_text("expired")
        os.utime(active, (1000000000, 1000000000))
        backup.write_text("previous")
        unrelated.write_text("unrelated")
        # Retention must follow mtime even when the local clock goes back.
        oldest = self.root / "worker.log.20990101000000"
        oldest.write_text("oldest")
        os.utime(oldest, (946684800, 946684800))
        self.start(f'[w]\nexec_start = """/bin/sh -c "echo fresh; exec {SLEEP}" """\n'
                   f'stdout_log = "time:1:S:U:2:{active}"')
        eventually(lambda: "fresh" in read_log(active))
        self.assertEqual(active.read_text(), "fresh\n")
        self.assertEqual(backup.read_text(), "previous")
        self.assertEqual(Path(str(backup) + ".1").read_text(), "expired")
        self.assertEqual(unrelated.read_text(), "unrelated")
        self.assertFalse(oldest.exists())
        self.stop()

    def test_empty_expired_log_does_not_evict_last_nonempty_backup(self):
        active = self.root / "idle.log"
        backup = self.root / "idle.log.20000101000000"
        backup.write_text("last message")
        os.utime(backup, (946684800, 946684800))
        active.touch()
        os.utime(active, (1000000000, 1000000000))
        self.start(f'[w]\nexec_start = """/bin/sh -c "echo first; exec {SLEEP}" """\n'
                   f'stdout_log = "time:1:S:U:1:{active}"')
        eventually(lambda: read_log(active) == "first\n")
        self.assertEqual(backup.read_text(), "last message")
        self.assertFalse((self.root / "idle.log.20010909014640").exists())
        self.stop()

    def test_oversized_log_write_respects_file_limit(self):
        log = self.root / "large.log"
        self.start(f'[w]\nexec_start = """/bin/sh -c "printf 1234567890abcdefghij; exec {SLEEP}" """\n'
                   f'stdout_log = "size:8:3:{log}"')
        eventually(lambda: read_log(log).endswith("ij"))
        self.assertEqual(log.read_text(), "ghij")
        self.assertEqual(Path(str(log) + ".1").read_text(), "90abcdef")
        self.assertEqual(Path(str(log) + ".2").read_text(), "12345678")
        self.assertFalse(Path(str(log) + ".3").exists())
        self.stop()

    def test_shared_stdout_and_stderr_follow_rotation(self):
        log = self.root / "both.log"
        script = self.root / "shared.py"
        script.write_text(
            "import sys, time\nfrom pathlib import Path\n"
            "for msg in ('aaaa', 'bbbb', 'c'):\n"
            " print(msg, file=sys.stderr if msg == 'c' else sys.stdout, flush=True)\n"
            " while not Path(msg).exists(): time.sleep(0.01)\n"
            "time.sleep(120)\n"
        )
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\n'
                   f'stdout_log = "size:8:2:{log}"\nstderr_log = "size:8:2:{log}"')
        for msg in ("aaaa", "bbbb", "c"):
            expected = "bbbb\nc\n" if msg == "c" else msg + "\n"
            eventually(lambda: read_log(log) == expected)
            (self.root / msg).touch()
        self.assertEqual(Path(str(log) + ".1").read_text(), "aaaa\n")
        self.stop()

    def test_log_rotation_preserves_other_files(self):
        log = self.root / "app.worker.log"
        timed = self.root / "time[1].log"
        unrelated = self.root / "time[1].log.notes"
        unrelated.write_text("keep")
        timed.write_text("old")
        os.utime(timed, (1000000000, 1000000000))
        script = self.root / "logging.py"
        script.write_text(
            "import sys, time\n"
            "for msg in ('aaaa', 'bbbb', 'cccc'):\n"
            " print(msg, flush=True)\n time.sleep(0.2)\n"
            "time.sleep(1)\nprint('new', file=sys.stderr, flush=True)\ntime.sleep(120)\n"
        )
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\n'
                   f'stdout_log = "size:8:2:{log}"\nstderr_log = "time:1:S:U:0:{timed}"')
        eventually(lambda: read_log(timed) == "new\n")
        self.assertEqual(log.read_text(), "cccc\n")
        self.assertEqual(Path(str(log) + ".1").read_text(), "bbbb\n")
        self.assertEqual(Path(str(log) + ".2").read_text(), "aaaa\n")
        self.assertEqual(unrelated.read_text(), "keep")
        self.stop()

    def test_signal_shutdown_during_manual_ack_drains_final_output(self):
        self.check_shutdown_during_ack("manual")

    def test_signal_shutdown_during_timer_ack_drains_final_output(self):
        self.check_shutdown_during_ack("timer")

    def check_shutdown_during_ack(self, ack):
        script = self.root / "worker.py"
        script.write_text(
            "import os, signal, sys, time\n"
            "def stop(*_):\n time.sleep(0.2)\n print('stopped', os.getpid(), flush=True)\n sys.exit(0)\n"
            "signal.signal(signal.SIGTERM, stop)\nprint('started', os.getpid(), flush=True)\nsignal.pause()\n"
        )
        log = self.root / "worker.log"
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\nack = "{ack}"\nack_timeout = 60\n'
                   f'stdout_log = "size:4096:1:{log}"')
        with subprocess.Popen([BIN, "ctrl", "w", "upgrade"], env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as upgrade:
            try:
                eventually(lambda: log.is_file() and log.read_text().count("started") == 2)
                self.daemon.terminate()
                self.assertEqual(self.daemon.wait(timeout=5), 0)
                upgrade.communicate(timeout=3)
                self.assertNotEqual(upgrade.returncode, 0)
            finally:
                if upgrade.poll() is None:
                    upgrade.kill()
        self.assertEqual(log.read_text().count("stopped"), 2)
        with self.assertRaises(ProcessLookupError):
            os.killpg(self.daemon.pid, 0)

    def test_signal_shutdown_reaps_exec_stop(self):
        helper = self.root / "stopper"
        marker = self.root / "helper-pid"
        helper.write_text(f'#!/bin/sh\necho $$ > "{marker}"\nexec /bin/sleep 120\n')
        helper.chmod(0o755)
        self.start(f'[w]\nexec_start = "{SLEEP}"\nexec_stop = "{helper}"')
        with subprocess.Popen([BIN, "ctrl", "w", "stop"], env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as stop:
            try:
                eventually(lambda: marker.exists() and marker.stat().st_size)
                pid = int(marker.read_text())
                self.daemon.terminate()
                self.assertEqual(self.daemon.wait(timeout=5), 0)
                stop.communicate(timeout=3)
            finally:
                if stop.poll() is None:
                    stop.kill()
        self.assertFalse(exists(pid))
        with self.assertRaises(ProcessLookupError):
            os.killpg(self.daemon.pid, 0)

    def test_stop_start_and_killall_include_retiring_workers(self):
        script = self.root / "ignores-term.py"
        log = self.root / "worker.log"
        script.write_text("import signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                          "print('ready', flush=True)\nsignal.pause()\n")
        self.start(f'[w]\nexec_start = "{sys.executable} {script}"\nnumprocesses = 2\n'
                   f'stdout_log = "size:4096:1:{log}"')
        eventually(lambda: log.exists() and log.read_text().count("ready") == 2)
        original = self.status("w")[1]
        self.cli("ctrl", "w", "dec")
        self.cli("ctrl", "w", "stop")
        self.cli("ctrl", "w", "start")
        new = self.status("w")[1]
        self.assertEqual(len(new), 1)
        self.assertNotIn(new[0], original)
        self.cli("ctrl", "w", "killall")
        self.assertFalse(any(map(exists, original + new)))
        self.stop()

    def test_config_error_exit_status(self):
        config = self.root / "invalid.toml"
        for value in ('"unterminated', '"echo $DEAD_MISSING_FIRESTARTER_VARIABLE"',
                      '"/missing/firestarter-program"', '"foo ; bar"'):
            config.write_text(f'[w]\nexec_start = {value}')
            result = self.cli("run", "-c", config, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("panicked", result.stderr)
            self.assertFalse(self.control.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
