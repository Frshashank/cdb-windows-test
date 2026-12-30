import hashlib
import json
import urllib.request
import os
from pathlib import Path
import subprocess
import socket
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(os.name == "nt", "Windows scheduled tasks")
class Install(unittest.TestCase):
    def test_windows(self):
        with tempfile.TemporaryDirectory(prefix="Windows bridge ") as folder:
            home = Path(folder) / "bridge"
            codex = Path(folder) / "codex"
            codex.mkdir()
            home.mkdir()
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                (home / "config.json").write_text(json.dumps({"port": probe.getsockname()[1]}))
            env = dict(os.environ, CODEX_HOME=str(codex), CODEX_DOT_BRIDGE_HOME=str(home))
            script = "codex_dot_bridge.py"

            def cli(*args):
                return subprocess.check_output([sys.executable, script, *args], env=env, text=True, timeout=120)

            config = codex / "config.toml"
            config.write_text('model = "existing"\n')
            def setup():
                # No credentials on the runner. Setup must reach the tunnel prompt and stop there.
                result = subprocess.run([sys.executable, script, "setup", "--name", "Nova"],
                                        env=env, stdin=subprocess.DEVNULL, text=True,
                                        capture_output=True, timeout=120)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Setup needs an answer", result.stderr)
                self.assertIn("--tunnel-id", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("4/6 OpenAI tunnel", result.stdout)
                skill = (codex / "skills/nova-subagent/SKILL.md").read_text(encoding="utf-8")
                self.assertIn("powershell", skill)
                self.assertNotIn("<<'END_OF_TASK'", skill)

            setup()
            script = home / script
            self.assertEqual(script.read_bytes(), Path(script.name).read_bytes())
            self.assertIn("0.0.23", subprocess.check_output([home / "bin/tunnel-client.exe", "--version"], text=True))
            setup()
            self.assertEqual(config.read_text().count("[model_providers.nova]"), 1)
            state = json.loads(cli("status"))
            self.assertTrue(state["bridge_running"] and state["codex_provider_installed"])
            self.assertFalse(state["tunnel_configured"])
            name = "CodexDotBridge-" + hashlib.sha256(os.path.normcase(str(home.resolve())).encode()).hexdigest()[:16]
            xml = subprocess.check_output(["schtasks.exe", "/Query", "/TN", name, "/XML"])
            self.assertIn(b"<LogonTrigger>", xml.replace(b"\0", b""))
            (home / "stop-request").touch()
            for _ in range(30):
                if not json.loads(cli("status"))["bridge_running"]:
                    break
                time.sleep(.25)
            else:
                self.fail("Bridge never stopped")
            (home / "stop-request").unlink(missing_ok=True)
            for _ in range(30):
                task_state = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command",
                    f"(Get-ScheduledTask -TaskName '{name}').State.ToString()"], text=True, timeout=30).strip()
                if task_state == "Ready":
                    break
                time.sleep(.2)
            self.assertEqual(task_state, "Ready")
            start = time.perf_counter()
            subprocess.run(["schtasks.exe", "/Run", "/TN", name], check=True, timeout=30)
            while time.perf_counter() - start < 30:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{state['port']}/healthz", timeout=1) as response:
                        self.assertEqual(json.load(response), {"ok": True})
                        break
                except OSError:
                    time.sleep(.1)
            else:
                self.fail("Task failed to restore the health endpoint")
            print(f"BENCH scheduled restart to health={time.perf_counter() - start:.3f}s")
            cli("uninstall")
            self.assertFalse(json.loads(cli("status"))["bridge_running"])
            self.assertEqual(config.read_text().strip(), 'model = "existing"')
