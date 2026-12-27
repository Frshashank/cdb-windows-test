import hashlib
import json
import urllib.request
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


class Install(unittest.TestCase):
    def test_windows(self):
        with tempfile.TemporaryDirectory(prefix="Windows bridge ") as folder:
            home = Path(folder) / "bridge"
            codex = Path(folder) / "codex"
            codex.mkdir()
            env = dict(os.environ, CODEX_HOME=str(codex), CODEX_DOT_BRIDGE_HOME=str(home))
            script = "codex_dot_bridge.py"

            def cli(*args):
                return subprocess.check_output([sys.executable, script, *args], env=env, text=True, timeout=120)

            config = codex / "config.toml"
            config.write_text('model = "existing"\n')
            print(cli("setup", "--name", "Nova"))
            script = home / script
            self.assertEqual(script.read_bytes(), Path(script.name).read_bytes())
            self.assertIn("0.0.23", subprocess.check_output([home / "bin/tunnel-client.exe", "--version"], text=True))
            cli("setup", "--name", "Nova")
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
