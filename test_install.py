import json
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
            for _ in range(2):
                server = subprocess.Popen([sys.executable, script, "serve"], env=env)
                try:
                    for attempt in range(15):
                        state = json.loads(cli("status"))
                        if state["bridge_running"] or server.poll() is not None:
                            break
                        time.sleep(.2)
                    self.assertIsNone(server.poll())
                    self.assertTrue(state["bridge_running"] and state["codex_provider_installed"])
                    self.assertFalse(state["tunnel_configured"])
                finally:
                    server.terminate()
                    server.wait(timeout=10)
            cli("uninstall")
            self.assertEqual(config.read_text().strip(), 'model = "existing"')
