"""Codex Dot Bridge tests. Real Codex (exec + app-server), real HTTP, real files and commands.

Only ChatGPT's side is simulated: the webhook receiver (FakeChatGPT) and the Dot's tool calls (Dot),
which go over real HTTP to the relay's MCP endpoint exactly as tunnel-client forwards them.
Run: python3 test_codex_dot_bridge.py  (macOS or Linux with Codex installed)
"""
import atexit
import base64
import contextlib
import hashlib
import hmac
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import plistlib
import queue
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

# A checkout inherits its parent ACL. Python 3.13 mkdtemp sets an owner-only ACL
# on Windows that prevents Codex's restricted token from entering the project.
def project_parent(parent):
    if os.name != "nt":
        return Path(tempfile.mkdtemp(dir=parent))
    directory = Path(parent or Path.cwd()) / ("bridge-test-" + secrets.token_hex(6))
    directory.mkdir()
    return directory.resolve()


ROOT = project_parent(None)
atexit.register(shutil.rmtree, ROOT, ignore_errors=True)
os.environ["CODEX_DOT_BRIDGE_HOME"] = str(ROOT / "unused")
os.environ["CODEX_HOME"] = str(ROOT / "unused-codex")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import codex_dot_bridge as bridge  # noqa: E402

CODEX = bridge.codex_bin()
REAL_CACHE = Path.home() / ".codex/models_cache.json"
bridge.MODELS_CACHE = REAL_CACHE
CALLBACK = "https://chatgpt.com/backend-api/mcp/events/callback/abc123"


class FakeChatGPT:
    """Receives signed webhooks the way ChatGPT does and checks every signature itself."""

    def __init__(self):
        self.cond = threading.Condition()
        self.events, self.secrets, self.urls = [], {}, []
        self.fail_status, self.echo = None, True

    def __call__(self, url, body, headers):
        secret = self.secrets[url]
        key = base64.b64decode(secret[len("whsec_"):])
        signed = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode() + body
        expected = "v1," + base64.b64encode(hmac.new(key, signed, "sha256").digest()).decode()
        assert headers["webhook-signature"] == expected, "bad signature"
        assert abs(int(headers["webhook-timestamp"]) - time.time()) < 30
        payload = json.loads(body)
        if payload.get("type") == "verification":
            return json.dumps({"challenge": payload["challenge"] if self.echo else "wrong"}).encode()
        if self.fail_status:
            raise bridge.WebhookError(f"http_{self.fail_status}", self.fail_status)
        assert headers["webhook-id"] == payload["eventId"]
        with self.cond:
            self.events.append(payload)
            self.urls.append(url)
            self.cond.notify_all()
        return b""

    def wait(self, count, timeout=30):
        with self.cond:
            assert self.cond.wait_for(lambda: len(self.events) >= count, timeout), "no event reached ChatGPT"
            return self.events[count - 1]


class Dot:
    """The Dot's side: JSON-RPC over HTTP to /mcp with the tunnel's header."""

    def __init__(self, port, token):
        self.port, self.token = port, token

    def post(self, payload, headers=None, path="/mcp"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=130)
        hdrs = {"Content-Type": "application/json", bridge.DOT_HEADER: self.token}
        hdrs.update(headers or {})
        conn.request("POST", path, json.dumps(payload).encode(), hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, (json.loads(data) if data else None)

    def rpc(self, method, params=None):
        status, out = self.post({"jsonrpc": "2.0", "id": secrets.token_hex(4), "method": method, "params": params or {}})
        assert status == 200, status
        return out

    def call(self, tool, **args):
        out = self.rpc("tools/call", {"name": tool, "arguments": args})["result"]
        return out.get("structuredContent"), out.get("isError", False), out["content"]

    def subscribe(self, fake, url=CALLBACK, **args):
        secret = "whsec_" + base64.b64encode(os.urandom(32)).decode()
        fake.secrets[url] = secret
        return self.rpc("events/subscribe", {"name": bridge.EVENT, "arguments": args,
                                             "delivery": {"mode": "webhook", "url": url, "secret": secret}})


class AppServer:
    """The same JSON-RPC app-server the Codex desktop app drives."""

    def __init__(self, codex_home):
        self.p = subprocess.Popen([CODEX, "app-server", "--listen", "stdio://"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                  env=dict(os.environ, CODEX_HOME=str(codex_home)))
        self.notes, self.n = [], 0
        self.lines = queue.Queue()
        threading.Thread(target=self.pump, daemon=True).start()
        self.request("initialize", {"clientInfo": {"name": "pookie-test", "version": "1"}})
        self.send({"method": "initialized"})

    def pump(self):
        for line in self.p.stdout:  # a thread, so buffered lines are never missed
            msg = json.loads(line)
            msg["_at"] = time.time()
            self.lines.put(msg)

    def send(self, msg):
        print(json.dumps(msg), file=self.p.stdin, flush=True)

    def read(self, timeout):
        try:
            return self.lines.get(timeout=timeout)
        except queue.Empty:
            return None

    def request(self, method, params, timeout=30):
        self.n += 1
        self.send({"id": self.n, "method": method, "params": params})
        end = time.time() + timeout
        while time.time() < end:
            msg = self.read(1)
            if msg and msg.get("id") == self.n:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg["result"]
            if msg and "method" in msg:
                self.notes.append(msg)
        raise TimeoutError(method)

    def wait_turn(self, thread_id, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            for i, m in enumerate(self.notes):
                if m["method"] == "turn/completed" and m["params"]["threadId"] == thread_id:
                    self.notes.pop(i)
                    return m["params"]["turn"]
            msg = self.read(1)
            if msg and "method" in msg:
                self.notes.append(msg)
        raise TimeoutError("turn/completed")

    def start_turn(self, thread_id, text):
        return self.request("turn/start", {"threadId": thread_id, "input": [{"type": "text", "text": text}]})["turn"]["id"]

    def close(self):
        self.p.terminate()
        self.p.wait(5)
        self.p.stdin.close()
        self.p.stdout.close()


def agent_text(turn):
    return "\n".join(i["text"] for i in turn["items"] if i["type"] == "agentMessage")


class RelayCase(unittest.TestCase):
    def setUp(self):
        self.dir = project_parent(ROOT)
        bridge.HOME = self.dir / "pookie"
        self.cfg = bridge.load_config()
        # The example Dot for these tests is named Pookie, with a custom model name, as a real user might set.
        self.cfg.update(detach_grace_s=1, name="Pookie", model_slug="gpt-6.2-astra-pookie", display_name="GPT 6.2 ASTRA (POOKIE)")
        bridge.apply_names(self.cfg)
        self.fake = FakeChatGPT()
        self.relay = bridge.Relay(self.cfg, transport=self.fake, retry_delays=(0.1, 0.1))
        self.server = bridge.Server(self.relay, 0)
        self.port = self.cfg["port"] = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.dot = Dot(self.port, self.cfg["dot_token"])
        self.codex_home = self.dir / "codex"
        self.codex_home.mkdir()
        if REAL_CACHE.exists():
            shutil.copy(REAL_CACHE, self.codex_home / "models_cache.json")
        (self.codex_home / "config.toml").write_text(
            f'model_provider = "pookie"\nmodel = "{bridge.MODEL_SLUG}"\nsandbox_mode = "workspace-write"\n\n'
            + bridge.provider_block(self.cfg)
            + ('[windows]\nsandbox = "unelevated"\n' if os.name == "nt" else ""))
        self.repo = self.dir / "proj"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        (self.repo / "AGENTS.md").write_text("Rule: keep answers short.\n")
        self.apps = []

    def tearDown(self):
        with self.relay.cond:  # end open turns so no Codex stream outlives the test
            for (job,) in self.relay.db.execute("SELECT id FROM jobs WHERE state IN ('queued','active')").fetchall():
                self.relay._end(job, "cancelled", "error", "test over")
        if getattr(self, "raw_thread", None):
            self.raw_thread.join(30)
        for app in self.apps:
            app.close()
        self.server.shutdown()
        self.server.server_close()
        with self.relay.cond:
            self.relay.closed = True
            self.relay.db.close()

    def app(self):
        app = AppServer(self.codex_home)
        self.apps.append(app)
        return app

    def thread(self, app, **extra):
        return app.request("thread/start", {"modelProvider": "pookie", "model": bridge.MODEL_SLUG,
                                            "cwd": str(self.repo), **extra})["thread"]["id"]

    def job(self, job_id):  # the relay shares one SQLite connection; read it under its lock
        with self.relay.cond:
            return self.relay.job(job_id)

    def calls(self):
        with self.relay.cond:
            return [dict(c) for c in self.relay.calls.values()]

    def logged(self):
        return (bridge.HOME / "bridge.log").read_text()

    def updates_text(self, job):
        with self.relay.cond:
            return "\n".join(r[2] for r in self.relay.updates(job, 0))

    def wait_for(self, check, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            if check():
                return True
            time.sleep(0.1)
        self.fail("condition not met in time")

    def raw_job(self, body=None, meta=None):
        """A turn without Codex's own tools (what older Codex sends): Pookie's tools run on the relay."""
        self.dot.subscribe(self.fake)
        self.raw_result = {}
        headers = {"x-codex-turn-metadata": json.dumps(meta)} if meta else None
        self.raw_thread = threading.Thread(target=lambda: self.raw_result.update(r=self.raw_responses(headers, body)))
        self.raw_thread.start()
        job = self.fake.wait(len(self.fake.events) + 1)["data"]["job_id"]
        self.dot.call("get_task", job_id=job)
        return job

    def codex_exec(self, prompt):
        return subprocess.Popen([CODEX, "exec", "--json", "--skip-git-repo-check", "-C", str(self.repo), prompt],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=dict(os.environ, CODEX_HOME=str(self.codex_home)), umask=0o022)

    def raw_responses(self, headers=None, body=None, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        hdrs = {"Content-Type": "application/json", bridge.CODEX_HEADER: token or self.cfg["codex_token"]}
        hdrs.update(headers or {})
        context = f"<environment_context>\n  <cwd>{self.repo}</cwd>\n</environment_context>"  # never the real home
        data = json.dumps(body or {"model": bridge.MODEL_SLUG, "stream": True, "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": context}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi"}]}]}).encode()
        conn.request("POST", "/v1/responses", data, hdrs)
        resp = conn.getresponse()
        data = resp.read().decode()
        conn.close()
        return resp.status, data


class PickerTests(RelayCase):
    def test_picker_shows_pookie_and_keeps_openai_models(self):
        app = self.app()
        pookie_list = app.request("model/list", {"modelProvider": "pookie"})["data"]
        openai_list = app.request("model/list", {"modelProvider": "openai"})["data"]
        self.assertEqual([m["displayName"] for m in pookie_list], ["GPT 6.2 ASTRA (POOKIE)"])
        self.assertEqual(pookie_list[0]["model"], bridge.MODEL_SLUG)
        self.assertIn("GPT-6.2-Astra", [m["displayName"] for m in openai_list])
        self.assertNotIn("GPT 6.2 ASTRA (POOKIE)", [m["displayName"] for m in openai_list])

    def test_picker_works_without_models_cache(self):
        bridge.MODELS_CACHE = self.dir / "missing.json"
        try:
            names = [m["displayName"] for m in self.app().request("model/list", {"modelProvider": "pookie"})["data"]]
        finally:
            bridge.MODELS_CACHE = REAL_CACHE
        self.assertEqual(names, ["GPT 6.2 ASTRA (POOKIE)"])


class EndToEnd(RelayCase):
    def test_codex_exec_full_round_trip_with_native_tools(self):
        self.dot.subscribe(self.fake)
        proc = self.codex_exec("Create hello.txt saying hi, then show git status.")
        event = self.fake.wait(1)
        self.assertEqual(event["name"], bridge.EVENT)
        self.assertEqual(set(event["data"]), {"job_id", "session_id", "project", "previous_job_id", "lane", "fresh"})
        self.assertNotIn("hello.txt", json.dumps(event))  # IDs only, no prompt text in the webhook
        job = event["data"]["job_id"]
        task, err, _ = self.dot.call("get_task", job_id=job)
        self.assertFalse(err)
        self.assertEqual(task["prompt"], "Create hello.txt saying hi, then show git status.")
        self.assertEqual(Path(task["cwd"]).resolve(), self.repo.resolve())
        self.assertTrue(any("Rule: keep answers short." in r for r in task["project_rules"]))
        self.assertFalse(self.dot.call("post_update", job_id=job, text="Planning: one file, then git status.")[1])
        wrote, err, _ = self.dot.call("write_file", job_id=job, path="hello.txt", content="hi\n")
        self.assertFalse(err)
        ran, err, _ = self.dot.call("run_command", job_id=job, command="Get-Content hello.txt; git status --short" if os.name == "nt" else "cat hello.txt && git status --short")
        self.assertEqual((ran.get("exit_code"), err), (0, False), ran)
        self.assertIn("?? hello.txt", ran["output"])
        self.dot.call("finish_task", job_id=job, answer="Created hello.txt. git status shows it untracked.")
        out, errout = proc.communicate(timeout=60)
        self.assertEqual(proc.returncode, 0, errout[-2000:])
        items = [json.loads(line).get("item", {}) for line in out.splitlines() if line.startswith("{")]
        messages = [i["text"] for i in items if i.get("type") == "agent_message"]
        thinking = " ".join(i.get("text", "") for i in items if i.get("type") == "reasoning")
        self.assertEqual(messages, ["Created hello.txt. git status shows it untracked."])
        for line in ("Pookie started working.", "Planning: one file"):
            self.assertIn(line, thinking)
        kinds = {i.get("type") for i in items}  # Codex ran Pookie's actions itself
        self.assertTrue({"command_execution", "file_change"} <= kinds, kinds)
        self.assertEqual((self.repo / "hello.txt").read_text(), "hi\n")
        if os.name != "nt":
            self.assertFalse((self.repo / "hello.txt").stat().st_mode & 0o022)
        # The finished task is closed to Pookie: no lingering shell on the Mac.
        self.assertTrue(self.dot.call("run_command", job_id=job, command="echo late")[1])

    def test_desktop_app_server_streams_live_and_question_round_trip(self):
        self.dot.subscribe(self.fake)
        app = self.app()
        tid = self.thread(app)
        app.start_turn(tid, "Rename the project?")
        job1 = self.fake.wait(1)["data"]["job_id"]
        self.dot.call("get_task", job_id=job1)
        sent_at = time.time()
        self.dot.call("post_update", job_id=job1, text="Checking names in package files.")
        # live: the delta reaches the desktop client within ~2 s, while Pookie is still working
        end, seen = time.time() + 10, None
        while time.time() < end and not seen:
            msg = app.read(0.5)
            if msg and "method" in msg:
                app.notes.append(msg)
            seen = next((m for m in app.notes if m["method"] == "item/reasoning/summaryTextDelta"
                         and "Checking names" in m["params"]["delta"]), None)
        self.assertIsNotNone(seen, "progress did not stream while Pookie was working")
        self.assertLess(seen["_at"] - sent_at, 2.5)
        for bad in ([1], ["ok", " "], ["x"] * 7, "alpha"):
            self.assertTrue(self.dot.call("ask_user", job_id=job1, question="Q?", options=bad)[1], bad)
        self.dot.call("finish_task", job_id=job1, answer="Kept the name.")
        self.assertEqual(agent_text(app.wait_turn(tid)), "Kept the name.")
        # The question round trip is in Native (card) and RelaySide (text).

    def test_two_sessions_at_once_stay_separate(self):
        self.dot.subscribe(self.fake)
        a, b = self.codex_exec("task A"), self.codex_exec("task B")
        self.fake.wait(2)
        jobs = {}
        for ev in self.fake.events[:2]:
            task, _, _ = self.dot.call("get_task", job_id=ev["data"]["job_id"])
            jobs[task["prompt"]] = ev["data"]["job_id"]
        self.assertEqual(set(jobs), {"task A", "task B"})
        self.assertNotEqual(self.fake.events[0]["data"]["session_id"], self.fake.events[1]["data"]["session_id"])
        self.dot.call("finish_task", job_id=jobs["task B"], answer="answer B")
        self.dot.call("finish_task", job_id=jobs["task A"], answer="answer A")
        for proc, want in ((a, "answer A"), (b, "answer B")):
            out, _ = proc.communicate(timeout=60)
            texts = [json.loads(line)["item"]["text"] for line in out.splitlines()
                     if '"agent_message"' in line and '"item.completed"' in line]
            self.assertEqual(texts, [want])

    def test_stop_in_codex_cancels_and_locks_out_pookie(self):
        self.dot.subscribe(self.fake)
        app = self.app()
        tid = self.thread(app)
        turn = app.start_turn(tid, "long task")
        job = self.fake.wait(1)["data"]["job_id"]
        self.dot.call("get_task", job_id=job)
        app.request("turn/interrupt", {"threadId": tid, "turnId": turn})
        end = time.time() + 15
        while time.time() < end and self.job(job)["state"] != "cancelled":
            time.sleep(0.3)
        self.assertEqual(self.job(job)["state"], "cancelled")
        _, err, content = self.dot.call("run_command", job_id=job, command="touch should_not_exist")
        self.assertTrue(err)
        self.assertIn("stopped this task", content[0]["text"])
        self.assertFalse((self.repo / "should_not_exist").exists())


    @unittest.skipUnless(os.name == "nt", "Windows process handling")
    def test_windows_cancel(self):
        self.dot.subscribe(self.fake)
        bridge.atomic_write(bridge.HOME / "config.json", bridge.encode(self.cfg))
        env = dict(os.environ, CODEX_HOME=str(self.codex_home), CODEX_DOT_BRIDGE_HOME=str(bridge.HOME))
        def cli(*args):
            return subprocess.check_output([sys.executable, bridge.__file__, *args], env=env, text=True, timeout=20)
        started = cli("delegate", "--cwd", str(self.repo), "Wait for cancellation")
        task = re.search(r"Started task (\w+)", started).group(1)
        job = self.fake.wait(1)["data"]["job_id"]
        self.dot.call("get_task", job_id=job)
        box = bridge.HOME / "delegated" / task
        pid = json.loads((box / "meta.json").read_text())["pid"]
        self.assertTrue(bridge._alive(pid))
        self.assertIn("Cancelled task", cli("cancel", task))
        self.assertFalse(bridge._alive(pid))
        self.assertEqual(bridge._outcome(box), "cancelled")
        self.assertEqual(self.job(job)["state"], "cancelled")
        self.assertIn("already ended", cli("cancel", task))

    def test_delegate_runs_a_real_codex_task_that_changes_files(self):
        # Seen in review: delegate gave codex exec no sandbox flag. On a default config.toml Codex then ran read-only,
        # so the Dot could neither write a file nor run a command that writes.
        self.dot.subscribe(self.fake)
        config = self.codex_home / "config.toml"
        config.write_text(config.read_text().replace('sandbox_mode = "workspace-write"\n', ""))
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.codex_home)}), \
                mock.patch.object(bridge, "CODEX_CONFIG", config), mock.patch("builtins.print") as printed:
            bridge.delegate("Write made.txt, then run touch ran.txt.", str(self.repo), self.cfg)
            task = re.search(r"Started task (\w+)", str(printed.call_args_list)).group(1)
            job = self.fake.wait(1, timeout=60)["data"]["job_id"]
            self.dot.call("get_task", job_id=job)
            _, err, content = self.dot.call("write_file", job_id=job, path="made.txt", content="x\n")
            self.assertFalse(err, content)
            ran, err, content = self.dot.call("run_command", job_id=job, command="New-Item ran.txt -ItemType File" if os.name == "nt" else "touch ran.txt")
            self.assertEqual((err, ran.get("exit_code")), (False, 0), ran)
            self.dot.call("finish_task", job_id=job, answer="Made both files.")
            printed.reset_mock()
            bridge.wait([task], timeout=120)
        said = "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0])
        self.assertIn(f"Task {task} done", said)
        self.assertTrue((self.repo / "made.txt").exists() and (self.repo / "ran.txt").exists())
        self.assertNotIn("fallback", self.logged())  # Codex ran both actions itself


    def test_a_worktree_task_runs_in_real_codex_and_comes_back(self):
        self.dot.subscribe(self.fake)
        subprocess.run(["git", "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "--allow-empty", "-m", "first"],
                       cwd=self.repo, check=True)
        config = self.codex_home / "config.toml"
        config.write_text(config.read_text().replace('sandbox_mode = "workspace-write"\n', ""))
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.codex_home)}), \
                mock.patch.object(bridge, "CODEX_CONFIG", config), mock.patch("builtins.print") as printed:
            bridge.delegate("Write made.txt, then run touch ran.txt.", str(self.repo), self.cfg, worktree=True)
            task = re.search(r"Started task (\w+)", str(printed.call_args_list)).group(1)
            job = self.fake.wait(1, timeout=60)["data"]["job_id"]
            got, _, _ = self.dot.call("get_task", job_id=job)
            self.assertIn("new git worktree of", got["prompt"])
            self.assertTrue(bridge.inside(got["repo_root"], bridge.worktrees()), got["repo_root"])
            _, err, content = self.dot.call("write_file", job_id=job, path="made.txt", content="x\n")
            self.assertFalse(err, content)
            ran, err, content = self.dot.call("run_command", job_id=job, command="New-Item ran.txt -ItemType File" if os.name == "nt" else "touch ran.txt")
            self.assertEqual((err, ran.get("exit_code")), (False, 0), ran)
            self.dot.call("finish_task", job_id=job, answer="Made both files.")
            bridge.wait([task], timeout=120)
            self.assertFalse((self.repo / "made.txt").exists())
            bridge.apply(task)
        self.assertTrue((self.repo / "made.txt").exists() and (self.repo / "ran.txt").exists())
        self.assertEqual(bridge.open_worktrees(), "")
        self.assertNotIn("fallback", self.logged())  # Codex ran both actions itself, in its sandbox


class Failures(RelayCase):
    def test_no_pookie_subscribed_says_so_in_codex(self):
        proc = self.codex_exec("hello")
        out, _ = proc.communicate(timeout=60)
        self.assertIn("Pookie isn't connected", out)
        self.assertEqual(self.fake.events, [])

    def test_delivery_failure_is_reported(self):
        self.dot.subscribe(self.fake)
        self.fake.fail_status = 503
        out, _ = self.codex_exec("hello").communicate(timeout=60)
        self.assertIn("Couldn't reach Pookie", out)

    def test_gone_subscription_is_removed(self):
        self.dot.subscribe(self.fake)
        self.fake.fail_status = 410
        self.codex_exec("hello").communicate(timeout=60)
        self.assertEqual(self.relay.live_subs(), [])

    def test_pookie_never_starts(self):
        self.cfg["pickup_timeout_s"] = 2
        self.dot.subscribe(self.fake)
        out, _ = self.codex_exec("hello").communicate(timeout=60)
        self.assertIn("didn't start within", out)

    def test_pookie_goes_silent(self):
        self.cfg["idle_timeout_s"] = 2
        self.dot.subscribe(self.fake)
        proc = self.codex_exec("hello")
        self.dot.call("get_task", job_id=self.fake.wait(1)["data"]["job_id"])
        out, _ = proc.communicate(timeout=60)
        self.assertIn("No word from Pookie", out)

    def test_old_history_is_pruned_on_start(self):
        self.relay.db.execute("INSERT INTO jobs (id, session, turn, cwd, state, delivery, created, touched, context) "
                              "VALUES ('a'||hex(randomblob(11)),'s','t','/','done','sent',?,?,'{}')", (time.time() - 31 * 86400, 0))
        old_files = bridge.HOME / "files" / "old"
        old_files.mkdir(parents=True)
        os.utime(old_files, (time.time() - 31 * 86400,) * 2)
        bridge.Relay(self.cfg, transport=self.fake).db.close()
        self.assertEqual(self.relay.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
        self.assertFalse(old_files.exists())

    def test_state_from_before_lanes_is_upgraded(self):
        home = self.dir / "old-home"
        home.mkdir()
        db = sqlite3.connect(home / "state.sqlite")
        db.executescript("""
            CREATE TABLE jobs (id TEXT PRIMARY KEY, session TEXT, turn TEXT, cwd TEXT, state TEXT, delivery TEXT,
                created REAL, touched REAL, context TEXT);
            CREATE TABLE updates (seq INTEGER PRIMARY KEY AUTOINCREMENT, job TEXT, kind TEXT, text TEXT, ts REAL);
            CREATE TABLE subs (id TEXT PRIMARY KEY, url TEXT, secret TEXT, expires REAL);
            CREATE TABLE notes (seq INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT, text TEXT, ts REAL);""")
        db.execute("INSERT INTO subs VALUES ('sub_old', ?, 'whsec_x', ?)", (CALLBACK, time.time() + 3600))
        db.execute("INSERT INTO jobs VALUES ('old1', 's', 't', '/', 'active', 'sent', ?, ?, '{}')", (time.time(), time.time()))
        db.commit()
        db.close()
        saved = bridge.HOME
        bridge.HOME = home
        try:
            relay = bridge.Relay(self.cfg, transport=self.fake)
            self.addCleanup(relay.db.close)
        finally:
            bridge.HOME = saved
        self.assertEqual([s[4] for s in relay.live_subs()], [None])  # the existing chat keeps taking every lane
        self.assertEqual(relay.job("old1")["state"], "expired")
        for table, column in (("jobs", "lane"), ("jobs", "root"), ("jobs", "fresh"), ("subs", "lane"), ("notes", "root")):
            self.assertIn(column, {r[1] for r in relay.db.execute(f"PRAGMA table_info({table})")})

    def test_restart_ends_open_jobs(self):
        self.dot.subscribe(self.fake)
        proc = self.codex_exec("hello")
        job = self.fake.wait(1)["data"]["job_id"]
        bridge.Relay(self.cfg, transport=self.fake).db.close()  # what a daemon restart does on boot
        self.assertEqual(self.job(job)["state"], "expired")
        out, _ = proc.communicate(timeout=60)
        self.assertIn("The bridge restarted", out)

    def test_retried_turn_reattaches_instead_of_duplicating(self):
        self.dot.subscribe(self.fake)
        meta = json.dumps({"request_kind": "turn", "agent_name": "/root", "thread_id": "t1", "turn_id": "u1"})
        results = []
        threads = [threading.Thread(target=lambda: results.append(self.raw_responses({"x-codex-turn-metadata": meta})))
                   for _ in range(2)]
        threads[0].start()
        job = self.fake.wait(1)["data"]["job_id"]
        threads[1].start()
        time.sleep(0.5)
        self.dot.call("get_task", job_id=job)
        self.dot.call("finish_task", job_id=job, answer="once")
        for t in threads:
            t.join(30)
        self.assertEqual(len(self.fake.events), 1)
        self.assertEqual([r[0] for r in results], [200, 200])
        self.assertTrue(all('"delta": "once"' in r[1] for r in results))

    def test_background_requests_never_reach_pookie(self):
        self.dot.subscribe(self.fake)
        png = "data:image/png;base64,iVBORw0KGgo="
        body = {"model": "x", "stream": True, "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix the login bug\nmore"}]},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Fixed it."}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "\n  Now add tests please"},
                                                            {"type": "input_image", "image_url": png}]}]}

        def reply_text(sse):
            return "".join(json.loads(line[6:])["delta"] for line in sse.splitlines()
                           if line.startswith("data: ") and '"response.output_text.delta"' in line)
        status, text = self.raw_responses({"x-codex-turn-metadata": json.dumps({"request_kind": "compaction"})}, body)
        self.assertEqual(status, 200)
        summary = reply_text(text)
        for part in ("user: Fix the login bug", "assistant: Fixed it.", "Now add tests please"):
            self.assertIn(part, summary)
        status, text = self.raw_responses({"x-codex-turn-metadata": json.dumps({"request_kind": "guardian_housekeeper"})}, body)
        self.assertEqual(reply_text(text), "Now add tests please")  # a title, not placeholder text
        status, text = self.raw_responses({"x-codex-turn-metadata": json.dumps({"agent_name": "/root/worker"})},
                                          {"model": "x", "stream": True, "input": []})
        self.assertEqual(reply_text(text), "Pookie chat")
        self.assertEqual(self.fake.events, [])
        self.assertEqual(list((bridge.HOME / "files").glob("*")) if (bridge.HOME / "files").exists() else [], [])

    def test_desktop_helper_turns_never_reach_pookie(self):
        # The desktop app names chats (and writes descriptions, commit messages...) with hidden turns that ask for
        # a structured JSON answer. Seen live: each one woke Pookie as a second task.
        self.dot.subscribe(self.fake)
        app = self.app()
        tid = app.request("thread/start", {"modelProvider": "pookie", "model": bridge.MODEL_SLUG,
                                           "cwd": str(self.repo), "ephemeral": True})["thread"]["id"]
        prompt = ("You are a helpful assistant. You will be presented with a user prompt, and your job is to provide "
                  "a short title for a task that will be created from that prompt.\n\nUser prompt:\n"
                  "Fix the login bug on the mobile signup page\nand add tests")
        schema = {"type": "object", "additionalProperties": False, "required": ["title", "description"],
                  "properties": {"title": {"type": "string", "maxLength": 36}, "description": {"type": "string"}}}
        app.request("turn/start", {"threadId": tid, "input": [{"type": "text", "text": prompt}], "outputSchema": schema})
        answer = json.loads(agent_text(app.wait_turn(tid)))
        self.assertEqual(answer, {"title": "Fix the login bug on the mobile sig…",
                                  "description": "Fix the login bug on the mobile signup page"})
        self.assertEqual(self.fake.events, [])
        self.assertEqual(self.relay.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)

        # Any schema shape gets a valid answer; a forked helper finds the user's words in the history.
        body = {"model": "x", "stream": True, "text": {"format": {"type": "json_schema", "name": "out", "strict": True, "schema": {
            "type": "object", "properties": {
                "summary": {"type": "string", "minLength": 1}, "n": {"type": "integer"}, "ok": {"type": "boolean"},
                "tags": {"type": "array", "items": {"type": "string"}}, "kind": {"enum": ["a", "b"]},
                "maybe": {"anyOf": [{"type": "null"}, {"type": "string"}]}, "inner": {"type": "object", "properties": {"x": {"type": "number"}}}}}}},
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Ship the dark mode"}]},
                      {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "You are in a fork of an existing Codex thread."}]}]}
        _, sse = self.raw_responses({}, body)
        text = "".join(json.loads(line[6:])["delta"] for line in sse.splitlines()
                       if line.startswith("data: ") and '"response.output_text.delta"' in line)
        self.assertEqual(json.loads(text), {"summary": "Ship the dark mode", "n": 0, "ok": False, "tags": [], "kind": "a",
                                            "maybe": None, "inner": {"x": 0}})
        self.assertEqual(self.fake.events, [])
        self.assertIn("local_reply kind=structured", (bridge.HOME / "bridge.log").read_text())

        # Re-titling sends recent turns as JSON after the marker; the title comes from the latest user request.
        retitle = ("You are a helpful assistant.\n\nUser prompt:\nName the current task from these recent exchanges, "
                   "prioritizing the latest user request. Use the previous title only for context.\n"
                   + json.dumps({"previousTitle": "Old", "turns": [{"user": "Add search"}, {"user": "Now fix pagination", "assistant": "ok"}, {"assistant": "x"}]}))
        body = {"model": "x", "stream": True, "text": {"format": {"type": "json_schema", "name": "t", "schema": schema}},
                "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": retitle}]}]}
        _, sse = self.raw_responses({}, body)
        text = "".join(json.loads(line[6:])["delta"] for line in sse.splitlines()
                       if line.startswith("data: ") and '"response.output_text.delta"' in line)
        self.assertEqual(json.loads(text), {"title": "Now fix pagination", "description": "Now fix pagination"})
        self.assertEqual(self.fake.events, [])

    def test_settings_connection_test_is_answered_locally(self):
        # Settings > Model Providers > Test connection: a 30 s test that woke Pookie live (20 s round trip).
        self.dot.subscribe(self.fake)
        app = self.app()
        tid = app.request("thread/start", {
            "modelProvider": "pookie", "model": bridge.MODEL_SLUG, "cwd": str(self.repo), "ephemeral": True,
            "approvalPolicy": "never", "sandbox": "read-only",
            "baseInstructions": "This is a connection test. Reply with exactly gateway-ok. Do not use tools or read files.",
            "developerInstructions": "Reply with exactly gateway-ok. Do not use tools."})["thread"]["id"]
        start = time.time()
        app.start_turn(tid, "Reply with exactly: gateway-ok")
        turn = app.wait_turn(tid)
        self.assertEqual((turn["status"], agent_text(turn)), ("completed", "gateway-ok"))
        self.assertLess(time.time() - start, 5)
        self.assertEqual(self.fake.events, [])
        self.assertIn("local_reply kind=connection_test", (bridge.HOME / "bridge.log").read_text())
        # The same words in a normal chat still go to Pookie.
        proc = self.codex_exec("Reply with exactly: gateway-ok")
        self.addCleanup(proc.communicate, timeout=30)
        self.assertEqual(len([self.fake.wait(1)]), 1)

    def test_only_the_newest_pookie_chat_gets_tasks(self):
        other = "https://chatgpt.com/backend-api/mcp/events/callback/second"
        self.dot.subscribe(self.fake)
        newest = self.dot.subscribe(self.fake, url=other)["result"]["id"]
        self.assertEqual([s[0] for s in self.relay.live_subs()], [newest])
        proc = self.codex_exec("hi")
        self.addCleanup(proc.communicate, timeout=30)
        self.fake.wait(1)
        time.sleep(0.5)
        self.assertEqual(len(self.fake.events), 1)

    def test_empty_input_does_not_create_a_job(self):
        self.dot.subscribe(self.fake)
        status, text = self.raw_responses(body={"model": "x", "stream": True, "input": []})
        self.assertIn("couldn't find a message", text)
        self.assertEqual(self.fake.events, [])


class Wake(RelayCase):
    """A run that dies mid-task: the task goes out again and the next run goes on from there."""

    def test_a_silent_run_is_replaced_and_the_task_ends_well(self):
        # Seen live on 12-21: runs died mid-task on every lane, and each task hung for an hour, then failed.
        self.cfg.update(wake_s=2, idle_timeout_s=60)
        job = self.raw_job()
        self.dot.call("write_file", job_id=job, path="half.py", content="x = 1\n")
        self.dot.call("run_command", job_id=job, command="python3 half.py")
        again = self.fake.wait(2, timeout=15)  # the run says nothing more
        self.assertEqual(again["data"]["job_id"], job)
        self.assertNotEqual(again["eventId"], self.fake.events[0]["eventId"])  # ChatGPT may drop an ID it has seen
        self.assertIn("Sending it the task again", self.updates_text(job))
        got, err, _ = self.dot.call("get_task", job_id=job)
        self.assertFalse(err)
        self.assertEqual(got["progress_so_far"], ["wrote half.py", "$ python3 half.py -> exit 0"])
        self.dot.call("finish_task", job_id=job, answer="checked")
        self.assertFalse(self.dot.call("finish_task", job_id=job, answer="Done after a restart.")[1])
        self.raw_thread.join(20)
        self.assertIn("Done after a restart.", self.raw_result["r"][1])
        self.assertTrue(self.dot.call("get_task", job_id=job)[1])  # the first run wakes up late: the task is over

    def test_a_task_nobody_started_goes_out_again(self):
        self.cfg.update(pickup_wake_s=1, pickup_timeout_s=4)
        self.dot.subscribe(self.fake)
        out = {}
        self.raw_thread = threading.Thread(target=lambda: out.update(r=self.raw_responses()))
        self.raw_thread.start()
        self.fake.wait(3, timeout=15)
        self.raw_thread.join(20)
        self.assertIn("didn't start within", out["r"][1])  # and it still ends if nobody ever comes
        self.assertEqual(len({e["eventId"] for e in self.fake.events}), len(self.fake.events))

    def test_late_delivery_and_wake_leave_a_finished_job_closed(self):
        job = self.raw_job()
        self.dot.call("finish_task", job_id=job, answer="ok")
        count = len(self.fake.events)
        self.relay.wake(job, 10)
        self.assertEqual(len(self.fake.events), count)
        self.relay.deliver(job)
        self.assertEqual(self.job(job)["state"], "done")
        self.assertTrue(self.dot.call("get_task", job_id=job)[1])

    def test_read_activity(self):
        job = self.raw_job()
        with self.relay.cond:
            before = self.relay.job(job)["touched"]
        self.assertFalse(self.dot.call("list_files", job_id=job)[1])
        self.assertGreater(self.relay.job(job)["touched"], before)

    def test_a_working_run_is_left_alone(self):
        self.cfg.update(wake_s=3)
        job = self.raw_job()
        for _ in range(5):  # a word every second, 5 s in all
            time.sleep(1)
            self.dot.call("post_update", job_id=job, text="still on it")
        self.assertEqual(len(self.fake.events), 1)
        with self.relay.cond:  # waiting for the user to approve a command in Codex isn't silence of the Dot
            self.relay.calls["x"] = {"id": "x", "job": job, "kind": "command", "state": "pending", "created": time.time(),
                                     "sent": None, "batch": None, "result": None, "payload": {}, "extra": {}}
            self.relay.native[job] = {"exec_command": True}
            self.relay.calls["x"]["state"] = "sent"
            self.relay.calls["x"]["sent"] = time.time()
        time.sleep(5)
        self.assertEqual(len(self.fake.events), 1)


class Steps(RelayCase):
    """do_steps: many steps for one model turn. And the check before a task may finish."""

    def steps(self, job, *steps):
        out, err, content = self.dot.call("do_steps", job_id=job, steps=list(steps))
        self.assertFalse(err, content)
        return out

    def test_cancel_during_batch_prevents_next_write(self):
        job = self.raw_job()
        result = {}
        worker = threading.Thread(target=lambda: result.update(self.steps(
            job, {"tool": "run_command", "command": "touch started; sleep 2"},
            {"tool": "write_file", "path": "late", "content": "bad"})))
        worker.start()
        self.wait_for(lambda: (self.repo / "started").exists())
        self.assertIn("still running", self.dot.call("finish_task", job_id=job, answer="ok")[2][0]["text"])
        with self.relay.cond:
            self.relay._end(job, "cancelled", "error", "Stopped")
        worker.join(10)
        self.assertIn("stopped", result["results"][-1]["error"])
        self.assertFalse((self.repo / "late").exists())
        self.assertNotIn(job, self.relay.journal)
        self.assertNotIn(job, self.relay.busy)

    def test_exhausted_budget_skips_the_write(self):
        job = self.raw_job()
        self.cfg["native_wait_s"] = 0
        out = self.steps(job, {"tool": "write_file", "path": "late", "content": "bad"})
        self.assertEqual(out["not_run"], 1)
        self.assertIn("out of time", out["note"])
        self.assertFalse((self.repo / "late").exists())

    def test_steer_stops_a_batch_before_the_next_write(self):
        job = self.raw_job()
        with self.relay.cond:
            self.relay.steers[job] = ["don't write files"]
        out = self.steps(job, {"tool": "write_file", "path": "wrong", "content": "x"})
        self.assertEqual(out["not_run"], 1)
        self.assertEqual(out["user_added"], ["don't write files"])
        self.assertFalse((self.repo / "wrong").exists())

    def test_read_batch(self):
        job = self.raw_job()
        (self.repo / "sample").write_text("hello")
        read = {"tool": "read_file", "path": "sample"}
        out, err, content = self.dot.call("read_steps", job_id=job, steps=[read] * 20)
        self.assertFalse(err, content)
        self.assertEqual([r["content"] for r in out["results"]], ["hello"] * 20)
        for tool in ("write_file", "edit_file", "run_command", "do_steps", None, []):
            bad = dict(tool=tool, path="sample", content="wrong", command="touch bad")
            self.assertTrue(self.dot.call("read_steps", job_id=job, steps=[read, bad])[1])
        self.assertEqual((self.repo / "sample").read_text(), "hello")
        self.assertFalse((self.repo / "bad").exists())
        for value in (0, 111, False, None):
            out = self.steps(job, {"tool": "run_command", "command": "touch bad", "timeout_seconds": value})
            self.assertIn("error", out["results"][0])
        self.assertFalse((self.repo / "bad").exists())

    def test_review_after_retry(self):
        job = self.raw_job()
        self.dot.call("write_file", job_id=job, path="a.py", content="x = 1")
        self.assertTrue(self.dot.call("finish_task", job_id=job, answer="ok")[1])
        self.dot.call("write_file", job_id=job, path="a.py", content="x = 2")
        self.dot.call("run_command", job_id=job, command="exit 2")
        self.assertTrue(self.dot.call("finish_task", job_id=job, answer="ok")[1])
        self.assertFalse(self.dot.call("finish_task", job_id=job, answer="ok")[1])
        self.raw_thread.join(20)
        self.assertIn("last command failed", self.raw_result["r"][1])

    def test_steps_run_in_order_and_stop_at_a_failure(self):
        job = self.raw_job()
        out = self.steps(job, {"tool": "write_file", "path": "a.py", "content": "x = 1\n"},
                         {"tool": "edit_file", "path": "a.py", "old_string": "1", "new_string": "2"},
                         {"tool": "read_file", "path": "a.py"}, {"tool": "list_files"}, {"tool": "search", "pattern": "x ="},
                         {"tool": "run_command", "command": "cat a.py"})
        self.assertEqual([r["tool"] for r in out["results"]],
                         ["write_file", "edit_file", "read_file", "list_files", "search", "run_command"])
        self.assertEqual((out["results"][2]["content"], out["results"][5]["output"]), ("x = 2", "x = 2\n"))
        self.assertNotIn("not_run", out)
        for bad in ({"tool": "edit_file", "path": "a.py", "old_string": "zzz", "new_string": "q"},
                    {"tool": "run_command", "command": "exit 3"}, {"tool": "read_file", "path": "nope"},
                    {"tool": "write_file", "path": "b"}):
            out = self.steps(job, {"tool": "read_file", "path": "a.py"}, bad, {"tool": "write_file", "path": "no.txt", "content": "x"})
            self.assertEqual((len(out["results"]), out["not_run"]), (2, 1), bad)
            self.assertIn("step 2 failed", out["note"])
            self.assertFalse((self.repo / "no.txt").exists())
        for bad in ([], [{"tool": "finish_task"}], [{"tool": "do_steps"}], ["x"], None, [{"tool": "list_files"}] * 21):
            self.assertTrue(self.dot.call("do_steps", job_id=job, steps=bad)[1], bad)
        secret = self.steps(job, {"tool": "read_file", "path": str(bridge.HOME / "config.json")})
        self.assertIn("secrets", secret["results"][0]["error"])  # the same rules as the tools themselves
        (self.repo / "p.png").write_bytes(b"x")
        self.assertIn("read_file", self.steps(job, {"tool": "read_file", "path": "p.png"})["results"][0]["error"])
        (self.repo / "big.txt").write_text("y" * 450_000)
        out = self.steps(job, {"tool": "read_file", "path": "big.txt"}, {"tool": "list_files"})
        self.assertIn("too long", out["note"])

    def test_steps_share_one_time_limit(self):
        self.cfg["native_wait_s"] = 14
        job = self.raw_job()
        started = time.time()
        out = self.steps(job, *[{"tool": "run_command", "command": "sleep 3", "timeout_seconds": 60}] * 6)
        self.assertLess(time.time() - started, 15)
        self.assertIn("not_run", out)

    def test_finish_asks_once_for_a_check_and_marks_untested_work(self):
        job = self.raw_job()
        self.dot.call("write_file", job_id=job, path="notes.md", content="words\n")
        self.steps(job, {"tool": "write_file", "path": "a.py", "content": "x = 1\n"})
        _, err, content = self.dot.call("finish_task", job_id=job, answer="Done.")
        self.assertTrue(err)
        self.assertIn("You changed a.py. No command ran after your last edit", content[0]["text"])
        self.assertFalse(self.dot.call("finish_task", job_id=job, answer="Done.")[1])  # only once
        self.raw_thread.join(20)
        self.assertIn("final version is untested", self.raw_result["r"][1])
        job = self.raw_job()
        self.steps(job, {"tool": "write_file", "path": "a.py", "content": "x = 2\n"}, {"tool": "run_command", "command": "python3 a.py"})
        self.assertNotIn("No command ran", self.dot.call("finish_task", job_id=job, answer="Done.")[2][0]["text"])
        self.dot.call("finish_task", job_id=job, answer="Done.")
        self.raw_thread.join(20)
        self.assertNotIn("untested", self.raw_result["r"][1])
        job = self.raw_job()  # text files and questions need no check
        self.dot.call("write_file", job_id=job, path="notes.md", content="more\n")
        self.assertFalse(self.dot.call("finish_task", job_id=job, answer="Done.")[1])


class Security(RelayCase):
    def test_codex_endpoint_needs_token(self):
        self.assertEqual(self.raw_responses(token="wrong")[0], 401)

    def test_mcp_endpoint_needs_tunnel_token(self):
        self.assertEqual(Dot(self.port, "wrong").post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[0], 401)

    def test_browsers_and_rebinding_are_blocked(self):
        self.assertEqual(self.raw_responses({"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.raw_responses({"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.raw_responses({"Host": "evil.example:80"})[0], 403)
        self.assertEqual(self.dot.post({"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Origin": "https://x"})[0], 403)

    def test_body_rules(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", "/mcp", b"x", {"Content-Type": "text/plain", bridge.DOT_HEADER: self.cfg["dot_token"]})
        self.assertEqual(conn.getresponse().status, 415)
        conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("POST", "/mcp")
        conn.putheader(bridge.DOT_HEADER, self.cfg["dot_token"])
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(bridge.DOT_BODY_LIMIT + 1))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()
        status, out = self.dot.post({"jsonrpc": "2.0", "id": 1, "method": 5})
        self.assertEqual(out["error"]["code"], -32600)
        status, out = self.dot.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(status, 202)

    def test_subscription_rules(self):
        for url in ("http://chatgpt.com/events/x", "https://evil.example/events/x", "https://chatgpt.com.evil.io/e",
                    "https://user@chatgpt.com/e"):
            self.fake.secrets[url] = "whsec_" + base64.b64encode(os.urandom(32)).decode()
            out = self.dot.rpc("events/subscribe", {"name": bridge.EVENT, "arguments": {},
                                                    "delivery": {"mode": "webhook", "url": url, "secret": self.fake.secrets[url]}})
            self.assertEqual(out["error"]["code"], -32015, url)
        bad_secret = self.dot.rpc("events/subscribe", {"name": bridge.EVENT, "arguments": {},
                                                       "delivery": {"mode": "webhook", "url": CALLBACK, "secret": "whsec_AAAA"}})
        self.assertEqual(bad_secret["error"]["code"], -32015)
        self.fake.echo = False
        self.assertEqual(self.dot.subscribe(self.fake)["error"]["data"]["reason"], "challenge_failed")
        self.fake.echo = True
        first = self.dot.subscribe(self.fake)["result"]
        second = self.dot.rpc("events/subscribe", {"name": bridge.EVENT, "arguments": {}, "delivery": {
            "mode": "webhook", "url": CALLBACK, "secret": self.fake.secrets[CALLBACK]}})["result"]
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(self.relay.live_subs()), 1)
        self.assertEqual(self.dot.rpc("events/list")["result"]["events"][0]["name"], bridge.EVENT)
        self.assertEqual(self.dot.rpc("events/unsubscribe", {"name": bridge.EVENT, "arguments": {},
                                                             "delivery": {"mode": "webhook", "url": CALLBACK}})["result"], {})
        self.assertEqual(self.relay.live_subs(), [])

    def test_mcp_handshake(self):
        init = self.dot.rpc("initialize", {"protocolVersion": "2025-06-18"})["result"]
        self.assertEqual(init["capabilities"], {"tools": {}, "events": {}})
        self.assertIn("finish_task", init["instructions"])
        names = [t["name"] for t in self.dot.rpc("tools/list")["result"]["tools"]]
        self.assertEqual(names, ["list_tasks", "get_task", "wait_next", "get_history", "post_update", "update_plan", "save_note",
                                 "get_skill", "list_files", "search", "read_file", "read_steps", "do_steps", "run_command", "command_output", "wait_call",
                                 "edit_file", "write_file", "ask_user", "finish_task"])


class Protocol(RelayCase):
    def test_tool_hints_tell_chatgpt_what_can_do_harm(self):
        # Seen live: every progress line and plan asked the user for approval in ChatGPT. An unset hint counts as harmful.
        tools = bridge.mcp(self.relay, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        hints = {t["name"]: t["annotations"] for t in tools}
        self.assertEqual({n for n, h in hints.items() if h["destructiveHint"]},
                         {"do_steps", "run_command", "command_output", "edit_file", "write_file"})
        self.assertEqual({n for n, h in hints.items() if h["openWorldHint"]}, {"do_steps", "run_command", "command_output"})
        self.assertTrue(hints["read_steps"]["readOnlyHint"])
        self.assertFalse(any(h["readOnlyHint"] and h["destructiveHint"] for h in hints.values()))

    def test_mcp_edges(self):
        rpc = self.dot.rpc
        self.assertEqual(rpc("server/discover")["result"]["capabilities"], {"tools": {}, "events": {}})
        self.assertEqual(rpc("ping")["result"], {})
        self.assertEqual(rpc("nope")["error"]["code"], -32601)
        self.assertEqual(self.dot.post({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": [1]})[1]["error"]["code"], -32602)
        self.assertEqual(rpc("initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"], bridge.PROTOCOLS[-1])
        status, out = self.dot.post([{"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                     {"jsonrpc": "2.0", "method": "notifications/initialized"}])
        self.assertEqual((status, [r["id"] for r in out]), (200, [1]))
        self.assertEqual(self.dot.post([{"jsonrpc": "2.0", "method": "notifications/x"}])[0], 202)
        secret = "whsec_" + base64.b64encode(os.urandom(32)).decode()
        good = {"name": bridge.EVENT, "arguments": {}, "delivery": {"mode": "webhook", "url": CALLBACK, "secret": secret}}
        for change in ({"name": "other"}, {"arguments": {"x": 1}}, {"delivery": {"mode": "poll"}}, {"ttlMs": 5}):
            self.assertEqual(rpc("events/subscribe", {**good, **change})["error"]["code"], -32602, change)
        bad_url = {**good, "delivery": {**good["delivery"], "url": "https://evil.example/hook"}}
        self.assertEqual(rpc("events/subscribe", bad_url)["error"]["code"], -32015)
        logged = (bridge.HOME / "bridge.log").read_text()
        self.assertIn("rpc_rejected method=events/subscribe error=callback_url_not_allowed host=evil.example", logged)
        self.assertIn("error=Unknown_event host=", logged)
        self.assertNotIn(secret, logged)
        self.fake.secrets[CALLBACK] = secret
        self.assertIsNotNone(rpc("events/subscribe", {**good, "ttlMs": 120_000})["result"]["refreshBefore"])
        out = self.dot.post({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_tasks", "arguments": [1]}})
        self.assertTrue(out[1]["result"]["isError"])
        with mock.patch.object(self.relay, "tool", side_effect=KeyError("boom")):
            _, err, content = self.dot.call("list_tasks")
        self.assertTrue(err)
        self.assertIn("KeyError", content[0]["text"])


    def test_cancel_ends_a_delegated_turn_at_once(self):
        # Seen in review: after cancel killed codex exec, the job stayed active for up to 15 min and held the project.
        self.dot.subscribe(self.fake)
        meta = {"request_kind": "turn", "agent_name": "/root", "thread_id": "th-1", "turn_id": "t1"}
        thread = threading.Thread(target=lambda: self.raw_responses({"x-codex-turn-metadata": json.dumps(meta)}))
        thread.start()
        job = self.fake.wait(1)["data"]["job_id"]

        def post(token, body):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            conn.request("POST", "/cancel", json.dumps(body).encode(),
                         {"Content-Type": "application/json", bridge.CODEX_HEADER: token})
            resp = conn.getresponse()
            data = json.loads(resp.read() or b"{}")
            conn.close()
            return resp.status, data
        self.assertEqual(post("wrong", {"session": "th-1"})[0], 401)
        self.assertEqual(self.job(job)["state"], "queued")
        self.assertEqual(post(self.cfg["codex_token"], {"session": "th-1"}), (200, {"cancelled": 1}))
        self.assertEqual(self.job(job)["state"], "cancelled")
        self.assertTrue(bridge.bridge_cancel(self.cfg, "th-1") is True)  # the CLI's client, nothing left to end
        thread.join(30)
    def test_http_edges(self):
        def raw(method, path, body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            conn.request(method, path, body, headers or {})
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return resp.status
        self.assertEqual(raw("GET", "/healthz"), 200)
        self.assertEqual(raw("GET", "/mcp"), 405)
        self.assertEqual(raw("GET", "/elsewhere"), 404)
        self.assertEqual(raw("DELETE", "/mcp"), 405)
        self.assertEqual(raw("POST", "/elsewhere", b"{}", {"Content-Type": "application/json"}), 404)
        self.assertEqual(raw("POST", "/mcp", b"{not json", {"Content-Type": "application/json",
                                                            bridge.DOT_HEADER: self.cfg["dot_token"]}), 400)
        status, text = self.raw_responses({"x-codex-turn-metadata": "{broken"})
        self.assertIn("Pookie isn't connected", text)  # bad metadata still counts as a normal turn

    def test_keepalive_while_pookie_is_quiet(self):
        self.dot.subscribe(self.fake)
        bridge.PING_S = 0.2
        try:
            result = {}
            t = threading.Thread(target=lambda: result.update(r=self.raw_responses()))
            t.start()
            job = self.fake.wait(1)["data"]["job_id"]
            self.dot.call("get_task", job_id=job)
            time.sleep(2.5)  # the stream loop wakes at least once a second
            self.dot.call("finish_task", job_id=job, answer="ok")
            t.join(20)
        finally:
            bridge.PING_S = 10
        self.assertIn(": keepalive", result["r"][1])

    def test_limits_and_bad_inputs(self):
        self.dot.subscribe(self.fake)
        body = {"model": "x", "stream": True, "input": [
            {"type": "message", "role": "user", "content": f"<environment_context><cwd>{self.repo}</cwd></environment_context>"},
            {"type": "message", "role": "user", "content": "plain string prompt"},
            {"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": "look"},
                {"type": "input_image", "image_url": "data:image/png;base64,@@@not-base64"},
                {"type": "input_image", "image_url": "https://example.com/a.png"}]}]}
        t = threading.Thread(target=lambda: self.raw_responses(body=body))
        t.start()
        job = self.fake.wait(1)["data"]["job_id"]
        task, _, _ = self.dot.call("get_task", job_id=job)
        self.assertEqual(task["images"], ["https://example.com/a.png"])  # broken data URL skipped, link kept
        self.assertEqual(task["history"], [{"role": "user", "text": "plain string prompt"}])
        self.assertTrue(self.dot.call("write_file", job_id=job, path="big.txt", content="x" * (bridge.WRITE_LIMIT + 1))[1])
        (self.repo / "huge.png").write_bytes(b"\x89PNG" + b"0" * bridge.WRITE_LIMIT)
        self.assertTrue(self.dot.call("read_file", job_id=job, path=str(self.repo / "huge.png"))[1])
        self.dot.call("finish_task", job_id=job, answer="ok")
        t.join(20)

    def test_log_rotates(self):
        bridge.HOME.mkdir(parents=True, exist_ok=True)
        (bridge.HOME / "bridge.log").write_bytes(b"x" * (5 * 1024 * 1024 + 1))
        bridge.log("rotate_check", a=1)
        self.assertTrue((bridge.HOME / "bridge.log.1").exists())
        self.assertIn("rotate_check", (bridge.HOME / "bridge.log").read_text())


class Tools(RelayCase):
    """Relay-side tools: the path used when Codex doesn't offer its own tools."""

    def active_job(self):
        self.dot.subscribe(self.fake)
        self.raw_result = {}
        self.raw_thread = threading.Thread(target=lambda: self.raw_result.update(r=self.raw_responses()))
        self.raw_thread.start()
        job = self.fake.wait(1)["data"]["job_id"]
        self.assertTrue(self.dot.call("run_command", job_id=job, command="true")[1])  # must claim first
        self.dot.call("get_task", job_id=job)
        return job

    def test_new_files_get_normal_modes(self):
        # The daemon runs with umask 077 for its secrets; that must not leak into the user's project.
        job = self.active_job()
        old = os.umask(0o077)
        try:
            self.dot.call("run_command", job_id=job, command="touch made.txt && mkdir made_dir")
            self.dot.call("write_file", job_id=job, path="new/deeper/f.txt", content="x")
        finally:
            os.umask(old)
        modes = {p: (self.repo / p).stat().st_mode & 0o777 for p in ("made.txt", "made_dir", "new", "new/deeper", "new/deeper/f.txt")}
        self.assertEqual(modes, {"made.txt": 0o644, "made_dir": 0o755, "new": 0o755, "new/deeper": 0o755, "new/deeper/f.txt": 0o644})

    def test_get_task_names_the_subagent_model_from_config(self):
        job = self.active_job()
        self.assertNotIn("start_subagent_with", self.dot.call("get_task", job_id=job)[0])
        self.cfg["subagent"] = "GPT-6.2 Astra, Max effort"
        self.assertEqual(self.dot.call("get_task", job_id=job)[0]["start_subagent_with"], "GPT-6.2 Astra, Max effort")

    def test_file_tools_keep_out_of_the_bridge_s_secrets(self):
        # Seen in review: read_file returned the bridge's config.json (tokens); the same reached secrets/tunnel-key.
        job = self.active_job()
        (bridge.HOME / "secrets").mkdir(exist_ok=True)
        (bridge.HOME / "secrets/tunnel-key").write_text("sk-secret")
        for path in (bridge.HOME / "config.json", bridge.HOME / "secrets/tunnel-key", bridge.HOME,
                     bridge.CODEX_CONFIG, bridge.CODEX_CONFIG.parent / "auth.json"):
            for tool, extra in (("read_file", {}), ("list_files", {}), ("search", {"pattern": "sk"})):
                _, err, content = self.dot.call(tool, job_id=job, path=str(path), **extra)
                self.assertTrue(err, (tool, path))
                self.assertIn("secrets", content[0]["text"])
        (self.repo / "link.json").symlink_to(bridge.HOME / "config.json")
        for path in (str(bridge.HOME.parent), str(self.repo)):
            found, err, content = self.dot.call("search", job_id=job, path=path, pattern="dot_token|sk-secret")
            self.assertNotIn(self.cfg["dot_token"], json.dumps(content))
            self.assertNotIn("sk-secret", json.dumps(content))
            listed = json.dumps(self.dot.call("list_files", job_id=job, path=path)[2])
            self.assertNotIn("tunnel-key", listed)
            self.assertNotIn("link.json", listed)
        (bridge.HOME / "files/x").mkdir(parents=True, exist_ok=True)
        (bridge.HOME / "files/x/note.txt").write_text("attached")  # files the user attached stay readable
        self.assertFalse(self.dot.call("read_file", job_id=job, path=str(bridge.HOME / "files/x/note.txt"))[1])

    def test_tool_edges(self):
        job = self.active_job()
        listed, _, _ = self.dot.call("list_tasks")
        self.assertEqual([t["job_id"] for t in listed["tasks"]], [job])
        self.assertTrue(self.dot.call("get_task", job_id="0" * 24)[1])
        self.assertTrue(self.dot.call("post_update", job_id=job, text="  ")[1])
        self.assertTrue(self.dot.call("run_command", job_id=job, command="")[1])
        self.assertTrue(self.dot.call("run_command", job_id=job, command="true", timeout_seconds=500)[1])
        self.assertTrue(self.dot.call("run_command", job_id=job, command="true", cwd="nope")[1])
        slow, _, _ = self.dot.call("run_command", job_id=job, command="sleep 30", timeout_seconds=1)
        self.assertTrue(slow["timed_out"])
        big, _, _ = self.dot.call("run_command", job_id=job, command="yes pookie | head -c 300000")
        self.assertTrue(big["truncated"])
        self.assertLess(len(big["output"]), bridge.OUTPUT_LIMIT + 200)
        fail, _, _ = self.dot.call("run_command", job_id=job, command="exit 3")
        self.assertEqual(fail["exit_code"], 3)
        sub = self.repo / "sub"
        sub.mkdir()
        here, _, _ = self.dot.call("run_command", job_id=job, command="pwd", cwd="sub")
        self.assertEqual(Path(here["output"].strip()).resolve(), sub.resolve())
        self.dot.call("write_file", job_id=job, path="deep/dir/a.txt", content="l1\nl2\nl3\n")
        part, _, _ = self.dot.call("read_file", job_id=job, path="deep/dir/a.txt", offset=2, limit=1)
        self.assertEqual((part["content"], part["total_lines"]), ("l2", 3))
        self.assertTrue(self.dot.call("read_file", job_id=job, path="missing.txt")[1])
        self.assertTrue(self.dot.call("read_file", job_id=job, path="deep/dir/a.txt", limit=0)[1])
        (self.repo / "bin.dat").write_bytes(b"\0\1\2")
        self.assertTrue(self.dot.call("read_file", job_id=job, path="bin.dat")[1])
        png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
        (self.repo / "dot.png").write_bytes(png)
        _, err, content = self.dot.call("read_file", job_id=job, path="dot.png")
        self.assertEqual((err, content[0]["type"], content[0]["mimeType"]), (False, "image", "image/png"))
        self.assertTrue(self.dot.call("write_file", job_id=job, path="x", content=None)[1])
        self.assertTrue(self.dot.call("write_file", job_id=job, path="", content="x")[1])
        script = self.repo / "run.sh"
        script.write_text("#!/bin/sh\n")
        script.chmod(0o755)
        self.dot.call("write_file", job_id=job, path="run.sh", content="#!/bin/sh\necho ok\n")
        self.assertEqual(script.stat().st_mode & 0o777, 0o755)  # keeps the file's mode
        self.assertTrue(self.dot.call("nope", job_id=job)[1])
        self.assertTrue(self.dot.call("finish_task", job_id=job, answer="")[1])
        self.dot.call("run_command", job_id=job, command="true")
        self.assertTrue(self.dot.call("finish_task", job_id=job, answer="check")[1])
        self.assertFalse(self.dot.call("finish_task", job_id=job, answer="done")[1])
        self.assertTrue(self.dot.call("finish_task", job_id=job, answer="again")[1])
        self.raw_thread.join(60)
        self.assertIn('"delta": "done"', self.raw_result["r"][1])
        self.assertIn("fallback job=", self.logged())

    def test_images_from_codex_reach_pookie(self):
        self.dot.subscribe(self.fake)
        png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        body = {"model": "x", "stream": True, "input": [{"type": "message", "role": "user", "content": [
            {"type": "input_text", "text": "what is this"},
            {"type": "input_image", "image_url": "data:image/png;base64," + png}]}]}
        t = threading.Thread(target=lambda: self.raw_responses(body=body))
        t.start()
        job = self.fake.wait(1)["data"]["job_id"]
        task, _, _ = self.dot.call("get_task", job_id=job)
        self.assertEqual(len(task["images"]), 1)
        _, err, content = self.dot.call("read_file", job_id=job, path=task["images"][0])
        self.assertEqual((err, content[0]["type"]), (False, "image"))
        self.dot.call("finish_task", job_id=job, answer="a pixel")
        t.join(30)


class Native(RelayCase):
    """Pookie's actions run by Codex itself (real command cells, diffs and question cards), via the app-server."""

    def start(self, text="do the work"):
        self.dot.subscribe(self.fake)
        app = self.app()
        tid = self.thread(app, approvalPolicy="never", sandbox="workspace-write")
        turn = app.start_turn(tid, text)
        job = self.fake.wait(len(self.fake.events) + 1)["data"]["job_id"]
        self.dot.call("get_task", job_id=job)
        return app, tid, turn, job

    def cmd(self, job, command, **extra):
        out, err, content = self.dot.call("run_command", job_id=job, command=command, **extra)
        self.assertFalse(err, content)
        return out

    def test_batch_pauses_for_a_long_command(self):
        app, tid, _, job = self.start()
        self.cmd(job, "true")
        with self.relay.cond:
            old = self.calls()[0]["id"]
            self.relay.calls[old]["created"] -= 3700
        out, err, _ = self.dot.call("do_steps", job_id=job, steps=[
            {"tool": "run_command", "command": "sleep 3; echo ready", "timeout_seconds": 1},
            {"tool": "run_command", "command": "touch skipped"}])
        self.assertFalse(err)
        self.assertIn("still running", out["note"])
        self.assertNotIn(old, self.relay.calls)
        self.assertFalse((self.repo / "skipped").exists())
        result, _, _ = self.dot.call("command_output", job_id=job, session_id=out["results"][0]["session_id"], wait_seconds=10)
        self.assertEqual(result["output"].strip(), "ready")
        self.dot.call("finish_task", job_id=job, answer="ok")
        self.assertEqual(agent_text(app.wait_turn(tid)), "ok")

    def test_slow_check_can_be_collected_without_running_it_twice(self):
        app, tid, _, job = self.start()
        self.dot.call("write_file", job_id=job, path="a.py", content="print(1)\n")
        self.cfg["native_wait_s"] = 1
        out = self.cmd(job, "sleep 3; echo once >> runs; exit 2")
        self.assertTrue(out["running"])
        _, err, msg = self.dot.call("finish_task", job_id=job, answer="done")
        self.assertTrue(err)
        self.assertIn("wait_call", msg[0]["text"])
        self.cfg["native_wait_s"] = 15
        result, err, _ = self.dot.call("wait_call", job_id=job, call_id=out["call_id"])
        self.assertEqual((err, result["exit_code"]), (False, 2))
        self.assertEqual((self.repo / "runs").read_text(), "once\n")
        self.assertTrue(self.dot.call("finish_task", job_id=job, answer="checked")[1])
        self.dot.call("finish_task", job_id=job, answer="reported")
        self.assertIn("last command failed", agent_text(app.wait_turn(tid)))

    def test_commands_and_edits_run_in_codex(self):
        app, tid, _, job = self.start()
        ran = self.cmd(job, "echo native-$((40+2)) && pwd")
        self.assertEqual(ran["exit_code"], 0)
        self.assertIn("native-42", ran["output"])
        self.assertIn(str(self.repo.resolve()), ran["output"])
        self.assertNotIn("timed_out", ran)  # Codex's result, not the relay's own runner

        # Calls made while Codex runs a batch go out together in the next one.
        results = {}
        slow = threading.Thread(target=lambda: results.update(slow=self.cmd(job, "sleep 2; echo slow")))
        slow.start()
        self.wait_for(lambda: any(c["state"] == "sent" for c in self.calls()))
        more = [threading.Thread(target=lambda n=n: results.update({n: self.cmd(job, f"echo out-{n}")})) for n in "abc"]
        for t in more:
            t.start()
        self.wait_for(lambda: sum(c["state"] == "pending" for c in self.calls()) == 3)
        for t in [slow] + more:
            t.join(60)
        self.assertEqual({k: v["output"].strip() for k, v in results.items()},
                         {"slow": "slow", "a": "out-a", "b": "out-b", "c": "out-c"})
        self.assertRegex(self.logged(), r"native_batch job=\w+ calls=3")

        # Files: new, edited, no final newline, ambiguous and missing text.
        made, err, _ = self.dot.call("write_file", job_id=job, path="notes/plan.txt", content="one\ntwo\nthree\n")
        self.assertFalse(err, made)
        edited, err, _ = self.dot.call("edit_file", job_id=job, path="notes/plan.txt", old_string="two", new_string="TWO")
        self.assertEqual((err, edited["replacements"]), (False, 1))
        self.assertEqual((self.repo / "notes/plan.txt").read_text(), "one\nTWO\nthree\n")
        self.dot.call("write_file", job_id=job, path="raw.txt", content="no newline")
        self.assertEqual((self.repo / "raw.txt").read_text(), "no newline")
        self.dot.call("write_file", job_id=job, path="dup.txt", content="x\nx\n")
        _, err, content = self.dot.call("edit_file", job_id=job, path="dup.txt", old_string="x", new_string="y")
        self.assertTrue(err)
        self.assertIn("2 times", content[0]["text"])
        self.dot.call("edit_file", job_id=job, path="dup.txt", old_string="x", new_string="y", replace_all=True)
        self.assertEqual((self.repo / "dup.txt").read_text(), "y\ny\n")
        self.assertTrue(self.dot.call("edit_file", job_id=job, path="dup.txt", old_string="zzz", new_string="q")[1])
        self.assertTrue(self.dot.call("edit_file", job_id=job, path="nope.txt", old_string="a", new_string="b")[1])
        same, _, _ = self.dot.call("write_file", job_id=job, path="dup.txt", content="y\ny\n")
        self.assertTrue(same["unchanged"])

        # A long command: running + session_id, then its output; typing into one; one polled past 30 s.
        long = self.cmd(job, "sleep 3; echo late-done", timeout_seconds=1)
        self.assertTrue(long["running"])
        done, err, _ = self.dot.call("command_output", job_id=job, session_id=long["session_id"], wait_seconds=10)
        self.assertEqual((err, done["exit_code"]), (False, 0))
        self.assertIn("late-done", done["output"])
        asks = self.cmd(job, "read v; echo got:$v", timeout_seconds=1, tty=True)
        typed, _, _ = self.dot.call("command_output", job_id=job, session_id=asks["session_id"], input="hi\n", wait_seconds=5)
        self.assertIn("got:hi", typed["output"])
        polled = self.cmd(job, "sleep 32; echo polled", timeout_seconds=60)
        self.assertEqual(polled["exit_code"], 0)
        self.assertIn("polled", polled["output"])

        # Several steps in one call, all run by Codex itself.
        out, err, content = self.dot.call("do_steps", job_id=job, steps=[
            {"tool": "write_file", "path": "s.py", "content": "print(1)\n"},
            {"tool": "edit_file", "path": "s.py", "old_string": "1", "new_string": "2"},
            {"tool": "run_command", "command": "python3 s.py"}])
        self.assertFalse(err, content)
        self.assertEqual((out["results"][2]["output"].strip(), out["results"][2]["exit_code"]), ("2", 0))

        self.assertTrue(self.dot.call("finish_task", job_id=job, answer="All done.")[1])  # asks for a check first
        self.dot.call("finish_task", job_id=job, answer="All done.")
        turn = app.wait_turn(tid)
        kinds = [m["params"]["item"]["type"] for m in app.notes if m["method"] == "item/completed"]
        self.assertEqual((turn["status"], agent_text(turn)), ("completed", "All done."))
        self.assertIn("commandExecution", kinds)
        self.assertIn("fileChange", kinds)
        self.assertNotIn("fallback", self.logged())

    def test_windows_paths_and_line_endings(self):
        app, tid, _, job = self.start()
        name = "notes with spaces/café.txt"
        for eol in ("\n", "\r\n"):
            text = f"one{eol}two{eol}"
            wrote, err, details = self.dot.call("write_file", job_id=job, path=name, content=text)
            self.assertFalse(err, details)
            self.assertTrue(wrote.get("ok"), wrote)
            self.assertEqual((self.repo / name).read_bytes(), text.encode())
            changed, err, details = self.dot.call("edit_file", job_id=job, path=name, old_string="two", new_string="three")
            self.assertFalse(err, details)
            self.assertTrue(changed.get("ok"), changed)
            self.assertEqual((self.repo / name).read_bytes(), text.replace("two", "three").encode())
        self.dot.call("finish_task", job_id=job, answer="ok")
        self.assertEqual(agent_text(app.wait_turn(tid)), "ok")

    def test_native_tools_without_a_models_cache(self):
        # Seen on a fresh Codex home with no OpenAI sign-in: no models_cache.json, so the bridge's own model entry is
        # used. It must still make Codex offer its tools, or every command falls back outside Codex's permission mode.
        (self.codex_home / "models_cache.json").unlink(missing_ok=True)
        bridge.MODELS_CACHE = self.dir / "missing.json"
        try:
            app, tid, _, job = self.start()
            ran = self.cmd(job, "echo native")
            self.assertEqual(ran.get("exit_code"), 0, ran)
            self.assertEqual(ran["output"].strip(), "native")
            self.assertNotIn("fallback", self.logged())
            self.dot.call("finish_task", job_id=job, answer="ok")
            self.assertEqual(agent_text(app.wait_turn(tid)), "ok")
        finally:
            bridge.MODELS_CACHE = REAL_CACHE

    def test_question_card_and_reply(self):
        app, tid, _, job = self.start("Rename the project?")
        self.dot.call("ask_user", job_id=job, question="Which name?", options=["alpha", "beta"])
        turn = app.wait_turn(tid)
        cards = [i["questions"] for i in turn["items"] if i.get("questions")]
        self.assertEqual((turn["status"], cards), ("completed", [[{"title": "Which name?", "options": ["alpha", "beta"]}]]))
        app.start_turn(tid, "beta")
        event2 = self.fake.wait(2)["data"]
        self.assertEqual(event2["previous_job_id"], job)
        task2, _, _ = self.dot.call("get_task", job_id=event2["job_id"])
        self.assertEqual(task2["prompt"], "beta")
        self.assertIn("Which name?", json.dumps(task2["history"]))
        self.dot.call("finish_task", job_id=event2["job_id"], answer="Renamed to beta.")
        self.assertEqual(agent_text(app.wait_turn(tid)), "Renamed to beta.")

    def test_message_added_mid_turn_reaches_pookie(self):
        # Seen in a probe: on a steer Codex drops its open request and sends a new one, so a batch written to the
        # old request was lost and Pookie's command hung for 100 s.
        app, tid, turn, job = self.start("first message")
        app.request("turn/steer", {"threadId": tid, "expectedTurnId": turn, "input": [{"type": "text", "text": "also do B"}]})
        ran = self.cmd(job, "echo x")
        self.assertEqual((ran["exit_code"], ran["output"], ran["user_added"]), (0, "x\n", ["also do B"]))
        self.assertNotIn("user_added", self.cmd(job, "true"))  # given once
        app.request("turn/steer", {"threadId": tid, "expectedTurnId": turn, "input": [{"type": "text", "text": "and C"}]})
        self.wait_for(lambda: "and C" in (self.relay.steers.get(job) or []))
        # Seen live: Pookie got "also do B" as user_added in a command result, skipped it, and finished without B.
        # So finish_task shows every added message once more, even ones already given in a tool result.
        _, err, content = self.dot.call("finish_task", job_id=job, answer="done")
        self.assertTrue(err)
        self.assertIn('["also do B", "and C"]', content[0]["text"])
        self.assertFalse(self.dot.call("finish_task", job_id=job, answer="Did A, B and C.")[1])
        self.assertEqual(agent_text(app.wait_turn(tid)), "Did A, B and C.")
        self.assertEqual(len(self.fake.events), 1)

    def test_stop_during_a_codex_action_ends_the_task(self):
        # Stop, then a new message in the same chat: the old task ends at once and its waiting call errors.
        app, tid, turn, job = self.start()
        result = {}
        t = threading.Thread(target=lambda: result.update(r=self.dot.call("run_command", job_id=job, command="sleep 20",
                                                                             timeout_seconds=25)))
        t.start()
        self.wait_for(lambda: any(c["state"] == "sent" for c in self.calls()))
        app.request("turn/interrupt", {"threadId": tid, "turnId": turn})
        app.wait_turn(tid)
        started = time.time()
        app.start_turn(tid, "never mind")
        t.join(30)
        self.assertLess(time.time() - started, 10)
        self.wait_for(lambda: self.job(job)["state"] == "cancelled", timeout=5)
        self.assertIn("aborted by user", result["r"][0]["error"])
        # Stop with no new message: the task ends when the Codex batch never comes back.
        self.cfg["sent_timeout_s"] = 2
        job2 = self.fake.wait(2)["data"]["job_id"]
        self.dot.call("get_task", job_id=job2)
        t = threading.Thread(target=lambda: self.dot.call("run_command", job_id=job2, command="sleep 20", timeout_seconds=25))
        t.start()
        self.wait_for(lambda: any(c["state"] == "sent" and c["job"] == job2 for c in self.calls()))
        app.request("turn/interrupt", {"threadId": tid, "turnId": self.job(job2)["turn"]})
        self.wait_for(lambda: self.job(job2)["state"] == "cancelled", timeout=15)
        t.join(30)

    def test_a_slow_hand_back_after_a_long_command_is_not_a_stop(self):
        # Seen live: Codex brought a command's result back, and the bridge took a moment to reattach the stream.
        # The Stop watchdog saw no stream and no call in flight in that gap and cancelled a 17-minute task.
        app, tid, turn, job = self.start()
        orig = self.relay.follow_up
        self.relay.follow_up = lambda job_id, body: (time.sleep(2.5), orig(job_id, body))[1]
        out = self.cmd(job, "sleep 2; echo back", timeout_seconds=30)
        self.assertIn("back", json.dumps(out))
        time.sleep(2)  # the Dot reads the result before its next step
        self.assertEqual(self.job(job)["state"], "active")
        self.relay.follow_up = orig
        self.assertFalse(self.dot.call("finish_task", job_id=job, answer="done")[1])
        self.assertEqual(agent_text(app.wait_turn(tid)), "done")


class Lanes(RelayCase):
    """Each project gets its own lane, so Pookie never mixes two repos in one context."""

    def project(self, name):
        root = self.dir / name
        (root / "src").mkdir(parents=True)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        return root

    def turn(self, cwd, session, text="work", extra=()):
        """A Codex turn in cwd, without Codex's own tools; returns once its event (if any) went out."""
        meta = {"request_kind": "turn", "agent_name": "/root", "thread_id": session, "turn_id": session + "-t"}
        body = {"model": "x", "stream": True, "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"<environment_context><cwd>{cwd}</cwd></environment_context>"}]},
            *extra, {"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}]}
        result = {}
        thread = threading.Thread(target=lambda: result.update(r=self.raw_responses({"x-codex-turn-metadata": json.dumps(meta)}, body)))
        thread.start()
        self.wait_for(lambda: self.relay.turn_job(session, session + "-t") is not None)
        return self.relay.turn_job(session, session + "-t"), thread, result

    def finish(self, job, thread, summary=None):
        self.dot.call("get_task", job_id=job)
        self.dot.call("finish_task", job_id=job, answer="done", **({"summary": summary} if summary else {}))
        thread.join(30)

    def test_six_projects(self):
        self.dot.subscribe(self.fake)
        turns = []
        for n in range(6):
            name = f"project {n}"
            job, thread, result = self.turn(self.project(name), f"s{n}")
            event = self.fake.wait(n + 1)["data"]
            self.assertEqual((event["job_id"], event["project"]), (job, name))
            turns.append((job, thread, result))
        self.assertEqual({e["data"]["lane"] for e in self.fake.events}, set(range(1, 7)))
        for job, thread, result in reversed(turns):
            self.finish(job, thread)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result["r"][0], 200)

    def test_lanes_route_each_project_to_its_own_chat(self):
        self.cfg["lanes"] = 2
        one, two = "https://chatgpt.com/cb/lane-one", "https://chatgpt.com/cb/lane-two"
        self.dot.subscribe(self.fake, one, lane=1)
        self.dot.subscribe(self.fake, two, lane=2)
        a, b, c = self.project("alpha"), self.project("beta"), self.project("gamma")
        ja, ta, _ = self.turn(a, "s1")
        self.assertEqual((self.fake.wait(1)["data"]["lane"], self.fake.wait(1)["data"]["fresh"], self.fake.urls[0]), (1, True, one))
        jb, tb, _ = self.turn(b / "src", "s2")  # a subfolder counts as its repo
        self.assertEqual((self.fake.wait(2)["data"]["lane"], self.fake.wait(2)["data"]["project"], self.fake.urls[1]), (2, "beta", two))
        ja2, ta2, _ = self.turn(a, "s3")  # a second chat on alpha: same lane, same Pookie context
        self.assertEqual((self.fake.wait(3)["data"]["lane"], self.fake.wait(3)["data"]["fresh"], self.fake.urls[2]), (1, False, one))
        # A third project while both lanes are busy waits; it gets the first lane that frees up, as a fresh context.
        jc, tc, rc = self.turn(c, "s4")
        time.sleep(0.5)
        self.assertEqual(len(self.fake.events), 3)
        self.assertEqual(self.job(jc)["delivery"], "waiting")
        _, err, content = self.dot.call("get_task", job_id=jc)  # not sent to Pookie yet: it can't start it
        self.assertTrue(err)
        self.assertIn("still waiting for a free lane", content[0]["text"])
        self.assertEqual(self.job(jc)["state"], "queued")
        self.finish(jb, tb, summary="Beta: added login. Left: tests.")
        event = self.fake.wait(4)["data"]
        self.assertEqual((event["job_id"], event["lane"], event["fresh"], event["project"], self.fake.urls[3]),
                         (jc, 2, True, "gamma", two))
        self.finish(jc, tc)
        self.assertIn("All 2 Pookie lanes are busy", rc["r"][1])
        self.assertIn("Lane 2 is free", rc["r"][1])
        for job, thread in ((ja, ta), (ja2, ta2)):
            self.finish(job, thread)
        # beta comes back: no lane is busy, so it takes the least recently used one, fresh.
        jb2, tb2, _ = self.turn(b, "s5")
        event = self.fake.wait(5)["data"]
        self.assertEqual((event["lane"], event["fresh"]), (1, True))
        task, _, _ = self.dot.call("get_task", job_id=jb2)
        self.assertEqual(task["recent_work_in_this_repo"][0][17:], "Beta: added login. Left: tests.")
        self.finish(jb2, tb2)
        out = subprocess.run([sys.executable, str(Path(bridge.__file__)), "status"], capture_output=True, text=True,
                             env=dict(os.environ, CODEX_DOT_BRIDGE_HOME=str(bridge.HOME))).stdout
        self.assertEqual(json.loads(out)["subscriptions"], ["lane 1", "lane 2"])

    def test_one_chat_can_take_every_lane(self):
        self.dot.subscribe(self.fake)  # no lane: this chat gets every lane's tasks
        a, b = self.project("alpha"), self.project("beta")
        ja, ta, _ = self.turn(a, "s1")
        jb, tb, _ = self.turn(b, "s2")
        self.fake.wait(2)
        self.assertEqual([e["data"]["lane"] for e in self.fake.events], [1, 2])
        self.assertEqual(set(self.fake.urls), {CALLBACK})
        lane2 = "https://chatgpt.com/cb/lane-two"
        self.dot.subscribe(self.fake, lane2, lane=2)  # a chat for lane 2 now takes lane 2 only
        self.finish(jb, tb)
        jb2, tb2, _ = self.turn(b, "s3")
        self.fake.wait(3)
        self.assertEqual(self.fake.urls[2], lane2)
        for job, thread in ((ja, ta), (jb2, tb2)):
            self.finish(job, thread)

    def wait_next_in_thread(self, job):
        got = {}
        thread = threading.Thread(target=lambda: got.update(r=self.dot.call("wait_next", job_id=job)[0]))
        thread.start()
        time.sleep(0.3)
        return thread, got

    def test_follow_ups_go_straight_to_the_run_that_waits(self):
        self.cfg.update(park_s=60, park_wait_s=5, park_gap_s=1)
        self.dot.subscribe(self.fake, "https://chatgpt.com/cb/one", lane=1)
        a = self.project("alpha")
        ja, ta, _ = self.turn(a, "s1")
        self.assertEqual(self.fake.wait(1)["data"]["job_id"], ja)
        self.dot.call("get_task", job_id=ja)
        done, _, _ = self.dot.call("finish_task", job_id=ja, answer="ok")
        self.assertIn(f"Call wait_next with job_id {ja} now", done["next"])  # told right when it decides what to do
        ta.join(30)

        # The run waits in wait_next; the user's next message for alpha reaches it without an event.
        waiter, got = self.wait_next_in_thread(ja)
        jb, tb, rb = self.turn(a, "s1b")
        waiter.join(10)
        self.assertEqual(got["r"]["job_id"], jb)
        self.assertEqual(len(self.fake.events), 1)
        task, err, _ = self.dot.call("get_task", job_id=jb)
        self.assertEqual((err, self.job(jb)["delivery"], self.job(jb)["state"]), (False, "direct", "active"))
        self.assertFalse(self.dot.call("get_task", job_id=jb)[1])  # its subagent reads it again: fine
        self.assertIn("Sent straight to Pookie, which is waiting in this project", self.updates_text(jb))

        # While the run works, another chat's task in alpha waits for it (an event would queue behind the run anyway).
        jc, tc, rc = self.turn(a, "s2")
        time.sleep(1.5)
        self.assertEqual((len(self.fake.events), self.job(jc)["delivery"]), (1, "direct"))
        self.assertIn("finishing another task in this project", self.updates_text(jc))
        self.dot.call("finish_task", job_id=jb, answer="ok")
        tb.join(30)
        self.assertEqual(self.dot.call("wait_next", job_id=jb)[0]["job_id"], jc)  # no wait: it is already there
        self.dot.call("get_task", job_id=jc)
        self.dot.call("finish_task", job_id=jc, answer="ok")
        tc.join(30)
        stats = bridge.speed(bridge.read_state()["pickups"])
        self.assertEqual((stats["tasks"], stats["direct"]["tasks"], stats["event"]["tasks"]), (3, 2, 1))
        with mock.patch("builtins.print") as printed:
            bridge.doctor()
        said = "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0])
        self.assertRegex(said, r"Speed, last 3 tasks: \w+ started in [\d.]+ s \(median\)\. Straight to a waiting "
                               r"run: 2 \([\d.]+ s\)\. By event: 1 \([\d.]+ s\)\.")
        with mock.patch("builtins.print") as printed:
            bridge.status()
        out = json.loads(printed.call_args[0][0])
        self.assertEqual((out["speed"]["direct"]["tasks"], out["speed"]["event"]["tasks"], out["lanes_without_own_subscription"],
                          out["subscriptions"], out["open_tasks"]), (2, 1, [2, 3, 4, 5, 6], ["lane 1"], 0))

        # The run ends (stop) with a task kept for it: that task goes out as a normal event.
        self.cfg["park_s"] = 0.5
        time.sleep(0.6)
        self.assertTrue(self.dot.call("wait_next", job_id=jc)[0]["stop"])
        self.cfg["park_s"] = 60
        time.sleep(1.1)  # past the gap: the lane is idle, so the next task goes by event
        jd, td, _ = self.turn(a, "s3")
        self.assertEqual(self.fake.wait(2)["data"]["job_id"], jd)
        self.assertNotEqual(self.job(jd)["delivery"], "direct")
        self.dot.call("get_task", job_id=jd)
        self.dot.call("finish_task", job_id=jd, answer="ok")
        td.join(30)

    def test_a_run_slow_to_start_a_handed_task_keeps_it(self):
        # Seen live: a run took over 10 s from wait_next to get_task. The task must not go out as an event meanwhile.
        self.cfg.update(park_s=60, park_wait_s=5, park_gap_s=0.5, handed_grace_s=3)
        self.dot.subscribe(self.fake, "https://chatgpt.com/cb/one", lane=1)
        a = self.project("alpha")
        ja, ta, _ = self.turn(a, "s1")
        self.fake.wait(1)
        self.dot.call("get_task", job_id=ja)
        self.dot.call("finish_task", job_id=ja, answer="ok")
        ta.join(30)
        waiter, got = self.wait_next_in_thread(ja)
        jb, tb, _ = self.turn(a, "s2")
        waiter.join(10)
        self.assertEqual(got["r"]["job_id"], jb)
        time.sleep(1.5)  # well past the gap, inside the grace
        self.assertEqual(len(self.fake.events), 1)
        self.assertEqual(self.dot.call("get_task", job_id=jb)[0]["job_id"], jb)
        self.assertEqual(self.job(jb)["route"], "direct")
        self.dot.call("finish_task", job_id=jb, answer="ok")
        tb.join(30)
        # Handed, but the run never starts it: after the grace it goes out as an event.
        waiter, got = self.wait_next_in_thread(jb)
        jc, tc, _ = self.turn(a, "s3")
        waiter.join(10)
        self.assertEqual(got["r"]["job_id"], jc)
        self.assertEqual(self.fake.wait(2, timeout=10)["data"]["job_id"], jc)
        self.dot.call("get_task", job_id=jc)
        self.assertEqual(self.job(jc)["route"], "event")
        self.dot.call("finish_task", job_id=jc, answer="ok")
        tc.join(30)

    def test_a_run_that_never_waits_gets_no_tasks_kept_for_it(self):
        # A Dot that skips wait_next: a follow-up sent right after its answer waits only the short gap, then goes by event.
        self.cfg.update(park_s=60, park_gap_s=1.5)
        self.dot.subscribe(self.fake, "https://chatgpt.com/cb/one", lane=1)
        a = self.project("alpha")
        ja, ta, _ = self.turn(a, "s1")
        self.fake.wait(1)
        self.dot.call("get_task", job_id=ja)
        self.dot.call("finish_task", job_id=ja, answer="ok")
        ta.join(30)
        jb, tb, _ = self.turn(a, "s2")
        self.assertEqual(self.job(jb)["delivery"], "direct")
        self.assertEqual(self.fake.wait(2, timeout=10)["data"]["job_id"], jb)
        self.assertIn("direct_fallback", self.logged())
        self.dot.call("get_task", job_id=jb)
        self.assertEqual(self.job(jb)["route"], "event")
        self.dot.call("finish_task", job_id=jb, answer="ok")
        tb.join(30)

    def test_waiting_stops_when_it_would_slow_other_lanes_or_the_lane_moves(self):
        self.cfg.update(park_s=60, park_wait_s=5, park_gap_s=1)
        self.dot.subscribe(self.fake)  # one subscription for every lane: a waiting run would hold up the others
        a = self.project("alpha")
        ja, ta, _ = self.turn(a, "s1")
        self.fake.wait(1)
        self.dot.call("get_task", job_id=ja)
        self.assertNotIn("next", self.dot.call("finish_task", job_id=ja, answer="ok")[0])  # no waiting on a shared one
        ta.join(30)
        started = time.time()
        self.assertTrue(self.dot.call("wait_next", job_id=ja)[0]["stop"])
        self.assertLess(time.time() - started, 0.5)
        jb, tb, _ = self.turn(a, "s2")  # nothing is kept back on a shared subscription
        self.assertEqual(self.fake.wait(2)["data"]["job_id"], jb)
        self.dot.call("get_task", job_id=jb)
        self.dot.call("finish_task", job_id=jb, answer="ok")
        tb.join(30)

        self.dot.subscribe(self.fake, "https://chatgpt.com/cb/one", lane=1)
        self.assertTrue(self.dot.call("wait_next", job_id="0" * 24)[1])  # unknown task
        self.assertTrue(self.dot.call("wait_next")[1])
        self.cfg["park_s"] = 0  # waiting turned off
        self.assertTrue(self.dot.call("wait_next", job_id=jb)[0]["stop"])
        self.cfg["park_s"] = 60
        self.assertTrue(self.dot.call("wait_next", job_id=jb)[0]["waiting"])

        # The lane goes to another project: the waiting run is told to stop, and the new project goes by event.
        self.cfg["lanes"] = 1
        waiter, got = self.wait_next_in_thread(jb)
        jc, tc, _ = self.turn(self.project("beta"), "s3")
        waiter.join(10)
        self.assertTrue(got["r"]["stop"])
        event = self.fake.wait(3)["data"]
        self.assertEqual((event["job_id"], event["fresh"]), (jc, True))
        self.dot.call("get_task", job_id=jc)
        self.dot.call("finish_task", job_id=jc, answer="ok")
        tc.join(30)

    def test_lane_without_a_chat_says_so(self):
        self.dot.subscribe(self.fake, lane=1)
        a, b = self.project("alpha"), self.project("beta")
        ja, ta, _ = self.turn(a, "s1")
        self.fake.wait(1)
        jb, tb, rb = self.turn(b, "s2")
        tb.join(30)
        self.assertIn("No Pookie subscription takes lane 2", rb["r"][1])
        self.finish(ja, ta)

    def test_subscription_lane_rules(self):
        for bad in ({"lane": 0}, {"lane": 7}, {"lane": "1"}, {"lane": True}, {"lane": 1, "x": 1}, {"other": 1}):
            secret = "whsec_" + base64.b64encode(os.urandom(32)).decode()
            out = self.dot.rpc("events/subscribe", {"name": bridge.EVENT, "arguments": bad,
                                                    "delivery": {"mode": "webhook", "url": CALLBACK, "secret": secret}})
            self.assertEqual(out["error"]["code"], -32602, bad)
        first = self.dot.subscribe(self.fake, "https://chatgpt.com/cb/a", lane=3)["result"]["id"]
        self.assertEqual(self.dot.subscribe(self.fake, "https://chatgpt.com/cb/a", lane=3)["result"]["id"], first)
        self.dot.subscribe(self.fake, "https://chatgpt.com/cb/all")
        newer = self.dot.subscribe(self.fake, "https://chatgpt.com/cb/b", lane=3)["result"]["id"]  # replaces lane 3's chat
        self.assertEqual(sorted((s[4] or 0, s[0] == newer) for s in self.relay.live_subs()), [(0, False), (3, True)])
        self.assertEqual(self.dot.rpc("events/unsubscribe", {"name": bridge.EVENT, "arguments": {"lane": 3},
                                                             "delivery": {"mode": "webhook", "url": "https://chatgpt.com/cb/b"}})["result"], {})
        self.assertEqual([s[4] for s in self.relay.live_subs()], [None])
        schema = self.dot.rpc("events/list")["result"]["events"][0]
        self.assertEqual(schema["inputSchema"]["properties"]["lane"]["maximum"], 6)
        self.assertIn("lane", schema["payloadSchema"]["required"])

    def test_walls_notes_handoffs_and_skills(self):
        self.dot.subscribe(self.fake)
        a, b = self.project("alpha"), self.project("beta")
        skills = self.dir / "skills"
        (skills / "ship-it" / "scripts").mkdir(parents=True)
        (skills / "ship-it" / "SKILL.md").write_text("---\nname: ship-it\n---\nRun the release checklist.\n")
        (skills / "ship-it" / "scripts" / "check.sh").write_text("true\n")
        listing = {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": (
            "<skills_instructions>\n### Skill roots\n- `r0` = `" + str(skills) + "`\n### Available skills\n"
            "- ship-it: Release checklist (file: r0/ship-it/SKILL.md)\n- gone: (file: r0/gone/SKILL.md)\n</skills_instructions>")}]}
        jb, tb, _ = self.turn(b, "s0")
        self.fake.wait(1)
        ja, ta, _ = self.turn(a, "s1", "/ship-it then $gone and /tmp/x", extra=[listing])
        self.fake.wait(2)
        task, _, _ = self.dot.call("get_task", job_id=ja)
        self.assertEqual((task["lane"], task["repo_root"]), (2, str(a.resolve())))
        self.assertEqual(task["skills_available"], ["ship-it", "gone"])
        named = {r["name"]: r for r in task["requested_skills"]}
        self.assertEqual(set(named), {"ship-it", "gone"})
        self.assertIn("Run the release checklist.", named["ship-it"]["content"])
        self.assertIn("could not read", named["gone"]["content"])
        skill, err, _ = self.dot.call("get_skill", job_id=ja, name="ship-it")
        self.assertEqual((err, skill["files"]), (False, ["SKILL.md", "scripts/check.sh"]))
        self.assertTrue(self.dot.call("get_skill", job_id=ja, name="nope")[1])

        # Walls: alpha's task can't change beta (another lane's project); paths outside every project are fine.
        _, err, content = self.dot.call("write_file", job_id=ja, path=str(b / "x.txt"), content="no")
        self.assertTrue(err)
        self.assertIn("different project", content[0]["text"])
        self.assertFalse((b / "x.txt").exists())
        self.assertTrue(self.dot.call("run_command", job_id=ja, command="true", cwd=str(b))[1])
        (b / "f.txt").write_text("keep\n")
        self.assertTrue(self.dot.call("edit_file", job_id=ja, path=str(b / "f.txt"), old_string="keep", new_string="x")[1])
        free = self.dir / "free"
        free.mkdir()
        wrote, err, _ = self.dot.call("write_file", job_id=ja, path=str(free / "ok.txt"), content="ok")
        self.assertEqual((err, wrote["project"]), (False, "alpha"))  # every result names its project
        self.assertFalse(self.dot.call("write_file", job_id=ja, path="src/in.txt", content="mine")[1])

        # Notes: repo notes reach every chat in the repo; chat notes stay in their chat; handoffs carry over.
        self.dot.call("save_note", job_id=ja, text="Tests: make test")
        self.dot.call("save_note", job_id=ja, text="User prefers tabs", scope="chat")
        self.assertTrue(self.dot.call("save_note", job_id=ja, text="x", scope="lane")[1])
        self.assertTrue(self.dot.call("finish_task", job_id=ja, answer="ok", summary=" ")[1])
        self.dot.call("finish_task", job_id=ja, answer="Done.\nDetails...", summary="Shipped v2. Left: docs.")
        ta.join(30)
        same_chat, t1, _ = self.turn(a, "s1x")
        self.job(same_chat)
        self.fake.wait(3)
        other, _, _ = self.dot.call("get_task", job_id=same_chat)
        self.assertEqual(other["repo_notes"], ["Tests: make test"])
        self.assertEqual(other["chat_notes"], [])  # a different Codex chat
        self.assertEqual([w[17:] for w in other["recent_work_in_this_repo"]], ["Shipped v2. Left: docs."])
        self.dot.call("finish_task", job_id=same_chat, answer="Fixed it.\nmore")
        t1.join(30)
        jb_task, _, _ = self.dot.call("get_task", job_id=jb)
        self.assertEqual((jb_task["repo_notes"], jb_task["recent_work_in_this_repo"]), ([], []))  # beta sees nothing of alpha
        self.dot.call("finish_task", job_id=jb, answer="ok")
        tb.join(30)
        later, t2, _ = self.turn(a, "s9")
        self.fake.wait(4)
        task, _, _ = self.dot.call("get_task", job_id=later)
        self.assertEqual([w[17:] for w in task["recent_work_in_this_repo"]], ["Shipped v2. Left: docs.", "Fixed it."])
        self.finish(later, t2)


class RelaySide(RelayCase):
    """Fast tools that run on the relay, and context tools."""

    def test_long_history_items_are_cut_but_kept(self):
        long = "x" * 4000
        body = {"model": "x", "stream": True, "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"<environment_context><cwd>{self.repo}</cwd></environment_context>"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "first"}]},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": long}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "next"}]}]}
        job = self.raw_job(body, {"request_kind": "turn", "agent_name": "/root", "thread_id": "c", "turn_id": "t"})
        task, _, _ = self.dot.call("get_task", job_id=job)
        self.assertEqual(task["history"][-1], {"role": "assistant", "text": "x" * bridge.HISTORY_TEXT, "cut": True})
        full, _, _ = self.dot.call("get_history", job_id=job, limit=1)
        self.assertEqual(full["items"], [{"role": "assistant", "text": long}])
        self.dot.call("finish_task", job_id=job, answer="ok")
        self.raw_thread.join(30)

    def test_search_list_plan_notes_and_history(self):
        meta = {"request_kind": "turn", "agent_name": "/root", "thread_id": "chat-1", "turn_id": "t1"}
        history = []
        for n in range(20):
            history += [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"ask {n}"}]},
                        {"type": "function_call", "name": "shell", "arguments": json.dumps({"cmd": f"ls {n}"}), "call_id": f"c{n}"},
                        {"type": "function_call_output", "call_id": f"c{n}", "output": f"listing {n}"},
                        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": f"answer {n}"}]}]
        context = f"<environment_context>\n  <cwd>{self.repo}</cwd>\n</environment_context>"
        body = {"model": "x", "stream": True, "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": context}]}] + history + [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "find foo"}]}]}
        (self.repo / "src").mkdir()
        (self.repo / "src/a.py").write_text("def foo():\n    return 1\n")
        (self.repo / "src/b.txt").write_text("Foo bar (x)\n")
        (self.repo / ".gitignore").write_text("ignored/\n")
        (self.repo / "ignored").mkdir()
        (self.repo / "ignored/f.py").write_text("foo\n")
        (self.repo / "bin.dat").write_bytes(b"\0foo")
        job = self.raw_job(body, meta)
        task, _, _ = self.dot.call("get_task", job_id=job)
        self.assertEqual(len(task["history"]), 16)
        self.assertEqual(task["older_history_items"], 64)
        self.assertNotIn("full_history", task)
        self.assertEqual(task["history"][-1], {"role": "assistant", "text": "answer 19"})
        self.assertIn({"role": "tool_call", "name": "shell", "text": json.dumps({"cmd": "ls 19"})}, task["history"])
        self.assertIn({"role": "tool_result", "text": "listing 19"}, task["history"])
        older, _, _ = self.dot.call("get_history", job_id=job, offset=16, limit=100)
        self.assertEqual((older["total"], len(older["items"])), (80, 64))
        self.assertEqual(older["items"][0]["text"], "ask 0")
        self.assertTrue(self.dot.call("get_history", job_id=job, limit=0)[1])

        files, _, _ = self.dot.call("list_files", job_id=job, glob="*.py")
        self.assertEqual(files["files"], ["src/a.py"])
        found, _, _ = self.dot.call("search", job_id=job, pattern="foo", case_insensitive=True)
        self.assertEqual(sorted((m["path"], m["line"]) for m in found["matches"]), [("src/a.py", 1), ("src/b.txt", 1)])
        self.assertTrue(self.dot.call("search", job_id=job, pattern="(x")[1])
        exact, _, _ = self.dot.call("search", job_id=job, pattern="(x)", literal=True)
        self.assertEqual([m["text"] for m in exact["matches"]], ["Foo bar (x)"])
        capped, _, _ = self.dot.call("search", job_id=job, pattern="o", max_results=1)
        self.assertTrue(capped["truncated"])
        plain = self.dir / "plain"
        (plain / "node_modules").mkdir(parents=True)
        (plain / "node_modules/x.js").write_text("foo")
        (plain / "y.js").write_text("foo")
        self.assertEqual(self.dot.call("list_files", job_id=job, path=str(plain))[0]["files"], ["y.js"])
        self.assertTrue(self.dot.call("list_files", job_id=job, path="missing")[1])

        self.dot.call("update_plan", job_id=job, steps=[{"step": "read", "status": "completed"},
                                                        {"step": "fix", "status": "in_progress"},
                                                        {"step": "test", "status": "pending"}])
        self.assertTrue(self.dot.call("update_plan", job_id=job, steps=[{"step": "x", "status": "done"}])[1])
        self.assertTrue(self.dot.call("save_note", job_id=job, text=" ")[1])
        self.dot.call("save_note", job_id=job, text="Tests run with make test.", scope="chat")
        self.dot.call("run_command", job_id=job, command="true")
        self.dot.call("ask_user", job_id=job, question="Which file?", options=["a.py", "b.txt"])
        self.raw_thread.join(30)
        events = [json.loads(line[6:]) for line in self.raw_result["r"][1].splitlines() if line.startswith("data: ")]
        thinking = "".join(e["delta"] for e in events if e["type"] == "response.reasoning_summary_text.delta")
        answer = "".join(e["delta"] for e in events if e["type"] == "response.output_text.delta")
        self.assertIn("Plan:\n\u2713 read\n\u2192 fix\n\u25cb test", thinking)
        self.assertEqual(answer, "**Pookie asks:** Which file?\n\n1. a.py\n2. b.txt\n\nReply here with a number or your own answer.")
        self.assertIn("fallback job=", self.logged())

        # The next turn in the same Codex chat gets the notes back.
        job2 = self.raw_job(body, {**meta, "turn_id": "t2"})
        self.assertEqual(self.dot.call("get_task", job_id=job2)[0]["chat_notes"], ["Tests run with make test."])
        self.dot.call("finish_task", job_id=job2, answer="ok")
        self.raw_thread.join(30)


class Install(unittest.TestCase):
    def test_codex_config_block_is_idempotent_and_removable(self):
        d = Path(tempfile.mkdtemp(dir=ROOT))
        old_cfg, old_home = bridge.CODEX_CONFIG, bridge.HOME
        bridge.CODEX_CONFIG, bridge.HOME = d / "config.toml", d / "home"
        try:
            original = 'model = "gpt-6.3-astra"\n\n[features]\njs_repl = false\n'
            bridge.CODEX_CONFIG.write_text(original)
            cfg = bridge.load_config()
            bridge.write_codex_config(cfg)
            bridge.write_codex_config(cfg)
            text = bridge.CODEX_CONFIG.read_text()
            self.assertEqual(text.count("[model_providers.dot]"), 1)
            self.assertTrue(text.startswith(original.rstrip("\n")))
            try:
                import tomllib  # Python 3.11+; the bridge itself doesn't need it
            except ImportError:
                tomllib = None
            if tomllib:  # the block must be valid TOML that Codex reads as intended
                parsed = tomllib.loads(text)
                self.assertEqual(parsed["model_providers"]["dot"]["model_catalog_url"], f"http://127.0.0.1:{cfg['port']}/v1/models")
                self.assertEqual(parsed["model_providers"]["dot"]["http_headers"], {"X-Dot-Token": cfg["codex_token"]})
                self.assertEqual(parsed["features"], {"js_repl": False})
            bridge.write_codex_config(cfg, remove=True)
            self.assertEqual(bridge.CODEX_CONFIG.read_text().rstrip("\n"), original.rstrip("\n"))
            self.assertTrue(list(d.glob("config.toml.bridge-backup-*")))
            bridge.CODEX_CONFIG.write_text(original + "\n[model_providers.dot]\nname='mine'\n")
            with self.assertRaises(SystemExit):
                bridge.write_codex_config(cfg)
        finally:
            bridge.CODEX_CONFIG, bridge.HOME = old_cfg, old_home

    def test_webhook_signing_and_url_rules(self):
        secret = "whsec_" + base64.b64encode(b"k" * 32).decode()
        body, headers = bridge.sign("sub_1", secret, "evt_1", {"a": 1}, stamp=1700000000)
        expected = base64.b64encode(hmac.new(b"k" * 32, b"evt_1.1700000000." + body, "sha256").digest()).decode()
        self.assertEqual(headers["webhook-signature"], "v1," + expected)
        with self.assertRaises(bridge.WebhookError):
            bridge.sign("s", secret, "e", {"x": "y" * bridge.EVENT_LIMIT})
        for bad in ("whsec_", "nope", "whsec_" + base64.b64encode(b"short").decode(), None):
            with self.assertRaises(bridge.WebhookError):
                bridge.signing_key(bad)
        self.assertEqual(bridge.check_callback_url("https://api.openai.com/v1/events?x=1")[0], "api.openai.com")


class RealHTTPS(unittest.TestCase):
    """post_webhook against a real local TLS server posing as chatgpt.com (cert trusted only in this test)."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(dir=ROOT))
        for name, cn in (("good", "chatgpt.com"), ("bad", "evil.example")):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-keyout", cls.dir / f"{name}.key", "-out", cls.dir / f"{name}.pem",
                            "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}"],
                           check=True, capture_output=True)
        cls.received, cls.status = [], 200
        test = cls

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                test.received.append((self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(test.status)
                if test.status == 302:
                    self.send_header("Location", "https://evil.example/")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        cls.servers = {}
        for name in ("good", "bad"):
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cls.dir / f"{name}.pem", cls.dir / f"{name}.key")
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            cls.servers[name] = srv
        bridge.TLS.load_verify_locations(cls.dir / "good.pem")
        bridge.TLS.load_verify_locations(cls.dir / "bad.pem")

    @classmethod
    def tearDownClass(cls):
        for srv in cls.servers.values():
            srv.shutdown()
            srv.server_close()

    def send(self, server="good", ips=("104.18.32.47",)):
        port = self.servers[server].server_port
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]
        real_dns = socket.getaddrinfo

        def dns(host, *a, **k):
            return fake_dns if host == "chatgpt.com" else real_dns(host, *a, **k)

        def local_only(addr, timeout=None, *_):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # never leaves this Mac
            sock.settimeout(timeout)
            sock.connect(("127.0.0.1", port))
            return sock

        with mock.patch.object(bridge.socket, "getaddrinfo", side_effect=dns), \
                mock.patch.object(bridge.socket, "create_connection", side_effect=local_only):
            return bridge.post_webhook("https://chatgpt.com/backend-api/events/cb?x=1", b'{"a":1}',
                                       {"Content-Type": "application/json", "webhook-id": "evt_1"})

    def test_delivers_over_verified_tls(self):
        self.received.clear()
        type(self).status = 200
        self.assertEqual(self.send(), b"{}")
        path, headers, body = self.received[-1]
        self.assertEqual((path, body, headers["Host"]), ("/backend-api/events/cb?x=1", b'{"a":1}', "chatgpt.com"))

    def test_rejects_wrong_certificate(self):
        with self.assertRaises(bridge.WebhookError) as err:
            self.send("bad")
        self.assertEqual(str(err.exception), "connect_failed")

    def test_does_not_follow_redirects_and_reports_status(self):
        for status in (302, 410, 500):
            type(self).status = status
            with self.assertRaises(bridge.WebhookError) as err:
                self.send()
            self.assertEqual(err.exception.status, status)
        type(self).status = 200

    def test_private_addresses_and_dns_failures(self):
        for ips in (("127.0.0.1",), ("10.0.0.5",), ("104.18.32.47", "192.168.1.1"), ("::ffff:127.0.0.1",)):
            with self.assertRaises(bridge.WebhookError) as err:
                self.send(ips=ips)
            self.assertEqual(str(err.exception), "callback_not_public", ips)
        with mock.patch.object(bridge.socket, "getaddrinfo", side_effect=socket.gaierror("nope")):
            with self.assertRaises(bridge.WebhookError) as err:
                bridge.post_webhook("https://chatgpt.com/e", b"{}", {})
        self.assertEqual(str(err.exception), "dns_failed")


class Daemon(unittest.TestCase):
    """`bridge.py serve` as a real process, with a stand-in tunnel-client that records how it is started."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(dir=ROOT)) / "home"
        (self.home / "bin").mkdir(parents=True)
        (self.home / "secrets").mkdir()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        (self.home / "config.json").write_text(json.dumps({"port": self.port, "tunnel_id": "tunnel_" + "a" * 32}))
        (self.home / "secrets/tunnel-key").write_text("sk-test-key-not-real-000000000000")
        fake = self.home / "bin/tunnel-client"
        fake.write_text(f"#!/bin/sh\necho \"$@\" >> '{self.home}/tunnel-args'\nsleep 1\nexit 1\n")
        fake.chmod(0o755)
        self.env = dict(os.environ, CODEX_DOT_BRIDGE_HOME=str(self.home), CODEX_HOME=str(self.home / "codex"))

    def test_serve_health_tunnel_restart_and_clean_stop(self):
        proc = subprocess.Popen([sys.executable, str(Path(bridge.__file__)), "serve"],
                                env=dict(self.env, PYTHONFAULTHANDLER="1"),
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(proc.stderr.close)
        try:
            end, last = time.time() + 30, None  # CI macOS runners can be slow to start Python
            while time.time() < end:
                if proc.poll() is not None:
                    self.fail(f"daemon exited with {proc.returncode}: {proc.stderr.read()[-1500:]}")
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1)
                    conn.request("GET", "/healthz")
                    last = conn.getresponse().status
                    conn.close()
                    if last == 200:
                        break
                except OSError as exc:
                    last = repr(exc)
                time.sleep(0.2)
            else:
                proc.send_signal(signal.SIGABRT)  # faulthandler prints every thread's stack to stderr
                proc.wait(10)
                log = self.home / "bridge.log"
                self.fail(f"daemon did not answer /healthz within 30 s; last: {last}\n"
                          f"stderr: {proc.stderr.read()[-4000:]}\nlog: {log.read_text()[-1500:] if log.exists() else '-'}")
            end, runs = time.time() + 10, []  # first run exits after 1 s; restart follows 2 s later
            while time.time() < end and len(runs) < 2:
                time.sleep(0.25)
                args_file = self.home / "tunnel-args"
                runs = args_file.read_text().splitlines() if args_file.exists() else []
            self.assertGreaterEqual(len(runs), 2, "tunnel-client was not restarted")
            args = runs[0]
            self.assertIn(f"--mcp.server-url url=http://127.0.0.1:{self.port}/mcp", args)
            self.assertIn(f"--control-plane.api-key file:{self.home}/secrets/tunnel-key", args)
            self.assertIn(f"X-Dot-Dot-Token: file:{self.home}/secrets/dot-token", args)  # default name: Dot
            self.assertNotIn("sk-test-key", args)  # the key never appears in argv
            cfg = json.loads((self.home / "config.json").read_text())
            self.assertEqual((self.home / "secrets/dot-token").read_text(), cfg["dot_token"])
            self.assertEqual((self.home / "secrets/dot-token").stat().st_mode & 0o777, 0o600)
            out = subprocess.run([sys.executable, str(Path(bridge.__file__)), "status"], env=self.env,
                                 capture_output=True, text=True, check=True).stdout
            status = json.loads(out)
            self.assertEqual((status["bridge_running"], status["tunnel_configured"], status["tunnel_ready"],
                              status["dot_subscribed"]), (True, True, False, False))
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(10)
        self.assertEqual(proc.returncode, 0, proc.stderr.read()[-1500:])

    def test_server_starts_without_a_reverse_dns_lookup(self):
        # Python's HTTPServer looks up 127.0.0.1's host name; with slow DNS (GitHub's macOS runners) that hangs.
        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("reverse DNS lookup")):
            server = bridge.Server(None, 0)
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
        finally:
            server.server_close()

    def test_tunnel_off_without_key_and_ready_probe(self):
        (self.home / "secrets/tunnel-key").unlink()
        bridge.HOME, old = self.home, bridge.HOME
        try:
            stop = threading.Event()
            bridge.supervise_tunnel({"tunnel_id": "tunnel_x", "dot_token": "t"}, 1, stop)  # returns at once
            self.assertFalse((self.home / "tunnel-args").exists())
            self.assertFalse(bridge.tunnel_ready())
            health = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
            class Probe(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(payload if self.path == "/health?details=true" else b"ready")

                def log_message(self, *args):
                    pass

            health.RequestHandlerClass = Probe
            threading.Thread(target=health.serve_forever, daemon=True).start()
            (self.home / "tunnel-health.url").write_text(f"http://127.0.0.1:{health.server_port}\n")
            for payload in (b"", b"null", b"{}", b'{"ready":true}', b'{"ready":true,"components":null}'):
                self.assertFalse(bridge.tunnel_ready())
            plane = {"status": "ok", "details": {}}
            for expected in (False, True, False):
                payload = json.dumps({"ready": True, "components": {"control-plane": plane}}).encode()
                self.assertEqual(bridge.tunnel_ready(), expected)
                if expected:
                    plane["status"] = "degraded"
                else:
                    plane["details"]["last_success"] = "2026-12-30T00:00:00Z"
            (self.home / "tunnel-health.url").write_text("http://evil.example:80\n")
            self.assertFalse(bridge.tunnel_ready())
            health.shutdown()
            health.server_close()
        finally:
            bridge.HOME = old

    def test_connect_and_cli(self):
        bridge.HOME, old = self.home, bridge.HOME
        try:
            key = self.home / "key.txt"
            key.write_text("sk-proj-" + "x" * 40 + "\n")
            with mock.patch.object(bridge, "launchctl") as launch, mock.patch.object(bridge.sys, "platform", "darwin"):
                bridge.connect("tunnel_" + "b" * 32, str(key))
            launch.assert_called_once()
            self.assertEqual((self.home / "secrets/tunnel-key").read_text(), "sk-proj-" + "x" * 40)
            self.assertEqual(json.loads((self.home / "config.json").read_text())["tunnel_id"], "tunnel_" + "b" * 32)
            for bad_id, bad_key in (("nope", "sk-proj-" + "x" * 40), ("tunnel_" + "c" * 32, "not-a-key")):
                key.write_text(bad_key)
                with self.assertRaises(SystemExit):
                    bridge.connect(bad_id, str(key))
            with mock.patch("builtins.print") as printed:
                bridge.main(["bridge.py", "dot-instructions"])
                bridge.main(["bridge.py"])
            self.assertIn("finish_task", printed.call_args_list[0][0][0])
            self.assertIn("doctor", printed.call_args_list[1][0][0])
        finally:
            bridge.HOME = old


FAKE_CODEX = r'''#!/usr/bin/env python3
"""Stands in for `codex exec` on the Dot's provider: reads the task from stdin, works in -C, answers in -o."""
import os, sys, time
args = sys.argv[1:]
out, cwd = args[args.index("-o") + 1], args[args.index("-C") + 1]
assert args[0] == "exec" and args[-1] == "-" and any(
    'model_provider="%s"' % p in args for p in os.environ["FAKE_PROVIDER"].split(",")), args
open(os.environ["FAKE_ARGS"], "w").write("\n".join(args))
print('{"type":"thread.started","thread_id":"th-%s"}' % os.path.basename(os.path.dirname(out)), flush=True)
task = sys.stdin.read()
print("log line for: " + task.splitlines()[0])
if task.startswith("SLEEP"):
    time.sleep(float(task.split()[1]))
if task.startswith("FAIL"):
    print("Error: the Dot couldn't be reached", file=sys.stderr)
    sys.exit(1)
if "COMMIT" in task:  # a Dot with full access may commit in its worktree
    open(os.path.join(cwd, "committed.txt"), "w").write("c\n")
    os.system("cd '%s' && git add committed.txt && git -c user.name=x -c user.email=x@x commit -qm c" % cwd)
if "NOTHING" in task:
    open(out, "w").write("Read it.")
    sys.exit(0)
if task.startswith("BRIDGEERR"):  # the bridge ends a turn with its own error as the answer (no subscription, timeout)
    open(out, "w").write("\u26a0\ufe0f Bean isn't connected to the bridge yet.")
    sys.exit(0)
open(os.path.join(cwd, "made.txt"), "w").write("x")
open(out, "w").write("Did it: " + task.strip())
'''


class DelegateCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=ROOT))
        self.saved = bridge.HOME
        bridge.HOME = self.dir / "home"
        bridge.HOME.mkdir()
        (bridge.HOME / "config.json").write_text(json.dumps({"name": "Bean"}))
        bridge.apply_names({"name": "Bean"})
        fake = self.dir / "codex"
        fake.write_text(FAKE_CODEX)
        fake.chmod(0o755)
        self.patch = mock.patch.object(bridge, "codex_bin", return_value=str(fake))
        self.patch.start()
        os.environ["FAKE_PROVIDER"] = "bean"
        os.environ["FAKE_ARGS"] = str(self.dir / "args.txt")
        self.saved_config = bridge.CODEX_CONFIG
        bridge.CODEX_CONFIG = self.dir / "codex-home/config.toml"
        bridge.CODEX_CONFIG.parent.mkdir()
        self.up = mock.patch.object(bridge, "relay_up", return_value=True)
        self.up.start()
        self.repo = self.dir / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)

    def tearDown(self):
        self.patch.stop()
        self.up.stop()
        bridge.HOME, bridge.CODEX_CONFIG = self.saved, self.saved_config
        bridge.apply_names({})

    def started(self, said):
        return re.search(r"Started task (\w+)", said).group(1)

    def run_cli(self, fn, *args, **kw):
        with mock.patch("builtins.print") as printed:
            code = fn(*args, **kw)
        return code, "\n".join(" ".join(str(a) for a in c[0]) for c in printed.call_args_list)


class Delegate(DelegateCase):
    """delegate and wait: any Codex model hands tasks to the Dot and waits for them without spending tokens."""

    def test_tasks_run_in_codex_s_workspace_sandbox_unless_the_user_chose_one(self):
        # Seen in review: with no sandbox flag, codex exec used read-only and the Dot couldn't write a file.
        self.run_cli(bridge.delegate, "one", str(self.repo))
        self.run_cli(bridge.wait, timeout=30)
        args = (self.dir / "args.txt").read_text().splitlines()
        self.assertEqual(args[args.index("-s") + 1], "workspace-write")
        bridge.CODEX_CONFIG.write_text('model = "x"\nsandbox_mode = "danger-full-access"\n\n[profiles.a]\nmodel = "y"\n')
        self.run_cli(bridge.delegate, "two", str(self.repo))
        self.run_cli(bridge.wait, timeout=30)
        self.assertNotIn("-s", (self.dir / "args.txt").read_text().splitlines())  # the user's own choice stands
        (bridge.HOME / "config.json").write_text(json.dumps({"name": "123"}))  # a numeric provider name must
        os.environ["FAKE_PROVIDER"] = "123"  # stay a string for codex -c
        self.run_cli(bridge.delegate, "three", str(self.repo))
        self.assertIn("Did it: three", self.run_cli(bridge.wait, timeout=30)[1])

    def test_bridge_errors_cancel_and_finish_time(self):
        task = self.started(self.run_cli(bridge.delegate, "BRIDGEERR", str(self.repo))[1])
        said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertIn(f"Task {task} failed (the bridge ended it)", said)
        self.assertIn("isn't connected", said)
        task = self.started(self.run_cli(bridge.delegate, "SLEEP 60", str(self.repo))[1])
        time.sleep(1)  # the thread id is printed as the task starts
        with mock.patch.object(bridge, "bridge_cancel", return_value=True) as told:
            code, said = self.run_cli(bridge.cancel, [task])
        told.assert_called_once_with(mock.ANY, f"th-{task}")  # the bridge ends the turn now, not 15 min later
        self.assertEqual(code, 0)
        self.assertIn(f"Cancelled task {task}", said)
        self.assertIn(f"Task {task} cancelled", self.run_cli(bridge.wait, [task], timeout=30)[1])
        self.assertEqual(self.run_cli(bridge.cancel, ["nope"])[0], 1)
        task = self.started(self.run_cli(bridge.delegate, "quick", str(self.repo))[1])
        time.sleep(3)  # the report is read later than the task ended
        said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertLess(int(re.search(r"done in (\d+) s", said).group(1)), 3)

    def test_wait_fails_tasks_when_the_bridge_stays_down(self):
        # Seen in review: the bridge died mid-task, codex exec kept reconnecting and wait said "Still running" forever.
        task = self.started(self.run_cli(bridge.delegate, "SLEEP 60", str(self.repo))[1])
        with mock.patch.object(bridge, "relay_up", return_value=False), mock.patch.object(bridge, "BRIDGE_DOWN_S", 1):
            started = time.time()
            said = self.run_cli(bridge.wait, [task], timeout=60)[1]
        self.assertLess(time.time() - started, 15)
        self.assertIn(f"Task {task} failed (the bridge stopped)", said)

    def test_sandbox_limits_never_crash_wait_or_cancel(self):
        # Seen in review: inside the Codex sandbox ps is blocked, and wait and cancel crashed with PermissionError.
        task = self.started(self.run_cli(bridge.delegate, "SLEEP 30", str(self.repo))[1])
        with mock.patch.object(bridge.subprocess, "run", side_effect=PermissionError(1, "Operation not permitted", "ps")):
            self.assertIsNone(bridge._outcome(bridge.HOME / "delegated" / task))  # unknown counts as still running
        with mock.patch.object(bridge.os, "killpg", side_effect=PermissionError(1, "Operation not permitted")), \
                mock.patch.object(bridge, "bridge_cancel", return_value=False):
            code, said = self.run_cli(bridge.cancel, [task])
        self.assertEqual(code, 1)
        self.assertIn("outside the Codex sandbox", said)
        self.run_cli(bridge.cancel, [task])

    def test_user_sandbox_reads_only_the_top_level(self):
        for text, chosen in (('sandbox_mode = "read-only"\n', True), ('[profiles.fast]\nsandbox_mode = "read-only"\n', False),
                             ('model = "x"\n\n[profiles.fast]\nsandbox_mode = "read-only"\n', False), ("", False)):
            bridge.CODEX_CONFIG.write_text(text)
            self.assertIs(bridge.user_sandbox(), chosen, text)

    def test_delegate_explains_what_blocks_it(self):
        self.up.stop()
        with mock.patch.object(bridge, "relay_up", return_value=False), self.assertRaises(SystemExit) as no_bridge:
            self.run_cli(bridge.delegate, "x", str(self.repo))
        self.up.start()
        self.assertIn("outside the Codex sandbox", str(no_bridge.exception))
        (bridge.HOME / "delegated").mkdir()
        (bridge.HOME / "delegated").chmod(0o500)  # what the Codex sandbox does to this folder
        try:
            with self.assertRaises(SystemExit) as sandboxed:
                self.run_cli(bridge.delegate, "x", str(self.repo))
        finally:
            (bridge.HOME / "delegated").chmod(0o700)
        self.assertIn("outside the Codex sandbox", str(sandboxed.exception))

    def test_wait_all_timeout_and_retry(self):
        with self.assertRaisesRegex(SystemExit, "task IDs"):
            bridge.main(["x", "wait", "--all"])
        task = self.started(self.run_cli(bridge.delegate, "SLEEP 2", str(self.repo))[1])
        self.assertEqual(self.run_cli(bridge.wait, [task], timeout=0, wait_all=True)[0], 124)
        code, output = self.run_cli(bridge.wait, [task, task], timeout=15, wait_all=True)
        self.assertEqual((code, output.count(f"Task {task} done")), (0, 1))

    def test_wait_all(self):
        ids = [self.started(self.run_cli(bridge.delegate, task, str(self.repo))[1])
               for task in ("quick", "SLEEP 2", "FAIL now")]
        with self.assertRaises(SystemExit) as ended, mock.patch("builtins.print") as printed:
            bridge.main(["x", "wait", "--all", *ids, "--timeout", "15"])
        self.assertEqual(ended.exception.code, 1)
        output = str(printed.call_args_list)
        for task in ids:
            self.assertEqual(output.count(f"Task {task} "), 1, output)
        self.assertIn("No tasks", self.run_cli(bridge.wait, ids)[1])

    def test_wait_returns_each_task_as_it_finishes(self):
        _, said = self.run_cli(bridge.delegate, "SLEEP 8\nthen add made.txt", str(self.repo))
        slow = re.search(r"Started task (\w+)", said).group(1)
        _, said = self.run_cli(bridge.delegate, "quick one", str(self.repo / "."))
        quick = re.search(r"Started task (\w+)", said).group(1)
        self.assertIn(bridge.cli("wait"), said)
        started = time.time()
        code, said = self.run_cli(bridge.wait, timeout=30)
        self.assertEqual(code, 0)
        self.assertLess(time.time() - started, 6)  # the quick task, not the slow one
        self.assertIn(f"Task {quick} done", said)
        self.assertIn("Did it: quick one", said)
        self.assertIn("?? made.txt", said)  # what changed in the project
        self.assertIn(f"Still running: {slow}", said)
        code, said = self.run_cli(bridge.wait, timeout=30)
        self.assertIn(f"Task {slow} done", said)
        self.assertIn("Did it: SLEEP 8", said)
        self.assertNotIn("Still running", said)
        code, said = self.run_cli(bridge.wait, timeout=30)  # each result is given once
        self.assertEqual(code, 0)
        self.assertIn("No tasks to wait for", said)

    def test_wait_reports_failures_timeouts_and_stopped_tasks(self):
        _, said = self.run_cli(bridge.delegate, "FAIL now", str(self.repo))
        failed = re.search(r"Started task (\w+)", said).group(1)
        code, said = self.run_cli(bridge.wait, [failed], timeout=30)
        self.assertIn(f"Task {failed} failed (exit 1)", said)
        self.assertIn("Error: the Dot couldn't be reached", said)  # the end of its log
        _, said = self.run_cli(bridge.delegate, "SLEEP 60", str(self.repo))
        slow = re.search(r"Started task (\w+)", said).group(1)
        started = time.time()
        code, said = self.run_cli(bridge.wait, timeout=1)
        self.assertLess(time.time() - started, 3)
        self.assertIn(f"Still running after 1 s: {slow}", said)
        self.assertIn("Call wait again", said)
        meta = json.loads((bridge.HOME / "delegated" / slow / "meta.json").read_text())
        os.killpg(meta["pid"], signal.SIGKILL)
        code, said = self.run_cli(bridge.wait, [slow], timeout=30)
        self.assertIn(f"Task {slow} stopped", said)
        code, said = self.run_cli(bridge.wait, ["nope"], timeout=1)
        self.assertEqual(code, 1)
        self.assertIn("No task nope", said)

    def test_delegate_refuses_what_cannot_run(self):
        with self.assertRaises(SystemExit):
            self.run_cli(bridge.delegate, "x", str(self.dir / "missing"))
        with self.assertRaises(SystemExit):
            self.run_cli(bridge.delegate, "   ", str(self.repo))
        with mock.patch.object(bridge, "codex_bin", return_value=None), self.assertRaises(SystemExit):
            self.run_cli(bridge.delegate, "x", str(self.repo))
        self.assertFalse((bridge.HOME / "delegated").exists() and any((bridge.HOME / "delegated").iterdir()))

    def test_cli_reads_the_task_from_stdin(self):
        (bridge.HOME / "config.json").write_text(json.dumps({"name": "Bean"}))
        with mock.patch.object(bridge.sys, "stdin", io.StringIO("from stdin\n")), mock.patch("builtins.print"):
            bridge.main(["x", "delegate", "--cwd", str(self.repo)])
        with mock.patch("builtins.print") as printed, self.assertRaises(SystemExit) as done:
            bridge.main(["x", "wait", "--timeout", "30"])
        self.assertEqual(done.exception.code, 0)
        self.assertIn("Did it: from stdin", "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0]))
        with mock.patch("builtins.print"), self.assertRaises(SystemExit):
            bridge.main(["x", "wait", "--timeout", "soon"])

    def test_help_and_unknown_options_never_start_a_task(self):
        # Seen live: `delegate --help` sent the task "--help" to the Dot, in the shell's folder.
        (bridge.HOME / "config.json").write_text(json.dumps({"name": "Bean"}))
        for cmd in ("delegate", "wait", "cancel"):
            for flag in ("--help", "-h"):  # a wrongly started task would run in the test repo, not here
                with mock.patch("builtins.print") as printed, mock.patch.object(bridge.os, "getcwd", return_value=str(self.repo)):
                    bridge.main(["x", cmd, flag])
                self.assertIn("delegate [--cwd DIR]", "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0]))
        with self.assertRaisesRegex(SystemExit, "Unknown option --sandbox"):
            bridge.main(["x", "delegate", "--cwd", str(self.repo), "--sandbox", "fix it"])
        self.assertFalse((bridge.HOME / "delegated").exists() and any((bridge.HOME / "delegated").iterdir()))


class Routing(DelegateCase):
    """Several Dots: the bridge gives each task to a free one, and another one checks it."""

    def setUp(self):
        super().setUp()
        self.one, self.two = self.dir / ".codex-dot-bridge", self.dir / ".codex-dot-bridge-bean-2"
        for home, name, port in ((self.one, "Bean", 1), (self.two, "Bean 2", 2)):
            home.mkdir()
            (home / "config.json").write_text(json.dumps({"name": name, "port": port, "codex_token": name, "dot_token": "d"}))
            with contextlib.closing(sqlite3.connect(home / "state.sqlite")) as db, db:
                db.execute("CREATE TABLE jobs (id INTEGER PRIMARY KEY, state, root, cwd, lane, created, claimed, touched)")
                db.execute("CREATE TABLE subs (expires)")
                db.execute("INSERT INTO subs VALUES (?)", (time.time() + 9e5,))
        bridge.HOME = self.one
        os.environ["FAKE_PROVIDER"] = "bean,bean-2"
        self.down, self.untunneled = set(), set()
        for name, fake in (("relay_up", lambda cfg: cfg["port"] not in self.down),
                           ("tunnel_ready", lambda home=None: home not in self.untunneled)):
            patch = mock.patch.object(bridge, name, side_effect=fake)
            patch.start()
            self.addCleanup(patch.stop)
        for args in (("add", "-A"), ("-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qm", "x", "--allow-empty")):
            subprocess.run(["git", *args], cwd=self.repo, check=True)
        self.other = self.dir / "other"
        self.other.mkdir()

    def job(self, home, state="active", root="/else", age=1, claimed=True, lane=1):
        at = time.time() - age
        with contextlib.closing(sqlite3.connect(home / "state.sqlite")) as db, db:
            db.execute("INSERT INTO jobs (state, root, cwd, lane, created, claimed, touched) VALUES (?,?,?,?,?,?,?)",
                       (state, root, root, lane, at, at if claimed else None, at))

    def clear(self, *homes):
        for home in homes or (self.one, self.two):
            with contextlib.closing(sqlite3.connect(home / "state.sqlite")) as db, db:
                db.execute("DELETE FROM jobs")

    def pick(self, folder=None, **kw):
        return bridge.route(folder or self.repo, **kw)["name"]

    def give(self, task="quick", folder=None, **kw):
        said = self.run_cli(bridge.delegate, task, str(folder or self.repo), **kw)[1]
        return self.started(said), re.search(r"on (Bean(?: 2)?) in", said).group(1), said

    def test_the_free_dot_gets_the_task(self):
        self.job(self.one)
        self.assertEqual(self.pick(), "Bean 2")
        self.job(self.two)
        self.job(self.two)
        self.assertEqual(self.pick(), "Bean")
        self.clear()
        self.job(self.two, "done", str(self.repo.resolve()))  # its run still waits in this project: a fast start
        self.assertEqual(self.pick(), "Bean 2")
        self.job(self.two, root="/busy")
        self.assertEqual(self.pick(), "Bean")  # free beats fast
        self.clear()
        self.job(self.one, "done", age=5000)
        self.job(self.two, "done", age=9000)
        self.assertEqual(self.pick(), "Bean 2")  # both free: the one that rested longest

    def test_a_dot_that_cannot_work_is_skipped(self):
        for make in (lambda: self.down.add(1), lambda: self.untunneled.add(self.one),
                     lambda: self.job(self.one, "expired", age=700, claimed=False),
                     lambda: self.job(self.one, "queued", age=400, claimed=False)):
            self.clear()
            self.down.clear()
            self.untunneled.clear()
            self.job(self.two)  # it has work, so only the problem of the other one makes it the choice
            make()
            self.assertEqual(self.pick(), "Bean 2")
        self.clear()
        self.job(self.one, "queued", age=400, claimed=False)  # waits behind a running task in its lane: that's normal
        self.job(self.one, age=500)
        for _ in range(3):
            self.job(self.two)
        self.assertEqual(self.pick(), "Bean")
        self.clear()
        self.job(self.one, "expired", age=5000, claimed=False)  # long ago
        self.job(self.two)
        self.assertEqual(self.pick(), "Bean")
        self.down.update((1, 2))
        with self.assertRaisesRegex(SystemExit, "Bean: its bridge isn't running.*Bean 2: its bridge isn't running.*outside"):
            self.pick()

    def test_two_dots_never_share_a_folder(self):
        self.job(self.one, root=str(self.repo.resolve()))
        self.assertEqual(self.pick(), "Bean")  # queued behind it, though the other one is free
        self.assertEqual(self.pick(self.other), "Bean 2")
        self.assertEqual(self.pick(worktree=True), "Bean 2")
        for kw in ({"only": "Bean 2"}, {"author": self.one.name}):
            with self.assertRaisesRegex(SystemExit, "Bean is working in"):
                self.pick(**kw)
        self.down.add(1)  # the bridge stopped: its old open job must not keep the folder
        self.assertEqual(self.pick(), "Bean 2")

    def test_the_user_can_name_the_dot(self):
        self.job(self.two)
        self.assertEqual(self.pick(only="bean 2"), "Bean 2")
        with self.assertRaisesRegex(SystemExit, "No Dot named Nova. You have: Bean, Bean 2"):
            self.pick(only="Nova")
        self.down.add(2)
        with self.assertRaisesRegex(SystemExit, "Bean 2: its bridge isn't running"):
            self.pick(only="Bean 2")

    def test_tasks_started_together_spread_and_any_command_finds_them(self):
        env = {**os.environ, "HOME": str(self.dir)}
        code = ("import sys, codex_dot_bridge as b; from pathlib import Path\nb.HOME = Path(sys.argv[1])\n"
                "b.relay_up = lambda c: True; b.tunnel_ready = lambda h=None: True; b.codex_bin = lambda: sys.argv[2]\n"
                "b.delegate('SLEEP 8', sys.argv[3])")
        folders = [self.dir / f"p{n}" for n in range(4)]
        for folder in folders:
            folder.mkdir()
        runs = [subprocess.Popen([sys.executable, "-c", code, str(self.one), str(self.dir / "codex"), str(folder)], env=env,
                                 cwd=Path(bridge.__file__).parent, stdout=subprocess.PIPE, text=True) for folder in folders]
        said = [p.communicate(timeout=30)[0] for p in runs]
        self.assertEqual(sorted(re.search(r"on (Bean(?: 2)?) in", s).group(1) for s in said), ["Bean"] * 2 + ["Bean 2"] * 2)
        ids = [self.started(s) for s in said]
        self.assertIn("Bean: ready, 2 of 6 tasks\nBean 2: ready, 2 of 6 tasks", bridge.dots())
        bridge.HOME = self.two  # the other Dot's copy of the program knows the same tasks
        with mock.patch.object(bridge, "bridge_cancel", return_value=True) as told:
            self.assertEqual(self.run_cli(bridge.cancel, ids[:1])[0], 0)
        self.assertEqual(told.call_args[0][0]["name"], re.search(r"on (Bean(?: 2)?) in", said[0]).group(1))
        code, out = self.run_cli(bridge.wait, ids[1:], timeout=30, wait_all=True)
        self.assertEqual((code, out.count("have another Dot check")), (0, 3))

    def test_another_dot_reviews_the_work(self):
        task, first, _ = self.give("add made.txt", worktree=True)
        self.run_cli(bridge.wait, [task], timeout=30)
        review, second, _ = self.give("the edge cases", review=task)
        self.assertNotEqual(first, second)
        meta = json.loads((bridge.tasks() / review / "meta.json").read_text())
        self.assertEqual(meta["cwd"], json.loads((bridge.tasks() / task / "meta.json").read_text())["cwd"])
        text = (bridge.tasks() / review / "task.md").read_text()
        self.assertIn("Look at this first: the edge cases", text)
        self.assertIn("add made.txt", text)
        self.assertRegex(text, r"git diff [0-9a-f]{12}")
        out = self.run_cli(bridge.wait, [review], timeout=30)[1]
        self.assertNotIn("have another Dot check", out)
        self.run_cli(bridge.apply, task)
        review = self.give("", review=task)[0]  # applied: the review looks at the project
        self.assertEqual(json.loads((bridge.tasks() / review / "meta.json").read_text())["cwd"], str(self.repo.resolve()))
        self.run_cli(bridge.wait, [review], timeout=30)
        self.down.add(1 if second == "Bean" else 2)
        _, alone, said = self.give("", review=task)
        self.assertEqual(alone, first)
        self.assertIn("checks its own work", said)
        for bad, why in (({"review": "nope"}, "No task"), ({"review": task, "worktree": True}, "Leave out")):
            with self.assertRaisesRegex(SystemExit, why):
                self.give("", **bad)

    def test_a_fix_in_a_worktree_can_be_reviewed_after_apply(self):
        # Seen live: the fix ran without --worktree in the first task's worktree, and its record didn't name the project.
        task = self.give("add made.txt", worktree=True)[0]
        self.run_cli(bridge.wait, [task], timeout=30)
        fix = self.give("add made.txt", json.loads((bridge.tasks() / task / "meta.json").read_text())["cwd"])[0]
        self.run_cli(bridge.wait, [fix], timeout=30)
        self.run_cli(bridge.apply, fix)
        review = self.give("", review=fix)[0]
        self.assertEqual(json.loads((bridge.tasks() / review / "meta.json").read_text())["cwd"], str(self.repo.resolve()))
        self.run_cli(bridge.wait, [review], timeout=30)

    def test_one_bridge_down_fails_only_its_own_tasks(self):
        self.job(self.two)
        lost = self.give("SLEEP 60")[0]
        # Check an active task here. A short task can finish between checking its state and requesting review.
        with self.assertRaisesRegex(SystemExit, "still runs"):
            self.give("", review=lost)
        self.clear()
        kept, dot, _ = self.give("SLEEP 6", self.other)
        self.assertEqual(dot, "Bean 2")
        self.down.add(1)
        with mock.patch.object(bridge, "BRIDGE_DOWN_S", 1):
            code, out = self.run_cli(bridge.wait, [lost, kept], timeout=30, wait_all=True)
        self.assertEqual(code, 1)
        self.assertIn(f"Task {lost} failed (the bridge stopped)", out)
        self.assertIn(f"Task {kept} done", out)

    def test_one_skill_for_all_dots(self):
        skills = bridge.CODEX_CONFIG.parent / "skills"
        old = skills / "bean-2-subagent/SKILL.md"
        old.parent.mkdir(parents=True)
        old.write_text(bridge.SKILL_MARK)  # from a version with one skill per Dot
        bridge.HOME = self.two
        bridge.apply_names({"name": "Bean 2"})
        self.assertTrue(bridge.write_skill())
        self.assertEqual([p.name for p in skills.iterdir()], ["bean-dots"])  # "use my Dots" must match the name
        text = (skills / "bean-dots/SKILL.md").read_text()
        for part in ("Bean and Bean 2", bridge.cli("delegate --review", self.one), '--dot "Bean 2"', "Up to 12 tasks"):
            self.assertIn(part, text)
        self.assertNotRegex(text, r"\{\w+\}")
        (self.two / "config.json").write_text(json.dumps({"name": "Bean 2", "port": 2, "removed": True}))
        self.assertTrue(bridge.write_skill(remove=True))  # Bean 2 was uninstalled: the skill is about Bean again
        self.assertEqual([p.name for p in skills.iterdir()], ["bean-subagent"])
        text = (skills / "bean-subagent/SKILL.md").read_text()
        self.assertIn("Bean is the user's ChatGPT Dot", text)
        self.assertNotIn("Bean 2", text)
        self.assertNotIn("Routing", text)

    def test_the_command_line_options(self):
        with mock.patch.object(bridge, "delegate") as ran:
            bridge.main(["x", "delegate", "--dot", "Bean 2", "--cwd", "/a", "fix", "it", "--worktree"])
            bridge.main(["x", "delegate", "--review", "abc123"])  # never waits for stdin
        self.assertEqual(ran.call_args_list, [
            mock.call("fix it", "/a", worktree=True, only="Bean 2", review=None),
            mock.call("", None, worktree=False, only=None, review="abc123")])
        for bad in (["--dot"], ["--nope", "x"]):
            with self.assertRaises(SystemExit):
                bridge.main(["x", "delegate", *bad])


class Worktrees(DelegateCase):
    """delegate --worktree: a few reused folders and no branches, all gone after apply or drop."""

    def setUp(self):
        super().setUp()
        (self.repo / "app").mkdir()
        (self.repo / "app/a.txt").write_text("one\n")
        (self.repo / ".gitignore").write_text("*.log\n")
        self.git("add", ".")
        self.git("commit", "-qm", "first")

    def git(self, *args, folder=None):
        return subprocess.run(["git", "-c", "user.name=x", "-c", "user.email=x@x", *args], cwd=folder or self.repo,
                              check=True, capture_output=True, text=True).stdout

    def start(self, task="add it", folder=None):
        said = self.run_cli(bridge.delegate, task, str(folder or self.repo), worktree=True)[1]
        task_id = self.started(said)
        return task_id, Path(json.loads((bridge.HOME / "delegated" / task_id / "meta.json").read_text())["cwd"]), said

    def trees(self):
        return self.git("worktree", "list").count("\n") - 1

    def test_apply_brings_the_work_back_and_leaves_nothing(self):
        (self.repo / "app/a.txt").write_text("edited by the user\n")
        task, tree, said = self.start("COMMIT and add")
        self.assertIn("1 uncommitted change(s)", said)
        said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertIn(f"new git worktree of {self.repo.resolve()} at commit", said)  # the fake Dot repeats its task
        self.assertIn("?? made.txt", said)
        self.assertIn(bridge.cli(f"apply {task}"), said)
        self.assertEqual((tree / "app/a.txt").read_text(), "one\n")
        (tree / "bin.dat").write_bytes(bytes(range(256)))
        (tree / "skip.log").write_text("ignored")
        (tree / "run.sh").write_text("#!/bin/sh\n")
        (tree / "run.sh").chmod(0o755)
        self.assertFalse(bridge.is_secret(tree / "made.txt"))  # the Dot's file tools work there
        self.git("commit", "-qm", "the project moves on", "--allow-empty")
        said = self.run_cli(bridge.apply, task)[1]
        self.assertIn("made.txt", said)
        self.assertEqual((self.repo / "bin.dat").read_bytes(), bytes(range(256)))
        self.assertTrue(os.access(self.repo / "run.sh", os.X_OK))
        self.assertEqual((self.repo / "committed.txt").read_text(), "c\n")
        self.assertFalse((self.repo / "skip.log").exists())
        self.assertEqual((self.repo / "app/a.txt").read_text(), "edited by the user\n")
        self.assertEqual((tree.exists(), self.trees(), bridge.open_worktrees()), (False, 0, ""))
        self.assertEqual(self.git("branch").count("\n"), 1)
        with self.assertRaisesRegex(SystemExit, "has no worktree"):
            bridge.apply(task)

    def test_a_conflict_changes_nothing_and_keeps_the_work(self):
        (self.repo / "made.txt").write_text("the user's own")
        task, tree, _ = self.start()
        self.run_cli(bridge.wait, [task], timeout=30)
        (tree / "other.txt").write_text("y")
        with self.assertRaisesRegex(SystemExit, "Nothing was changed"):
            self.run_cli(bridge.apply, task)
        self.assertEqual((self.repo / "made.txt").read_text(), "the user's own")
        self.assertFalse((self.repo / "other.txt").exists())
        self.assertTrue((tree / "other.txt").exists())
        said = self.run_cli(bridge.drop, task)[1]
        self.assertFalse(tree.exists())
        self.assertIn("other.txt", (bridge.HOME / "delegated" / task / "worktree.patch").read_text())
        self.assertIn("worktree.patch", said)

    def test_paths_are_reused_and_old_ids_cannot_touch_new_work(self):
        first, tree, _ = self.start()
        self.run_cli(bridge.wait, [first], timeout=30)
        fix = self.started(self.run_cli(bridge.delegate, "SLEEP 3", str(tree))[1])  # a follow-up in the same worktree
        for command in (bridge.apply, bridge.drop):
            with self.assertRaisesRegex(SystemExit, f"Task {fix} still runs"):
                command(first)
        self.run_cli(bridge.wait, [fix], timeout=30)
        self.run_cli(bridge.apply, fix)
        second, again, _ = self.start()
        self.assertEqual(again, tree)
        for old in (first, fix):
            with self.assertRaisesRegex(SystemExit, "has no worktree"):
                bridge.drop(old)
        self.assertTrue(again.exists())

    def test_wait_removes_a_worktree_with_nothing_in_it(self):
        task, tree, _ = self.start("NOTHING to change")
        said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertIn("so its worktree was removed", said)
        self.assertEqual((tree.exists(), self.trees()), (False, 0))
        task, tree, _ = self.start("NOTHING but COMMIT")  # git status is clean, the work is in a commit
        said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertIn("It also made commits there", said)
        self.assertTrue(tree.exists())

    def test_a_project_has_at_most_six(self):
        tasks = [self.start()[0] for _ in range(bridge.LANES)]
        self.assertEqual(self.trees(), bridge.LANES)
        with self.assertRaisesRegex(SystemExit, "All 6 worktrees") as full:
            self.start()
        self.assertIn(tasks[0], str(full.exception))
        self.assertEqual(len(list((bridge.HOME / "delegated").iterdir())), bridge.LANES)  # the refused task left nothing
        while "Still running" in self.run_cli(bridge.wait, tasks, timeout=30)[1]:
            pass
        with mock.patch("builtins.print"):
            bridge.main(["x", "drop", *tasks])
        self.assertEqual((self.trees(), bridge.open_worktrees()), (0, ""))

    def test_subfolders_and_what_cannot_get_a_worktree(self):
        task, work, _ = self.start(folder=self.repo / "app")
        self.assertEqual(work.name, "app")
        self.run_cli(bridge.wait, [task], timeout=30)
        self.run_cli(bridge.apply, task)
        self.assertTrue((self.repo / "app/made.txt").exists())
        (self.repo / "new").mkdir()
        with self.assertRaisesRegex(SystemExit, "isn't in the last commit"):
            self.start(folder=self.repo / "new")
        empty = self.dir / "empty"
        empty.mkdir()
        for init in (False, True):  # no repo, then a repo without a commit
            if init:
                self.git("init", "-q", folder=empty)
            with self.assertRaisesRegex(SystemExit, "needs a git repo with a commit"):
                self.start(folder=empty)
        self.assertEqual(self.trees(), 0)

    def test_leftovers_and_deleted_folders_do_not_block_new_tasks(self):
        task, tree, _ = self.start()
        self.run_cli(bridge.wait, [task], timeout=30)
        shutil.rmtree(tree)  # deleted by hand: git still lists it
        self.run_cli(bridge.drop, task)
        task, again, _ = self.start()
        self.assertEqual(again, tree)
        self.run_cli(bridge.wait, [task], timeout=30)
        shutil.rmtree(self.repo)  # the project is gone
        self.run_cli(bridge.drop, task)
        self.assertFalse(tree.exists())

    # Everything below was proven by a run in review.
    def done(self, task="NOTHING"):
        task_id, tree, _ = self.start(task)
        self.run_cli(bridge.wait, [task_id], timeout=30)
        return task_id, tree

    def test_applies_at_the_same_time_keep_both_tasks_work(self):
        for n in range(40):
            (self.repo / f"f{n}.txt").write_text("".join(f"{i}\n" for i in range(30)))
        self.git("add", ".")
        self.git("commit", "-qm", "files")
        first, second = self.start("add"), self.start("COMMIT and add")
        self.run_cli(bridge.wait, [first[0]], timeout=30)
        self.run_cli(bridge.wait, [second[0]], timeout=30)
        for (_, tree, _), old, new in ((first, "2\n", "two\n"), (second, "27\n", "last\n")):
            (tree / "made.txt").unlink()
            for n in range(40):
                path = tree / f"f{n}.txt"
                path.write_text(path.read_text().replace(f"\n{old}", f"\n{new}"))
        env = {**os.environ, "CODEX_DOT_BRIDGE_HOME": str(bridge.HOME)}
        both = [subprocess.Popen([sys.executable, str(Path(bridge.__file__)), "apply", t[0]], env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for t in (first, second)]
        for proc in both:
            self.assertEqual((proc.communicate(timeout=60)[0] and proc.returncode), 0)
        for n in range(40):
            text = (self.repo / f"f{n}.txt").read_text()
            self.assertTrue("two\n" in text and "last\n" in text, n)

    def test_an_apply_that_stops_halfway_puts_the_users_edits_back(self):
        for name in ("a.txt", "z.txt"):
            (self.repo / name).write_text("".join(f"{i}\n" for i in range(30)))
        self.git("add", ".")
        self.git("commit", "-qm", "z")
        task, tree, _ = self.start("add")
        self.run_cli(bridge.wait, [task], timeout=30)
        (tree / "lib").mkdir()
        (tree / "lib/x.py").write_text("x")
        mine = {}
        for name in ("a.txt", "z.txt"):
            (tree / name).write_text((tree / name).read_text().replace("\n2\n", "\ntwo\n"))
            mine[name] = (self.repo / name).read_text().replace("\n27\n", "\nmine\n")
            (self.repo / name).write_text(mine[name])
        (self.repo / "lib").write_text("a file, not a folder")
        with self.assertRaisesRegex(SystemExit, "Nothing was changed"):
            self.run_cli(bridge.apply, task)
        self.assertEqual({n: (self.repo / n).read_text() for n in mine}, mine)
        self.assertEqual((self.repo / "lib").read_text(), "a file, not a folder")
        self.assertFalse((self.repo / "made.txt").exists())
        self.assertTrue((tree / "lib/x.py").exists())

    def test_wait_never_removes_work_that_git_hides(self):
        self.git("config", "status.showUntrackedFiles", "no")
        task, tree = self.done("add")
        self.assertTrue((tree / "made.txt").exists())
        task, tree, _ = self.start("SLEEP 2 NOTHING")
        self.git("commit", "-qm", "c", "--allow-empty", folder=tree)
        self.git("checkout", "-q", "--detach", "HEAD~1", folder=tree)
        said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertIn("It also made commits", said)
        self.assertTrue(tree.exists())
        self.git("config", "status.branch", "true")
        self.assertFalse(self.done()[1].exists())  # and a user's setting doesn't keep an empty one

    def test_apply_takes_only_the_tasks_changes_when_the_project_moved(self):
        self.git("branch", "release")
        (self.repo / "secret.txt").write_text("only on main")
        self.git("add", ".")
        self.git("commit", "-qm", "second")
        task, _ = self.done("add")
        self.git("checkout", "-q", "release")
        self.run_cli(bridge.apply, task)
        self.assertTrue((self.repo / "made.txt").exists())
        self.assertFalse((self.repo / "secret.txt").exists())
        (self.repo / "made.txt").unlink()
        self.git("checkout", "-q", "-")
        task, _ = self.done("add")
        self.git("commit", "-q", "--amend", "-m", "amended")
        self.run_cli(bridge.apply, task)
        self.assertTrue((self.repo / "made.txt").exists())

    def test_repos_inside_a_repo_never_lose_work(self):
        task, tree = self.done("add")
        (tree / "inner").mkdir()
        (tree / "inner/x").write_text("x")
        self.git("init", "-q", folder=tree / "inner")
        self.git("add", ".", folder=tree / "inner")
        self.git("commit", "-qm", "inner", folder=tree / "inner")
        with self.assertRaisesRegex(SystemExit, "Nothing was applied"):
            self.run_cli(bridge.apply, task)
        self.assertTrue((tree / "inner/x").exists())
        self.assertIn("weren't saved", self.run_cli(bridge.drop, task)[1])
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.git('rev-parse', 'HEAD').strip()},sub")
        self.git("commit", "-qm", "a submodule")
        with self.assertRaisesRegex(SystemExit, "submodules"):
            self.start()

    def test_every_worktree_can_be_removed(self):
        real = bridge.git

        def stopped(folder, *args, **kw):  # Ctrl-C right after git made the worktree
            done = real(folder, *args, **kw)
            if args[:2] == ("worktree", "add"):
                raise KeyboardInterrupt
            return done
        with mock.patch.object(bridge, "git", stopped), self.assertRaises(KeyboardInterrupt):
            bridge.add_worktree(self.repo.resolve(), "abc123")
        self.assertIn("abc123", bridge.open_worktrees())
        self.run_cli(bridge.drop, "abc123")
        self.assertEqual(bridge.open_worktrees(), "")
        task, tree = self.done("add")
        (tree / "cache").mkdir()
        (tree / "cache/x").write_text("x")
        (tree / "cache").chmod(0o500)
        self.run_cli(bridge.apply, task)
        self.assertTrue((self.repo / "cache/x").exists() and not tree.exists())
        tree.mkdir()  # a process that outlived cancel and drop wrote here again
        (tree / "late.txt").write_text("late")
        _, again = self.done("add")
        self.assertEqual((again, (again / "late.txt").exists()), (tree, False))

    def test_a_worktree_without_its_git_file_never_touches_a_repo_above_it(self):
        self.git("init", "-q", folder=self.dir)  # like a home folder kept in git
        task, tree = self.done("add")
        (tree / ".git").unlink()
        with self.assertRaisesRegex(SystemExit, "isn't a git worktree any more"):
            self.run_cli(bridge.apply, task)
        self.assertEqual(self.git("diff", "--cached", "--name-only", folder=self.dir), "")
        self.assertIn("weren't saved", self.run_cli(bridge.drop, task)[1])

    def test_a_removal_that_was_stopped_never_deletes_project_files(self):
        def stopped(tree, project):  # killed halfway: files are gone, git's own .git file is still there
            (tree / "app/a.txt").unlink()
            raise KeyboardInterrupt
        for task in ("add", "NOTHING"):
            task_id, tree, _ = self.start(task)
            with mock.patch.object(bridge, "clear_folder", stopped), self.assertRaises(KeyboardInterrupt):
                self.run_cli(bridge.wait, [task_id], timeout=30)
                self.run_cli(bridge.apply, task_id)
            with self.assertRaisesRegex(SystemExit, "half removed"):
                self.run_cli(bridge.apply, task_id)
            if task == "NOTHING":
                self.assertIn("half removed", self.run_cli(bridge.wait, [task_id], timeout=30)[1])
            self.assertIn("half removed", bridge.open_worktrees())
            self.assertTrue((self.repo / "app/a.txt").exists())
            with self.assertRaisesRegex(SystemExit, "No task nope"), mock.patch("builtins.print"):
                bridge.main(["x", "drop", "nope", task_id])  # the bad ID doesn't stop the good one
            self.assertFalse(tree.exists())

    def test_a_failed_apply_restores_folders_and_never_drops_the_backup(self):
        (self.repo / "dir").mkdir()
        for name in ("dir/in.txt", "m.txt", "z.sh"):
            (self.repo / name).write_text("".join(f"{i}\n" for i in range(30)))
        self.git("add", ".")
        self.git("commit", "-qm", "files")
        task, tree = self.done("add")
        shutil.rmtree(tree / "dir")
        (tree / "dir").write_text("now a file")
        (tree / "lib").mkdir()
        (tree / "lib/x.py").write_text("x")
        mine = {"dir/in.txt": (self.repo / "dir/in.txt").read_text()}
        for name in ("m.txt", "z.sh"):
            (tree / name).write_text((tree / name).read_text().replace("\n2\n", "\ntwo\n"))
            mine[name] = (self.repo / name).read_text().replace("\n27\n", "\nmine\n")
            (self.repo / name).write_text(mine[name])
        (tree / "z.sh").chmod(0o755)
        (self.repo / "lib").write_text("in the way")
        kept = bridge.HOME / "delegated" / task / "before-apply"
        with mock.patch.object(bridge.shutil, "copy2", side_effect=self.copy_then_fail(3)), \
                self.assertRaisesRegex(SystemExit, "Couldn't put these files back"):
            self.run_cli(bridge.apply, task)
        self.assertEqual({n: (kept / n).read_text() for n in mine}, mine)
        with self.assertRaisesRegex(SystemExit, "stopped halfway"):  # a retry keeps the only copy
            self.run_cli(bridge.apply, task)
        self.assertEqual({n: (kept / n).read_text() for n in mine}, mine)
        self.assertEqual(bridge.put_back(self.repo, [*mine, "dir", "lib/x.py", "made.txt"], kept), [])
        shutil.rmtree(kept)
        with self.assertRaisesRegex(SystemExit, "Nothing was changed"):
            self.run_cli(bridge.apply, task)
        self.assertEqual({n: (self.repo / n).read_text() for n in mine}, mine)
        self.assertFalse(os.access(self.repo / "z.sh", os.X_OK) or (self.repo / "made.txt").exists() or kept.exists())
        (self.repo / "lib").unlink()
        self.run_cli(bridge.apply, task)
        self.assertEqual((self.repo / "dir").read_text(), "now a file")
        self.assertTrue("two\n" in (self.repo / "m.txt").read_text() and "mine\n" in (self.repo / "m.txt").read_text())

    def copy_then_fail(self, good):
        real, count = shutil.copy2, [0]

        def copy(*args, **kw):
            count[0] += 1
            if count[0] > good:
                raise OSError(28, "No space left on device")
            return real(*args, **kw)
        return copy

    def test_wait_stays_short_and_survives_a_sandbox(self):
        (self.repo / ".gitignore").write_text("node_modules\n")
        self.git("commit", "-qam", "ignore")
        task, tree, _ = self.start("SLEEP 2")
        (tree / "node_modules/a").mkdir(parents=True)
        for n in range(300):
            (tree / f"node_modules/a/{n}").write_text("")
            (tree / f"new{n}").write_text("")
        said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertIn("!! node_modules/", said)
        self.assertIn("more", said)
        self.assertLess(said.count("\n"), 130)
        task, tree, _ = self.start("NOTHING")
        with mock.patch.object(bridge, "pool_lock", side_effect=PermissionError(1, "Operation not permitted")):
            said = self.run_cli(bridge.wait, [task], timeout=30)[1]
        self.assertIn(f"Task {task} done", said)
        self.assertIn("outside the Codex sandbox", said)
        self.assertTrue(tree.exists())

    def test_a_commit_counts_without_gits_log_of_head(self):
        self.git("config", "core.logAllRefUpdates", "false")
        self.assertTrue(self.done("NOTHING but COMMIT")[1].exists())
        self.assertFalse(self.done("NOTHING")[1].exists())

    def test_a_cancelled_task_is_gone_before_its_folder_is_used_again(self):
        late = self.dir / "late"
        proc = subprocess.Popen([sys.executable, "-c", "import signal, time, sys; signal.signal(signal.SIGTERM, signal.SIG_IGN);"
                                 "print('up', flush=True); time.sleep(8); open(sys.argv[1], 'w')", str(late)],
                                start_new_session=True, stdout=subprocess.PIPE)
        proc.stdout.readline()
        proc.stdout.close()
        threading.Thread(target=proc.wait, daemon=True).start()
        box = bridge.HOME / "delegated/aaa111"
        box.mkdir(parents=True)
        (box / "meta.json").write_text(json.dumps({"id": "aaa111", "cwd": str(self.repo), "started": time.time(), "pid": proc.pid}))
        # A busy runner can wake up late on every poll. The overall grace period must stay bounded.
        sleep = time.sleep
        with mock.patch.object(bridge.time, "sleep", side_effect=lambda seconds: sleep(seconds + 0.08)):
            self.assertIn("Cancelled", self.run_cli(bridge.cancel, ["aaa111"])[1])
        self.assertEqual(proc.wait(timeout=2), -signal.SIGKILL)
        self.assertFalse(late.exists())
        (box / "exit").unlink()
        (box / "meta.json").write_text(json.dumps({"id": "aaa111", "cwd": str(self.repo), "started": time.time() - 61}))
        self.assertEqual(bridge._outcome(box), "stopped")  # interrupted before Codex started

    def test_cli(self):
        with mock.patch("builtins.print") as printed:
            bridge.main(["x", "delegate", "--worktree", "--cwd", str(self.repo), "add it"])
            task = self.started(str(printed.call_args_list))
            bridge.main(["x", "worktrees"])
            self.assertIn(f"task {task}", str(printed.call_args_list[-1]))
            self.run_cli(bridge.wait, [task], timeout=30)
            bridge.main(["x", "apply", task])
            bridge.main(["x", "worktrees"])
            self.assertEqual(printed.call_args_list[-1][0][0], "No open worktrees.")
        self.assertTrue((self.repo / "made.txt").exists())


class TunnelProbe(unittest.TestCase):
    def test_the_tunnel_clients_own_hello_is_not_chatgpt(self):
        # Seen live: tunnel-client 0.0.23 sends these at every start, so doctor said ChatGPT was there without a plugin.
        me = {"name": "tunnel-client", "version": "0.0.23+72a7169"}
        probes = [("server/discover", {"_meta": {"io.modelcontextprotocol/clientInfo": me}}), ("initialize", {"clientInfo": me})]
        for method, params in probes:
            relay = mock.Mock()
            self.assertIn("result", bridge.mcp(relay, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            relay.mark.assert_not_called()
        for method, params in (("initialize", {"clientInfo": {"name": "openai-mcp"}}), ("initialize", {"clientInfo": 5}),
                               ("server/discover", {"_meta": []}), ("tools/list", {})):
            relay = mock.Mock()
            bridge.mcp(relay, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
            relay.mark.assert_called_once_with("chatgpt_seen")


class SeveralDots(unittest.TestCase):
    """setup --add: each Dot has its own bridge, and none of them changes or reads another one's."""

    def setUp(self):
        self.user = Path(tempfile.mkdtemp(dir=ROOT)).resolve()
        self.first, self.codex = self.user / ".codex-dot-bridge", self.user / ".codex"
        self.first.mkdir()
        self.codex.mkdir()
        (self.first / "config.json").write_text(json.dumps({"name": "Pookie", "port": 47321, "dot_token": "one"}))
        self.env = {k: v for k, v in os.environ.items() if k not in ("CODEX_DOT_BRIDGE_HOME", "XDG_CONFIG_HOME")}
        self.env.update(USERPROFILE=str(self.user), HOME=str(self.user), CODEX_HOME=str(self.codex))

    def run_in(self, home, code):
        """Run code against the bridge module as the bridge in that home would load it."""
        out = subprocess.run([sys.executable, "-c", "import json, sys, os; import codex_dot_bridge as b\n" + code],
                             env={**self.env, "CODEX_DOT_BRIDGE_HOME": str(home)}, cwd=Path(bridge.__file__).parent,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.strip()

    def add(self, name):
        with mock.patch.dict(os.environ, {"HOME": str(self.user), "USERPROFILE": str(self.user)}), mock.patch.object(bridge, "HOME", self.first):
            return bridge.add_home(name)

    def test_each_dot_has_its_own_service_port_and_config_block(self):
        second = self.add("Pookie 2")
        self.assertEqual(second, self.user / ".codex-dot-bridge-pookie-2")
        names = "print(json.dumps([b.LAUNCH_LABEL, b.PLIST.name, b.UNIT.name, b.worktrees().name]))"
        self.assertEqual(json.loads(self.run_in(self.first, names)), [
            "local.codex-dot-bridge", "local.codex-dot-bridge.plist", "codex-dot-bridge.service", ".codex-dot-bridge-worktrees"])
        self.assertEqual(json.loads(self.run_in(second, names)), [
            "local.codex-dot-bridge-pookie-2", "local.codex-dot-bridge-pookie-2.plist", "codex-dot-bridge-pookie-2.service",
            ".codex-dot-bridge-worktrees"])  # one place for all Dots, so any of them can go on with the work
        config = self.codex / "config.toml"
        config.write_text('model = "gpt-6.3-astra"\n')
        write = "c = b.load_config(); b.write_codex_config(c); b.write_codex_config(c); print(c['port'])"
        self.assertEqual(self.run_in(self.first, write).splitlines()[-1], "47321")
        second.mkdir()
        (second / "config.json").write_text(json.dumps({"name": "Pookie 2"}))
        port = int(self.run_in(second, write).splitlines()[-1])
        self.assertGreater(port, 47321)
        self.assertEqual(json.loads((second / "config.json").read_text())["port"], port)  # stays the same from now on
        text = config.read_text()
        self.assertEqual([text.count(f"[model_providers.{p}]") for p in ("pookie", "pookie-2")], [1, 1])
        self.assertIn(f"127.0.0.1:{port}/v1", text)
        self.run_in(self.first, write)  # an update of the first one keeps the second one's block
        self.run_in(second, "b.write_codex_config(b.load_config(), remove=True)")
        text = config.read_text()
        self.assertEqual([text.count(f"[model_providers.{p}]") for p in ("pookie", "pookie-2")], [1, 0])
        self.assertIn('model = "gpt-6.3-astra"', text)

    def test_ports_of_stopped_and_running_bridges_are_skipped(self):
        other = self.user / ".codex-dot-bridge-nova"
        other.mkdir()
        (other / "config.json").write_text(json.dumps({"name": "Nova", "port": bridge.DEFAULT_PORT + 1}))
        with contextlib.closing(socket.socket()) as busy, mock.patch.dict(os.environ, {"HOME": str(self.user), "USERPROFILE": str(self.user)}):
            try:
                busy.bind(("127.0.0.1", bridge.DEFAULT_PORT + 2))
                busy.listen()
            except OSError:
                pass  # in use already, which is the same case
            self.assertGreater(bridge.free_port(), bridge.DEFAULT_PORT + 2)

    def test_names_that_clash_are_refused(self):
        for name, why in (("pookie", "already set up"), ("My worktrees", "worktrees"), ("OpenAI", "reserved"), ("", "1-40")):
            with self.subTest(name), self.assertRaisesRegex(SystemExit, why):
                self.add(name)
        (self.user / ".codex-dot-bridge-pookie-2").mkdir()
        (self.user / ".codex-dot-bridge-pookie-2/config.json").write_text(json.dumps({"name": "Pookie 2"}))
        self.assertEqual(self.add("pookie 2").name, ".codex-dot-bridge-pookie-2")  # again: repair or update
        (self.first / "config.json").unlink()
        with self.assertRaisesRegex(SystemExit, "first Dot"):
            self.add("Pookie 3")

    def test_add_starts_setup_again_in_the_new_home(self):
        # Stop before installation. Exercise the actual child process and its argument handling.
        script = self.user / "folder with spaces" / "codex_dot_bridge.py"
        script.parent.mkdir()
        shutil.copyfile(bridge.__file__, script)
        env = dict(self.env, CODEX_HOME=str(self.user / "missing"), PYTHONUTF8="1")
        result = subprocess.run([sys.executable, script, "setup", "--name", "Pookie 2", "--add"],
                                env=env, capture_output=True, encoding="utf-8", timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Open Codex once", result.stdout)
        config = self.user / ".codex-dot-bridge-pookie-2/config.json"
        self.assertEqual(json.loads(config.read_text())["name"], "Pookie 2")
        self.assertEqual(json.loads((self.first / "config.json").read_text())["name"], "Pookie")
        with self.assertRaisesRegex(SystemExit, "name"):
            bridge.main(["x", "setup", "--add"])

    def test_project_boundary(self):
        self.assertTrue(bridge.inside(self.first, self.first))
        self.assertTrue(bridge.inside(self.first / "config.json", self.first))
        self.assertFalse(bridge.inside(self.user / ".codex-dot-bridge-two", self.first))
        if os.name == "nt":
            self.assertTrue(bridge.inside(str(self.first).upper() + "/config.json", self.first))

    def test_a_dot_cannot_read_another_dots_folder(self):
        second = self.user / ".codex-dot-bridge-pookie-2"
        for folder in (second, self.user / ".codex-dot-bridge-worktrees/app-1/1", self.user / "app"):
            folder.mkdir(parents=True)
        (second / "config.json").write_text(json.dumps({"name": "Pookie 2"}))
        look = (f"u = {str(self.user)!r}\nprint([b.is_secret(u + p) for p in ('/.codex-dot-bridge/config.json', "
                "'/.codex-dot-bridge-pookie-2/secrets/tunnel-key', '/.codex-dot-bridge-pookie-2/files/a.png', "
                "'/.codex-dot-bridge-worktrees/app-1/1/a.py', '/app/a.py', '')])")
        self.assertEqual(self.run_in(self.first, look), "[True, True, True, False, False, False]")
        self.assertEqual(self.run_in(second, look), "[True, True, False, False, False, False]")


class Setup(unittest.TestCase):
    """The one-command setup, doctor and uninstall, with launchd, the browser and the clipboard faked."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=ROOT))
        self.saved = (bridge.HOME, bridge.CODEX_CONFIG, bridge.PLIST, bridge.TUNNEL_SUMS)
        bridge.HOME, bridge.CODEX_CONFIG = self.dir / "home", self.dir / "codex/config.toml"
        bridge.PLIST = self.dir / "LaunchAgents/local.codex-dot-bridge.plist"
        bridge.CODEX_CONFIG.parent.mkdir(parents=True)
        bridge.CODEX_CONFIG.write_text('model = "gpt-6.3-astra"\n')
        self.opened, self.launch = [], []
        real_run = subprocess.run

        def run(cmd, *a, **k):  # the browser and the clipboard stay untouched
            if cmd[0] == "xattr" and not shutil.which("xattr"):
                return subprocess.CompletedProcess(cmd, 0)
            if cmd[0] in ("open", "pbcopy"):
                self.opened.append(cmd[0] if cmd[0] == "pbcopy" else cmd[1])
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return real_run(cmd, *a, **k)
        self.patches = [mock.patch.object(bridge.sys, "platform", "darwin"),
                        mock.patch.object(bridge.subprocess, "run", side_effect=run),
                        mock.patch.object(bridge, "launchctl", side_effect=lambda *a: self.launch.append(a) or
                                          subprocess.CompletedProcess(a, 0, "", ""))]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        bridge.HOME, bridge.CODEX_CONFIG, bridge.PLIST, bridge.TUNNEL_SUMS = self.saved
        bridge.apply_names({})

    def test_linux_setup_service_restart_and_remove(self):
        unit = self.dir / "systemd/user/codex-dot-bridge.service"
        original = bridge.CODEX_CONFIG.read_text()
        with mock.patch.object(bridge.sys, "platform", "linux"), mock.patch.object(bridge, "UNIT", unit), \
                mock.patch.object(bridge, "systemctl") as service, mock.patch.object(bridge, "relay_up", return_value=True), \
                mock.patch.object(bridge, "install_tunnel_client", return_value=False), mock.patch("builtins.print"):
            with mock.patch.object(sys.stdin, "isatty", return_value=False), self.assertRaisesRegex(SystemExit, "--tunnel-id"):
                bridge.setup("Bean")
            cfg = bridge.load_config()
            self.assertIn(bridge.provider_block(cfg), bridge.CODEX_CONFIG.read_text())
            self.assertIn(str(bridge.HOME / "codex_dot_bridge.py"), unit.read_text())
            self.assertTrue(bridge.checks(cfg)[0][0][0])
            self.assertIn("journalctl --user", bridge.service_log())
            self.assertNotIn(cfg["codex_token"], unit.read_text())
            self.assertIn(mock.call("enable", unit.name), service.call_args_list)
            self.assertEqual(service.call_args, mock.call("restart", unit.name))
            service.reset_mock()
            bridge.save_tunnel("tunnel_" + "b" * 32, "sk-" + "x" * 40)
            service.assert_called_once_with("restart", unit.name)
            bridge.uninstall()
            self.assertIn(mock.call("disable", "--now", unit.name), service.call_args_list)
            self.assertFalse(unit.exists())
            self.assertEqual(bridge.CODEX_CONFIG.read_text().strip(), original.strip())
            self.assertEqual(self.launch, [])

    def test_linux_preflight_does_not_install_without_user_service(self):
        with mock.patch.object(bridge.sys, "platform", "linux"), \
                mock.patch.object(bridge.subprocess, "run", side_effect=FileNotFoundError), \
                self.assertRaisesRegex(SystemExit, "systemd"):
            bridge.setup("Bean")
        self.assertFalse(bridge.HOME.exists())

    def test_linux_setup_prints_the_headless_steps(self):
        key = self.dir / "key"
        key.write_text("sk-" + "x" * 40)
        unit = self.dir / "codex-dot-bridge.service"
        with mock.patch.object(bridge.sys, "platform", "linux"), mock.patch.object(bridge, "UNIT", unit), \
                mock.patch.object(bridge, "systemctl"), mock.patch.object(sys.stdin, "isatty", return_value=False), \
                mock.patch.object(bridge, "install_tunnel_client"), mock.patch.object(bridge, "relay_up", return_value=True), \
                mock.patch.object(bridge, "tunnel_ready", return_value=True), mock.patch("builtins.print") as out:
            self.assertEqual(bridge.setup("Bean", "tunnel_" + "b" * 32, str(key)), 1)
        said = "\n".join(str(c.args[0]) for c in out.call_args_list if c.args)
        self.assertIn("Bean Bridge", said)
        self.assertIn("Subscribe to the bean.task.queued", said)
        self.assertIn("""codex -m bean-dot -c 'model_provider="bean"'""", said)
        self.assertNotIn(key.read_text(), said)
        self.assertFalse(self.opened)

    def test_systemctl_failure_reports_the_failed_command(self):
        failure = subprocess.CompletedProcess([], 1, "", "Failed to connect to bus")
        with mock.patch.object(subprocess, "run", return_value=failure), \
                self.assertRaisesRegex(SystemExit, "systemctl --user restart .*Failed to connect to bus"):
            bridge.systemctl("restart", bridge.UNIT.name)

    def test_linux_downloads_the_matching_runtime(self):
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("tunnel-client-runtime", b"test")
        data = buf.getvalue()
        for arch, expected in (("x86_64", "amd64"), ("aarch64", "arm64")):
            with mock.patch.object(bridge.sys, "platform", "linux"), mock.patch.object(os, "uname") as uname, \
                    mock.patch.dict(bridge.LINUX_SUMS, {arch: hashlib.sha256(data).hexdigest()}):
                uname.return_value.machine = arch
                download = mock.Mock(return_value=data)
                self.assertTrue(bridge.install_tunnel_client(download))
                self.assertTrue(download.call_args.args[0].endswith(f"-linux-{expected}.zip"))
                (bridge.HOME / "bin/tunnel-client").unlink()
        with mock.patch.object(bridge.sys, "platform", "linux"), mock.patch.object(os, "uname") as uname:
            uname.return_value.machine = "unsupported"
            with self.assertRaisesRegex(SystemExit, "unsupported"):
                bridge.install_tunnel_client(download)
            download.assert_called_once()

    def test_linux_preflight_and_windows_connect(self):
        with mock.patch.object(bridge.sys, "platform", "win32"), mock.patch.object(bridge, "windows_task") as task:
            key = self.dir / "key"
            key.write_text("sk-" + "x" * 40)
            with mock.patch("builtins.print"):
                bridge.main(["bridge.py", "connect", "tunnel_" + "t" * 32, str(key)])
            task.assert_called_once_with()
            self.assertEqual((bridge.HOME / "secrets/tunnel-key").read_text(), key.read_text())
            self.assertFalse(self.launch)

    def test_linux_cli_preflight(self):
        with mock.patch.object(bridge.sys, "platform", "linux"), mock.patch.object(bridge, "systemctl"), \
                mock.patch.object(shutil, "which", return_value=None), self.assertRaisesRegex(SystemExit, "Codex CLI"):
            bridge.setup("Bean")
        self.assertFalse(bridge.HOME.exists())

    def test_restart_waits_for_launchd_to_let_go(self):
        # Seen live: bootstrap right after bootout fails with error 5 until launchd has removed the old bridge.
        answers = iter([5, 5, 0])
        fails = lambda *a: subprocess.CompletedProcess(a, next(answers) if a[0] == "bootstrap" else 0, "",
                                                       "Bootstrap failed: 5: Input/output error")
        with mock.patch.object(bridge, "launchctl", side_effect=fails), mock.patch.object(bridge, "relay_up", return_value=True):
            bridge.install()
        self.assertEqual(next(answers, "used"), "used")
        with mock.patch.object(bridge, "launchctl", side_effect=lambda *a: subprocess.CompletedProcess(a, 5, "", "Bootstrap failed: 5")), \
                mock.patch.object(bridge.time, "sleep"), self.assertRaises(SystemExit) as stop:
            bridge.install()
        self.assertIn("Bootstrap failed: 5", str(stop.exception))

    def test_names_follow_the_dot_name(self):
        bridge.apply_names({"name": "My Dot!"})
        self.assertEqual((bridge.PROVIDER, bridge.EVENT, bridge.MODEL_SLUG, bridge.DISPLAY_NAME, bridge.CODEX_HEADER,
                          bridge.DOT_HEADER), ("my-dot", "my-dot.task.queued", "my-dot-dot", "My Dot! (ChatGPT Dot)",
                                               "X-My-Dot-Token", "X-My-Dot-Dot-Token"))
        bridge.apply_names({"name": "Pookie", "display_name": "GPT 6.2 ASTRA (POOKIE)", "model_slug": "gpt-6.2-astra-pookie"})
        self.assertEqual((bridge.EVENT, bridge.CODEX_HEADER, bridge.DOT_HEADER, bridge.DISPLAY_NAME),
                         ("pookie.task.queued", "X-Pookie-Token", "X-Pookie-Dot-Token", "GPT 6.2 ASTRA (POOKIE)"))
        self.assertIn("GPT 6.2 ASTRA (POOKIE)", bridge.dot_instructions())
        self.assertIn("pookie.task.queued", bridge.dot_instructions())
        bridge.apply_names({"name": "  !!  "})
        self.assertEqual(bridge.PROVIDER, "dot")

    def test_tunnel_client_is_verified_before_use(self):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("tunnel-client-runtime", f"#!/bin/sh\necho '{bridge.TUNNEL_CLIENT} git sha: x'\n")  # the real layout
            z.writestr("LICENSE", "license")
        good = buf.getvalue()
        arch = os.uname().machine
        bridge.TUNNEL_SUMS = {arch: hashlib.sha256(good).hexdigest()}
        urls = []
        with self.assertRaises(SystemExit):
            bridge.install_tunnel_client(lambda url: urls.append(url) or good + b"tampered")
        self.assertFalse((bridge.HOME / "bin/tunnel-client").exists())
        self.assertTrue(bridge.install_tunnel_client(lambda url: urls.append(url) or good))
        self.assertTrue(urls[0].startswith("https://github.com/openai/tunnel-client/releases/download/v"))
        self.assertEqual((bridge.HOME / "bin/tunnel-client").stat().st_mode & 0o777, 0o755)
        self.assertFalse(bridge.install_tunnel_client(lambda url: self.fail("downloaded again")))  # right version: kept

    def test_codex_discovers_dot_prompt_triggers(self):
        for name in ("Bean", 'Dev: "QA"'):
            bridge.apply_names({"name": name})
            self.assertTrue(bridge.write_skill())
        app = AppServer(bridge.CODEX_CONFIG.parent)
        try:
            result = app.request("skills/list", {"cwds": [str(self.dir)], "forceReload": True})
            skills = {s["name"]: s["description"] for s in result["data"][0]["skills"] if s["enabled"]}
            for slug, name in (("bean", "Bean"), ("dev-qa", 'Dev: "QA"')):
                description = skills[slug + "-subagent"]
                for phrase in (f"ask {name}", f"use {name} subagents", "use my Dot", f"${slug}-subagent"):
                    self.assertIn(phrase, description)
                self.assertIn("generic subagent requests", description)
        finally:
            app.close()
            app.p.stdin.close()
            app.p.stdout.close()

    def test_setup_adds_a_subagent_skill_that_uninstall_removes(self):
        # Any Codex model (GPT 6.3 Astra on the user's OpenAI plan) can hand a task to the Dot with $bean-subagent.
        bridge.apply_names({"name": "Bean"})
        skill = bridge.CODEX_CONFIG.parent / "skills/bean-subagent/SKILL.md"
        with mock.patch.object(bridge, "codex_bin", return_value="/x/Codex App/codex"):
            self.assertTrue(bridge.write_skill())
        text = skill.read_text()
        self.assertTrue(text.startswith("---\nname: bean-subagent\ndescription: "))
        self.assertIn(bridge.cli("delegate") + ' --cwd "<project folder>" <<\'END_OF_TASK\'', text)
        self.assertIn(bridge.cli("wait") + " <task ID> <task ID>", text)
        self.assertIn(bridge.cli("cancel"), text)
        self.assertIn("Don't\nwrite the code yourself.", text)
        self.assertIn(bridge.SKILL_MARK, text)
        self.assertIn("outside the Codex sandbox", text)
        with mock.patch.object(bridge, "codex_bin", return_value="/x/Codex App/codex"):
            self.assertTrue(bridge.write_skill())  # setup again: same file
        self.assertEqual(skill.read_text(), text)
        self.assertTrue(bridge.write_skill(remove=True))
        self.assertFalse(skill.parent.exists())
        # Never touch a skill of the same name that this tool didn't write.
        skill.parent.mkdir(parents=True)
        skill.write_text("---\nname: bean-subagent\ndescription: mine\n---\n")
        with mock.patch.object(bridge, "codex_bin", return_value="/x/codex"):
            self.assertFalse(bridge.write_skill())
            self.assertFalse(bridge.write_skill(remove=True))
        self.assertEqual(skill.read_text(), "---\nname: bean-subagent\ndescription: mine\n---\n")
        skill.unlink()
        skill.parent.rmdir()
        # No Codex binary found: no skill (the command in it would not run).
        with mock.patch.object(bridge, "codex_bin", return_value=None):
            self.assertFalse(bridge.write_skill())
        self.assertFalse(skill.exists())

    def test_uninstall_keeps_bridge_until_codex_switches_back(self):
        cfg = bridge.load_config()
        bridge.PLIST.parent.mkdir()
        bridge.PLIST.write_text("installed")
        for selection in ('model_provider = "dot" # current', "model = 'dot-dot'",
                          "[profiles.work]\nmodel_provider='dot'"):
            text = selection + "\n" + bridge.provider_block(cfg)
            bridge.CODEX_CONFIG.write_text(text)
            with self.assertRaisesRegex(SystemExit, "switch"):
                bridge.uninstall()
            self.assertEqual(bridge.CODEX_CONFIG.read_text(), text)
            self.assertTrue(bridge.PLIST.exists())
            self.assertEqual(self.launch, [])
        normal = 'model_provider = "openai"\nmodel = "gpt-6.3-astra"\n'
        bridge.CODEX_CONFIG.write_text(normal + bridge.provider_block(cfg))
        bridge.uninstall()
        self.assertEqual(bridge.CODEX_CONFIG.read_text(), normal)
        self.assertFalse(bridge.PLIST.exists())

    def test_dot_names_that_would_break_codex_are_handled(self):
        # Seen in review: an emoji became \\ud83d escapes that Codex can't load, and "OpenAI" is a reserved provider.
        bridge.apply_names({"name": "Nova 🐶"})
        block = bridge.provider_block({"port": 1, "codex_token": "t"})
        self.assertIn('name = "Nova 🐶"', block)
        try:
            import tomllib
            self.assertEqual(tomllib.loads(block)["model_providers"]["nova"]["name"], "Nova 🐶")
        except ImportError:  # Python 3.9/3.10 have no TOML parser
            pass
        for reserved in ("OpenAI", "ollama", "LM Studio", "LMStudio"):
            self.assertIn("reserved", bridge.name_problem(reserved), reserved)
        self.assertIsNone(bridge.name_problem("Nova 🐶"))
        self.assertIn("letter or digit", bridge.name_problem("!!!"))
        self.assertIn("letter or digit", bridge.name_problem("Nova\x7f"))  # TOML can't hold control characters
        with mock.patch("builtins.print"), self.assertRaises(SystemExit) as refused:
            bridge.setup("OpenAI", "tunnel_" + "t" * 32, str(self.dir / "nokey"))
        self.assertIn("reserved", str(refused.exception))

    def test_renaming_the_dot_keeps_codex_working(self):
        # Seen in review: renaming while the old provider was selected left Codex with an unknown provider.
        (bridge.HOME).mkdir(parents=True)
        (bridge.HOME / "config.json").write_text(json.dumps({"name": "Bean"}))
        bridge.apply_names({"name": "Bean"})
        cfg = bridge.load_config()
        bridge.write_codex_config(cfg)
        with mock.patch.object(bridge, "codex_bin", return_value="/x/codex"):
            bridge.write_skill()
        old_skill = bridge.CODEX_CONFIG.parent / "skills/bean-subagent/SKILL.md"
        bridge.CODEX_CONFIG.write_text('model_provider = "bean"\n' + bridge.CODEX_CONFIG.read_text())
        with mock.patch("builtins.print"), self.assertRaises(SystemExit) as refused:
            bridge.setup("Nova", "tunnel_" + "t" * 32, str(self.dir / "nokey"))
        self.assertIn("switch", str(refused.exception))
        self.assertEqual(json.loads((bridge.HOME / "config.json").read_text())["name"], "Bean")  # nothing changed
        bridge.CODEX_CONFIG.write_text(bridge.CODEX_CONFIG.read_text().replace('model_provider = "bean"\n', ""))
        relay = bridge.Relay(bridge.load_config())
        relay.db.execute("INSERT INTO subs (id, url, secret, expires, lane) VALUES ('s1','u','x',?,1)", (time.time() + 9e5,))
        relay.db.close()
        key = self.dir / "key.txt"
        key.write_text("sk-proj-" + "k" * 40)
        with mock.patch.object(bridge, "install_tunnel_client", return_value=True), \
                mock.patch.object(bridge, "relay_up", return_value=True), \
                mock.patch.object(bridge, "tunnel_ready", return_value=True), \
                mock.patch.object(bridge, "codex_bin", return_value="/x/codex"), mock.patch("builtins.print"):
            bridge.setup("Nova", "tunnel_" + "t" * 32, str(key))
        self.assertFalse(old_skill.exists())  # the old name's skill is gone
        with contextlib.closing(sqlite3.connect(bridge.HOME / "state.sqlite")) as db, db:  # bean.task.queued subscriptions don't get nova events
            self.assertEqual(db.execute("SELECT count(*) FROM subs").fetchone()[0], 0)
        self.assertTrue((bridge.CODEX_CONFIG.parent / "skills/nova-subagent/SKILL.md").exists())
        self.assertIn("[model_providers.nova]", bridge.CODEX_CONFIG.read_text())
        self.assertNotIn("[model_providers.bean]", bridge.CODEX_CONFIG.read_text())

    def test_doctor_says_when_it_runs_inside_the_codex_sandbox(self):
        # Seen in review: the setup agent ran doctor in the sandbox (no network) and saw ✗ on a healthy install.
        bridge.HOME.mkdir(parents=True)
        (bridge.HOME / "config.json").write_text(json.dumps({"name": "Bean", "port": 9}))  # never the live bridge
        with mock.patch.dict(os.environ, {"CODEX_SANDBOX": "seatbelt"}), mock.patch("builtins.print") as printed:
            self.assertEqual(bridge.doctor(), 1)
        said = "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0])
        self.assertIn("inside the Codex sandbox", said)
        with mock.patch.dict(os.environ, {"CODEX_SANDBOX": "seatbelt"}), mock.patch("builtins.print") as printed:
            bridge.status()
        self.assertTrue(json.loads(printed.call_args[0][0])["inside_codex_sandbox"])

    def test_scripted_setup_never_waits_for_typing(self):
        # Seen in review: a scripted rerun with the tunnel down crashed with EOFError at the Tunnel ID question.
        bridge.HOME.mkdir(parents=True)
        (bridge.HOME / "config.json").write_text(json.dumps({"name": "Bean", "tunnel_id": "tunnel_" + "t" * 32}))
        (bridge.HOME / "secrets").mkdir()
        (bridge.HOME / "secrets/tunnel-key").write_text("sk-proj-" + "k" * 40)
        with mock.patch.object(bridge, "install_tunnel_client", return_value=False), \
                mock.patch.object(bridge, "relay_up", return_value=True), \
                mock.patch.object(bridge, "tunnel_ready", return_value=False), \
                mock.patch.object(bridge, "wait_until", return_value=False), \
                mock.patch.object(bridge.sys.stdin, "isatty", return_value=False), mock.patch("builtins.print"), \
                self.assertRaises(SystemExit) as stopped:
            bridge.setup()
        self.assertIn("--tunnel-id", str(stopped.exception))
        # connect with the key itself instead of a key file: the key is never echoed back
        with self.assertRaises(SystemExit) as bad:
            bridge.connect("tunnel_" + "t" * 32, "sk-proj-" + "s" * 40)
        self.assertNotIn("sk-proj-", str(bad.exception))
        self.assertIn("key file", str(bad.exception))
        with mock.patch.object(bridge, "install_tunnel_client", return_value=False), \
                mock.patch.object(bridge, "relay_up", return_value=True), \
                mock.patch.object(bridge, "tunnel_ready", return_value=False), \
                mock.patch("builtins.print"), self.assertRaises(SystemExit) as bad:
            bridge.setup("Bean", "tunnel_" + "u" * 32, "sk-proj-" + "s" * 40)
        self.assertNotIn("sk-proj-", str(bad.exception))
        self.assertIn("key file", str(bad.exception))

    def test_scripted_setup_then_doctor_then_uninstall(self):
        key = self.dir / "key.txt"
        key.write_text("sk-proj-" + "k" * 40 + "\n")
        with mock.patch.object(bridge, "install_tunnel_client", return_value=True), \
                mock.patch.object(bridge, "relay_up", return_value=True), \
                mock.patch.object(bridge, "tunnel_ready", return_value=True), \
                mock.patch("builtins.print") as printed:
            code = bridge.setup("Bean", "tunnel_" + "t" * 32, str(key))
        said = "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0])
        self.assertEqual(code, 1)  # ChatGPT hasn't connected and Bean hasn't subscribed yet
        cfg = json.loads((bridge.HOME / "config.json").read_text())
        self.assertEqual((cfg["name"], cfg["tunnel_id"]), ("Bean", "tunnel_" + "t" * 32))
        self.assertEqual((bridge.HOME / "secrets/tunnel-key").read_text(), "sk-proj-" + "k" * 40)
        self.assertEqual((bridge.HOME / "secrets/tunnel-key").stat().st_mode & 0o777, 0o600)
        self.assertNotIn("sk-proj-", said)  # the key is never printed
        self.assertEqual((bridge.HOME / "codex_dot_bridge.py").read_bytes(), Path(bridge.__file__).read_bytes())
        plist = plistlib.loads(bridge.PLIST.read_bytes())
        self.assertEqual(plist["ProgramArguments"][1:], [str(bridge.HOME / "codex_dot_bridge.py"), "serve"])
        self.assertEqual(plist["EnvironmentVariables"]["CODEX_DOT_BRIDGE_HOME"], str(bridge.HOME))
        self.assertIn("[model_providers.bean]", bridge.CODEX_CONFIG.read_text())
        self.assertTrue((bridge.CODEX_CONFIG.parent / "skills/bean-subagent/SKILL.md").exists())
        self.assertIn("✓ Codex skill $bean-subagent", said)
        self.assertIn(("bootstrap", f"gui/{os.getuid()}", str(bridge.PLIST)), self.launch)
        self.assertIn("Subscribe to the bean.task.queued event from the Bean Bridge plugin 6 times, once with each "
                      "lane: 1, 2, 3, 4, 5, 6 (lane is its only argument)", said)
        self.assertIn("pbcopy", self.opened)  # the subscribe message went to the clipboard
        self.assertIn("save this as a standing rule: after you call finish_task or ask_user for a bean.task.queued job, "
                      "don't end the run. Call wait_next with that job_id", said)
        self.assertIn("✗ ChatGPT reached the bridge", said)
        self.assertIn("✗ Bean subscribed", said)
        # The installed copy finds its own home without CODEX_DOT_BRIDGE_HOME (it lives next to its config.json).
        env = {k: v for k, v in os.environ.items() if k != "CODEX_DOT_BRIDGE_HOME"}
        out = subprocess.run([sys.executable, str(bridge.HOME / "codex_dot_bridge.py"), "status"], capture_output=True,
                             text=True, env=env, timeout=30)
        self.assertEqual(json.loads(out.stdout)["name"], "Bean")

        # One subscription for every lane works, but its tasks run one at a time: doctor asks for the missing lanes.
        relay = bridge.Relay(json.loads((bridge.HOME / "config.json").read_text()))
        self.addCleanup(relay.db.close)
        relay.mark("chatgpt_seen")
        relay.db.execute("INSERT INTO subs (id, url, secret, expires, lane) VALUES ('s','u','x',?,NULL)", (time.time() + 86400 * 20,))
        relay.db.execute("INSERT INTO subs (id, url, secret, expires, lane) VALUES ('s1','u','x',?,1)", (time.time() + 86400 * 20,))
        with mock.patch.object(bridge, "relay_up", return_value=True), mock.patch.object(bridge, "tunnel_ready", return_value=True), \
                mock.patch("builtins.print") as printed:
            (bridge.HOME / "bin").mkdir(exist_ok=True)
            (bridge.HOME / "bin/tunnel-client").write_text("x")
            self.assertEqual(bridge.doctor(), 1)
        said = "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0])
        self.assertIn("✗ No subscription of its own for lanes 2, 3, 4, 5, 6", said)
        self.assertIn("5 times, once with each lane: 2, 3, 4, 5, 6", said)

        # Once every lane has its own, doctor is all green; a second setup changes nothing.
        for lane in range(2, 7):
            relay.db.execute("INSERT INTO subs (id, url, secret, expires, lane) VALUES (?,'u','x',?,?)",
                             (f"s{lane}", time.time() + 86400 * 20, lane))
        with mock.patch.object(bridge, "relay_up", return_value=True), \
                mock.patch.object(bridge, "tunnel_ready", return_value=True), \
                mock.patch.object(bridge, "install_tunnel_client", return_value=False), \
                mock.patch("builtins.print") as printed:
            (bridge.HOME / "bin").mkdir(exist_ok=True)
            (bridge.HOME / "bin/tunnel-client").write_text("x")
            self.assertEqual(bridge.doctor(), 0)
            before = bridge.CODEX_CONFIG.read_text()
            self.assertEqual(bridge.setup(), 0)
        said = "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0])
        self.assertIn("All good. Bean is connected.", said)
        self.assertIn("Optional: to use Bean as your main model", said)
        self.assertNotIn("Last step", said)
        self.assertIn("✓ Connected (tunnel_", said)
        self.assertIn("✓ Already subscribed", said)
        self.assertEqual(bridge.CODEX_CONFIG.read_text().count("[model_providers.bean]"), before.count("[model_providers.bean]"))

        # A subscription about to expire is flagged.
        relay.db.execute("UPDATE subs SET expires=? WHERE lane IN (2, 5)", (time.time() + 3600,))
        with mock.patch.object(bridge, "relay_up", return_value=True), mock.patch.object(bridge, "tunnel_ready", return_value=True), \
                mock.patch("builtins.print") as printed:
            self.assertEqual(bridge.doctor(), 1)
        said = "\n".join(str(c[0][0]) for c in printed.call_args_list if c[0])
        self.assertIn("expires in under 3 days", said)
        self.assertIn("2 times, once with each lane: 2, 5", said)

        with mock.patch("builtins.print"):
            bridge.uninstall()
        self.assertFalse(bridge.PLIST.exists())
        self.assertNotIn("model_providers.bean", bridge.CODEX_CONFIG.read_text())
        self.assertFalse((bridge.CODEX_CONFIG.parent / "skills/bean-subagent").exists())
        self.assertTrue((bridge.HOME / "config.json").exists())  # your data stays until you delete it

    def test_setup_refuses_bad_input_and_odd_systems(self):
        key = self.dir / "key.txt"
        key.write_text("not-a-key")
        with mock.patch.object(bridge, "install_tunnel_client", return_value=False), \
                mock.patch.object(bridge, "relay_up", return_value=True), mock.patch("builtins.print"):
            with self.assertRaises(SystemExit):
                bridge.setup("Bean", "tunnel_" + "t" * 32, str(key))
            with self.assertRaises(SystemExit):
                bridge.setup("Bean", "nope", str(key))
        self.assertFalse((bridge.HOME / "secrets/tunnel-key").exists())
        with mock.patch.object(bridge.sys, "platform", "freebsd"), self.assertRaises(SystemExit):
            bridge.setup("Bean")
        bridge.CODEX_CONFIG.write_text("[model_providers.bean]\nname = 'mine'\n")
        bridge.apply_names({"name": "Bean"})
        with self.assertRaises(SystemExit):  # never overwrites a provider the user wrote
            bridge.write_codex_config(bridge.load_config())


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(ROOT, ignore_errors=True)
