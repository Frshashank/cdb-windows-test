"""Exercise a local bridge without sending credentials or requests to ChatGPT."""
import json
import math
import os
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import perf_counter

import test_codex_dot_bridge as tests


class Load(tests.RelayCase):
    def run_batch(self, width, rounds, native=False):
        print(f"START native={native} width={width} rounds={rounds}", flush=True)
        self.dot.subscribe(self.fake)
        roots = [tests.Lanes.project(self, f"project {i}") for i in range(width)]
        times = []
        started = perf_counter()
        for n in range(rounds):
            keys = {f"round{n}project{i}": root for i, root in enumerate(roots)}
            gate = threading.Barrier(width, timeout=15)

            def client(key):
                root = keys[key]
                gate.wait()
                start = perf_counter()
                if native:
                    result = subprocess.run([tests.CODEX, "exec", "--json", "--skip-git-repo-check",
                                             "-C", str(root), key], env=dict(os.environ, CODEX_HOME=str(self.codex_home)),
                                            capture_output=True, text=True, timeout=300)
                    if result.returncode or '"status":"failed"' in result.stdout:
                        flags = [w for w in ("failed_to_write_file", "approval", "sandbox", "timeout", "denied")
                                 if w in result.stderr.lower()]
                        print(f"CLIENT {key} exit={result.returncode} diagnostics={flags}", flush=True)
                    self.assertEqual(result.returncode, 0)
                    events = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
                    items = [e["item"] for e in events if e.get("type") == "item.completed"]
                    self.assertTrue({"command_execution", "file_change"} <= {i["type"] for i in items})
                    answers = [i["text"] for i in items if i["type"] == "agent_message"]
                else:
                    meta = {"request_kind": "turn", "agent_name": "/root", "thread_id": key, "turn_id": key}
                    context = f"<environment_context><cwd>{root}</cwd></environment_context>"
                    body = {"model": "x", "stream": True, "input": [
                        {"type": "message", "role": "user", "content": t} for t in (context, key)]}
                    status, stream = self.raw_responses({"x-codex-turn-metadata": json.dumps(meta)}, body)
                    self.assertEqual(status, 200)
                    events = [json.loads(line[5:]) for line in stream.splitlines() if line.startswith("data:") and line[5:].strip().startswith("{")]
                    answers = [e["text"] for e in events if e.get("type") == "response.output_text.done"]
                self.assertEqual(answers, ["done-" + key], [e.get("type") for e in events][-5:])
                return perf_counter() - start

            def respond(event):
                try:
                    return execute(event)
                except Exception as error:
                    job = event["data"]["job_id"]
                    print(f"FAIL job={job} {type(error).__name__}", flush=True)
                    self.dot.call("finish_task", job_id=job, answer="benchmark failed")
                    raise

            def execute(event):
                job = event["data"]["job_id"]

                def call(tool, **kw):
                    data, err, details = self.dot.call(tool, job_id=job, **kw)
                    self.assertFalse(err, details)
                    deadline = started + 270
                    while data.get("running") and perf_counter() < deadline:
                        if "call_id" in data:
                            data, err, details = self.dot.call("wait_call", job_id=job, call_id=data["call_id"])
                        else:
                            data, err, details = self.dot.call("command_output", job_id=job, session_id=data["session_id"])
                        self.assertFalse(err, details)
                    self.assertFalse(data.get("running") or data.get("error"), data)
                    return data

                task = call("get_task")
                key = task["prompt"]
                root = keys[key]
                self.assertEqual(Path(task["cwd"]).resolve(), root.resolve())
                if native:
                    print(f"WRITE {key} job={job}", flush=True)
                    call("write_file", path="result.txt", content=key + "\n")
                    print(f"READ {key}", flush=True)
                    ran = call("run_command", command="Get-Content result.txt" if os.name == "nt" else "cat result.txt")
                    self.assertEqual((ran.get("exit_code"), ran.get("output", "").strip()), (0, key), ran)
                    self.assertEqual((root / "result.txt").read_bytes(), (key + "\n").encode())
                call("finish_task", answer="done-" + key)
                return key

            with ThreadPoolExecutor(width) as clients, ThreadPoolExecutor(6) as workers:
                replies = [clients.submit(client, key) for key in keys]
                jobs = []
                for i in range(width):
                    event = self.fake.wait(n * width + i + 1, timeout=60)
                    jobs.append(workers.submit(respond, event))
                self.assertEqual({job.result() for job in jobs}, set(keys))
                times.extend(reply.result() for reply in replies)
            self.assertEqual(len(self.fake.events), (n + 1) * width)
            with self.relay.cond:
                self.assertEqual(self.relay.db.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('active','queued')").fetchone()[0], 0)
        elapsed = perf_counter() - started
        times.sort()
        print(f"BENCH native={native} width={width} count={len(times)} elapsed={elapsed:.3f}s rate={len(times)/elapsed:.2f}/s",
              *(f"p{p}={times[math.ceil(len(times)*p/100)-1]*1000:.1f}ms" for p in (50,95,100)), flush=True)

    def test_serial(self):
        self.run_batch(1, 30)

    def test_capacity(self):
        self.run_batch(6, 20)

    def test_overload(self):
        self.run_batch(24, 10)

    def test_native(self):
        self.run_batch(6, 1, native=True)
