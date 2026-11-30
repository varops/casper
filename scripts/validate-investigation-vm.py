#!/usr/bin/env python3
"""Disposable Linux VM checks. Usage: python3 validate-investigation-vm.py /path/to/casper.

Only a loopback mock provider is used. No real credentials or external requests.
Keeps isolated state and resource reports in the printed temporary directory.
"""
import http.server
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

assert sys.platform == "linux", "requires Linux"
root = Path(tempfile.mkdtemp(prefix="casper-investigation-"))
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o700)
requests = []
mode = "outage"


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        requests.append((self.path, body))
        if mode == "outage":
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if mode == "slow":
            time.sleep(10)
        has_result = any(m["role"] == "tool" for m in body["messages"])
        if has_result:
            diagnosis = {
                "summary": "Retained evidence read; current recovery remains unverified.",
                "facts": [{"statement": "Evidence was read.", "evidence": ["vm-read"]}],
                "hypotheses": [], "uncertainty": ["A probe alone does not prove recovery"],
                "recommendations": ["Review the evidence"],
            }
            delta = {"content": json.dumps(diagnosis)}
        else:
            delta = {"tool_calls": [{
                "index": 0, "id": "vm-read", "type": "function",
                "function": {"name": "probe_host" if mode == "live" else "snapshot", "arguments": "{}"},
            }]}
        payload = "data: " + json.dumps({
            "choices": [{"index": 0, "delta": delta,
                         "finish_reason": "stop" if has_result else "tool_calls"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 100},
        }) + "\n\ndata: [DONE]\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(payload.encode())))
        self.end_headers()
        try:
            self.wfile.write(payload.encode())
        except (BrokenPipeError, ConnectionResetError):
            pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
base = f"http://127.0.0.1:{server.server_port}/v1"
config = root / "config.yaml"
state = root / "state"


def configure(memory=100, interval="1s", ai=True, operational=False):
    text = (
        f"monitoring:\n  interval: {interval}\n  thresholds:\n"
        f"    cpu: 100\n    memory: {memory}\n    disk: 100\n    inodes: 100\n"
        "journal:\n  enabled: false\n"
    )
    if not operational:
        text += "services:\n  enabled: false\nnetwork:\n  enabled: false\n"
    if ai:
        text += (
            "ai:\n  provider: openai-compatible\n  model: fixture-model\n"
            f"  api_key: fixture-key\n  base_url: {base}\n"
        )
    config.write_text(text)


def run(*args, state_dir=state, prefix=()):
    return subprocess.run(
        [*prefix, str(binary), "--config", str(config), "--state", str(state_dir),
         "--json", *args],
        capture_output=True, text=True, check=True, timeout=150,
    )


def data(*args, **kwargs):
    return json.loads(run(*args, **kwargs).stdout)


try:
    configure(memory=0)
    run("start", "--iterations", "8")
    jobs = data("investigations")
    assert len(jobs) == 1 and jobs[0]["status"] == "queued", jobs
    assert jobs[0]["attempts"] == 1 and jobs[0]["error"] == "HTTP 503", jobs
    assert len(requests) == 1, requests
    conn = sqlite3.connect(state / "casper.db")
    assert conn.execute("SELECT count(*) FROM samples").fetchone()[0] == 8
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    incident_id = jobs[0]["incident_id"]
    assert data("incident", incident_id)["status"] == "awaiting_recovery"
    print("PASS automatic incident queue, provider outage, deduplication, monitoring continues", flush=True)

    mode = "healthy"
    configure()
    conn.execute("UPDATE investigations SET next_at=0")
    conn.commit()
    run("start", "--iterations", "8")
    job = data("investigations", jobs[0]["id"])
    assert job["status"] == "completed" and job["attempts"] == 2, job
    assert job["result"]["tool_calls"] == 1
    assert job["result"]["evidence"][0]["result"]["data"]["timestamp"] > 0
    assert data("incident", incident_id)["status"] == "resolved"
    assert all(path == "/v1/chat/completions" for path, _ in requests)
    print("PASS daemon restart retries once, structured evidence, deterministic recovery", flush=True)
    conn.close()

    mode = "live"
    retained = data("status")["sample"]["timestamp"]
    job = data("ask", "Read current host metrics")
    assert job["status"] == "completed", job
    evidence = job["result"]["evidence"][0]
    assert evidence["tool"] == "probe_host", evidence
    assert evidence["result"]["data"]["metrics"]["memory"] >= 0, evidence
    assert data("status")["sample"]["timestamp"] == retained, "probe mutated retained monitoring state"
    print("PASS fresh read-only host probe during investigation; monitoring state unchanged", flush=True)

    mode = "slow"
    slow_state = root / "slow"
    queued = data("ask", "Inspect", "--queue", state_dir=slow_state)
    start = time.monotonic()
    run("start", "--iterations", "4", state_dir=slow_state)
    elapsed = time.monotonic() - start
    assert elapsed < 5, elapsed
    assert data("investigations", queued["id"], state_dir=slow_state)["status"] == "running"
    print(f"PASS slow provider does not block monitoring or shutdown ({elapsed:.2f}s for 4 polls)", flush=True)

    mode = "healthy"
    # Real host discovery, systemd and network; no journal replay to keep the
    # resource scenario deterministically healthy. Default 30s poll interval.
    for enabled in (False, True):
        configure(interval="30s", ai=enabled, operational=True)
        resource = root / f"resource-ai-{enabled}.txt"
        count = len(requests)
        start = time.monotonic()
        result = run("start", "--iterations", "3", state_dir=root / f"idle-{enabled}",
                     prefix=("/usr/bin/time", "-f", "%U %S %M", "-o", str(resource)))
        elapsed = time.monotonic() - start
        user, system, rss = map(float, resource.read_text().split())
        cpu = 100 * (user + system) / elapsed
        assert cpu < 1 and rss * 1024 < 50_000_000, (cpu, rss)
        assert result.stdout == "" and len(requests) == count, result.stdout
        print(f"PASS idle AI={enabled}: {cpu:.2f}% CPU, {rss/1024:.2f} MiB RSS, "
              f"{elapsed:.2f}s fresh process, zero inference", flush=True)
finally:
    server.shutdown()
    server.server_close()
print(f"State and reports retained at {root}", flush=True)
