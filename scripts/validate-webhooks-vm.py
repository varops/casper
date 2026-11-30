#!/usr/bin/env python3
"""Run only on an explicitly authorized disposable Linux VM, as root.

Usage: python3 validate-webhooks-vm.py /path/to/linux/casper
Hosts a loopback receiver, verifies HMAC signatures, proves at-least-once
delivery with stable delivery IDs, persistence across a daemon restart
mid-outage, dead-letter requeue, and idle resources with a webhook configured.
"""
import hashlib
import hmac as hmaclib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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

SECRET = "vm-webhook-signing-secret-0123456789"


def run(args, *, check=True, **kwargs):
    try:
        return subprocess.run(
            [str(a) for a in args], capture_output=True, text=True,
            check=check, timeout=150, **kwargs,
        )
    except subprocess.CalledProcessError as error:
        print(f"FAILED {args}: {error.stderr}", flush=True)
        raise


def wait_for(predicate, timeout=60, what="condition"):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {what}")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        status = 200
        if self.server.failures > 0:
            self.server.failures -= 1
            status = 500
        self.server.received.append(
            (self.path, {k.lower(): v for k, v in self.headers.items()}, body)
        )
        self.send_response(status)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def start_receiver(failures=0):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.received = []
    server.failures = failures
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def verify(request):
    path, headers, body = request
    assert path == "/events", path
    timestamp = headers["x-casper-timestamp"]
    expected = hmaclib.new(
        SECRET.encode(), f"{timestamp}.".encode() + body, hashlib.sha256
    ).hexdigest()
    assert headers["x-casper-signature"] == f"sha256={expected}"
    payload = json.loads(body)
    assert payload["version"] == 1
    assert payload["id"] == headers["x-casper-delivery"]
    assert headers["content-type"] == "application/json"
    return payload


assert sys.platform == "linux" and os.geteuid() == 0, "requires a disposable Linux VM and root"
root = Path(tempfile.mkdtemp(prefix="casper-webhook-validation-"))
root.chmod(0o755)
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o755)
state = root / "state"
config = root / "config.yaml"


def write_config(memory, port, interval=2):
    config.write_text(
        f"monitoring:\n  interval: {interval}s\n  thresholds:\n"
        f"    cpu: 100\n    memory: {memory}\n    disk: 100\n    inodes: 100\n"
        "services:\n  enabled: false\njournal:\n  enabled: false\n"
        f"webhook:\n  url: http://127.0.0.1:{port}/events\n  secret: {SECRET}\n"
        "  timeout: 1s\n  retry_interval: 1s\n"
    )


def casper(*args, json_output=True):
    result = run([binary, "--config", config, "--state", state, "--json", *args])
    return json.loads(result.stdout) if json_output else result


def monitor():
    return subprocess.Popen(
        [binary, "--config", config, "--state", state, "--json", "start"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


receiver = start_receiver(failures=2)
daemon = None
try:
    # Sustained breach -> incident.detected, retried twice then delivered.
    write_config(0, receiver.server_address[1])
    daemon = monitor()
    wait_for(lambda: len(receiver.received) >= 1, what="first delivery attempt")
    wait_for(
        lambda: any(r["status"] == "delivered" for r in casper("webhooks")),
        what="delivery after retries",
    )
    assert len(receiver.received) == 3, receiver.received
    ids = {r[1]["x-casper-delivery"] for r in receiver.received}
    assert len(ids) == 1, f"retry must keep one delivery ID: {ids}"
    payload = verify(receiver.received[-1])
    assert payload["type"] == "incident.detected"
    assert payload["details"]["metric"] == "memory"
    assert payload["incident_id"].startswith("inc_")
    assert payload["host"]
    rows = casper("webhooks")
    assert rows[0]["status"] == "delivered" and rows[0]["attempts"] == 2
    print("PASS signed incident.detected, stable delivery ID across retries", flush=True)

    # Outage during recovery: resolve while the receiver is down, let retries
    # accumulate, then prove the persisted event delivers after a daemon
    # restart (the queue lives in SQLite, not memory).
    port = receiver.server_address[1]
    receiver.shutdown()
    receiver.server_close()
    daemon.kill()
    daemon.wait()
    write_config(100, port)
    daemon = monitor()
    wait_for(
        lambda: any(i["status"] == "resolved" for i in casper("incidents")),
        what="verified recovery while receiver down",
    )
    wait_for(
        lambda: any(
            r["type"] == "incident.resolved" and r["attempts"] >= 2
            for r in casper("webhooks")
            if r["status"] == "pending"
        ),
        what="retry attempts to accumulate during outage",
    )
    daemon.kill()
    daemon.wait()
    receiver = start_receiver()
    write_config(100, receiver.server_address[1])
    daemon = monitor()
    wait_for(
        lambda: any(r[1].get("x-casper-event") == "incident.resolved" for r in receiver.received),
        what="incident.resolved delivery after restart",
    )
    resolved = [r for r in receiver.received if r[1].get("x-casper-event") == "incident.resolved"]
    payload = verify(resolved[0])
    assert payload["type"] == "incident.resolved"
    print("PASS persisted queue survives daemon restart during receiver outage", flush=True)

    # Dead-letter requeue through the CLI.
    conn = sqlite3.connect(state / "casper.db")
    conn.execute("UPDATE webhook_outbox SET status='failed'")
    conn.commit()
    conn.close()
    assert casper("webhooks", "--retry-failed")["requeued"] >= 1
    try:
        wait_for(
            lambda: all(r["status"] == "delivered" for r in casper("webhooks")),
            what="requeued events deliver",
        )
    except BaseException:
        print("FORENSICS:", run(["ls", "-la", state], check=False).stdout, flush=True)
        print("FORENSICS page1:", run(
            ["od", "-A", "x", "-t", "x1z", "-N", "128", state / "casper.db"],
            check=False,
        ).stdout, flush=True)
        for suffix in ("-wal", "-shm"):
            f = state / f"casper.db{suffix}"
            if f.exists():
                print(f"FORENSICS {suffix} size:", f.stat().st_size, flush=True)
                if suffix == "-wal":
                    print("FORENSICS wal head:", run(
                        ["od", "-A", "x", "-t", "x1z", "-N", "32", f], check=False,
                    ).stdout, flush=True)
        raise
    print("PASS dead-letter requeue via webhooks --retry-failed", flush=True)

    daemon.kill()
    daemon.wait()
    daemon = None

    # Fresh process, default interval, webhook configured: idle resources.
    resource_config = root / "resource-config.yaml"
    resource_config.write_text(
        f"webhook:\n  url: http://127.0.0.1:{receiver.server_address[1]}/events\n"
        f"  secret: {SECRET}\nservices:\n  enabled: false\njournal:\n  enabled: false\n"
    )
    report = root / "resources.txt"
    run([
        "/usr/bin/time", "-f", "%e %U %S %M", "-o", report,
        binary, "--config", resource_config, "--state", root / "resource-state",
        "start", "--iterations", "4",
    ])
    elapsed, user, system, rss_kib = map(float, report.read_text().split())
    cpu = 100 * (user + system) / elapsed
    print(f"idle with webhook: {elapsed:.1f}s, {rss_kib / 1024:.2f} MiB peak RSS, "
          f"{cpu:.3f}% CPU", flush=True)
    assert rss_kib * 1024 < 50_000_000 and cpu < 1
    print("PASS idle resources under PRD targets with webhook configured", flush=True)
    print(f"Validation state: {root}", flush=True)
finally:
    if daemon is not None:
        daemon.kill()
        daemon.wait()
    receiver.shutdown()
    receiver.server_close()
