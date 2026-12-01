#!/usr/bin/env python3
"""Run only on an explicitly authorized disposable Linux VM, as root.

Usage: python3 validate-dashboard-vm.py /path/to/linux/casper
Verifies the dashboard serves a healthy page and JSON on loopback, enforces
its token, stays read-only, reflects a live incident, and keeps idle
resources within PRD targets while enabled.
"""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

TOKEN = "vm-dashboard-token-0123456789"


def run(args, *, check=True, **kwargs):
    return subprocess.run(
        [str(a) for a in args], capture_output=True, text=True,
        check=check, timeout=60, **kwargs,
    )


def wait_for(predicate, timeout=30, what="condition"):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {what}")


def get(port, path, token=True, method="GET"):
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method)
    if token:
        request.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()
    except urllib.error.URLError:
        return 0, ""


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


assert sys.platform == "linux" and os.geteuid() == 0, "requires a disposable Linux VM and root"
root = Path(tempfile.mkdtemp(prefix="casper-dashboard-validation-"))
root.chmod(0o755)
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o755)
state = root / "state"
config = root / "config.yaml"
port = free_port()


def write_config(memory=100, interval=1):
    config.write_text(
        f"monitoring:\n  interval: {interval}s\n  thresholds:\n"
        f"    cpu: 100\n    memory: {memory}\n    disk: 100\n    inodes: 100\n"
        "services:\n  enabled: false\njournal:\n  enabled: false\n"
        f"dashboard:\n  enabled: true\n  listen: 127.0.0.1:{port}\n  token: {TOKEN}\n"
    )


def start_daemon():
    return subprocess.Popen(
        [binary, "--config", config, "--state", state, "start"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


write_config()
daemon = start_daemon()
try:
    assert get(port, "/", token=False)[0] == 401
    assert get(port, "/", method="POST")[0] == 405
    assert get(port, "/api/logs")[0] == 404
    wait_for(lambda: get(port, "/")[0] == 200 and "All systems operational" in get(port, "/")[1],
             what="healthy page")
    status = json.loads(get(port, "/api/status")[1])
    assert status["healthy"] and status["active_incidents"] == 0
    assert status["sample"]["metrics"]["memory"] > 0
    print("PASS loopback page, JSON, token enforcement, read-only policy", flush=True)

    daemon.send_signal(signal.SIGTERM)
    daemon.wait()
    write_config(0)
    daemon = start_daemon()
    wait_for(lambda: "1 active incident" in get(port, "/")[1], what="incident banner")
    incidents = json.loads(get(port, "/api/incidents")[1])
    assert any(i["metric"] == "memory" for i in incidents)
    print("PASS live incident reflected without restart", flush=True)
    daemon.send_signal(signal.SIGTERM)
    daemon.wait()
    daemon = None

    # Fresh process, default interval, dashboard enabled: idle resources.
    idle_port = free_port()
    resource_config = root / "resource-config.yaml"
    resource_config.write_text(
        "services:\n  enabled: false\njournal:\n  enabled: false\n"
        f"dashboard:\n  enabled: true\n  listen: 127.0.0.1:{idle_port}\n"
    )
    report = root / "resources.txt"
    daemon = subprocess.Popen([
        "/usr/bin/time", "-f", "%e %U %S %M", "-o", report,
        binary, "--config", resource_config, "--state", root / "resource-state",
        "start", "--iterations", "4",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for(lambda: get(idle_port, "/", token=False)[0] == 200,
             what="unauthenticated loopback page while idle")
    assert daemon.wait() == 0
    daemon = None
    elapsed, user, system, rss_kib = map(float, report.read_text().split())
    cpu = 100 * (user + system) / elapsed
    print(f"idle with dashboard: {elapsed:.1f}s, {rss_kib / 1024:.2f} MiB peak RSS, "
          f"{cpu:.3f}% CPU", flush=True)
    assert rss_kib * 1024 < 50_000_000 and cpu < 1
    print("PASS idle resources under PRD targets with dashboard enabled", flush=True)
    print(f"Validation state: {root}", flush=True)
finally:
    if daemon is not None:
        daemon.send_signal(signal.SIGTERM)
        daemon.wait()
