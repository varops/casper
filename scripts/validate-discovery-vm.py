#!/usr/bin/env python3
"""Discovery/correlation checks only on the authorized disposable Linux VM.

Usage: python3 validate-discovery-vm.py /path/to/linux/casper
Needs root, systemd, systemd-cat, Python 3 and GNU time. Creates one unique
runtime service and always removes it. Keeps isolated evidence and reports.
"""
import datetime
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

assert sys.platform == "linux" and os.geteuid() == 0
root = Path(tempfile.mkdtemp(prefix="casper-discovery-validation-"))
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o755)
BASE = ("monitoring:\n  thresholds: {cpu: 100, memory: 100, disk: 100, inodes: 100}\n"
        "services: {enabled: false}\njournal: {enabled: false}\n")


def run(args, *, check=True, timeout=180):
    return subprocess.run(list(map(str, args)), capture_output=True, text=True,
                          check=check, timeout=timeout)


def casper(config, state, *args, prefix=()):
    return run([*prefix, binary, "--config", config, "--state", state, "--json", *args])


def data(config, state, *args):
    return json.loads(casper(config, state, *args).stdout)


logs = root / "logs"
logs.mkdir()
held = root / "held.log"
held.write_text("ERROR process-held log\n")
event = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)
(logs / "api.log").write_text(json.dumps({
    "msg": "historic error", "severity": "error", "timestamp": event.isoformat()
}) + "\n")
(logs / "auth.log").write_text("ERROR must not ingest security log\n")
(logs / "link.log").symlink_to(held)
config = root / "discovery.yaml"
config.write_text(BASE + "network: {enabled: false}\napplication_logs:\n"
                  f"  discover: true\n  discovery_roots: [{logs}]\n  max_discovered: 16\n")
state = root / "discovery-state"
with held.open():
    for _ in range(2):
        casper(config, state, "start", "--once")
entries = data(config, state, "logs", "--limit", "1000")
historic = [e for e in entries if e["message"] == "historic error"]
assert len(historic) == 1 and historic[0]["timestamp_us"] == int(event.timestamp()) * 1_000_000 + event.microsecond
assert any(e["message"] == "ERROR process-held log" for e in entries)
assert not any("must not ingest" in e["message"] for e in entries)
assert any(a["event"] == "application_log.discovered" for a in data(config, state, "history"))
print("PASS automatic recent/process-held log discovery, event time, restart cursors, exclusions", flush=True)

listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen()
listener.settimeout(0.1)
address = f"127.0.0.1:{listener.getsockname()[1]}"
client = socket.create_connection(listener.getsockname())
accepted, _ = listener.accept()
app = root / "app.conf"
app.write_text(f"API_URL=http://{address}/private?token=synthetic\n")
config = root / "inference.yaml"
config.write_text(BASE + f"dependencies:\n  infer: true\n  max_inferred: 128\n  config_paths: [{app}]\n")
state = root / "inference-state"
casper(config, state, "start", "--once")
snapshot = data(config, state, "status")
endpoints = snapshot["sample"]["network"]["inferred_dependencies"]
for role in ("local_listener", "connection_candidate", "config_endpoint"):
    assert any(e["target"] == address and e["role"] == role for e in endpoints), endpoints
assert "synthetic" not in json.dumps(snapshot) and "/private" not in json.dumps(snapshot)
try:
    listener.accept()
    raise AssertionError("inference made an unauthorized probe")
except socket.timeout:
    pass
assert data(config, state, "incidents") == []
client.close()
accepted.close()
listener.close()
print("PASS real TCP/config endpoint inference, redaction, zero automatic probes/incidents", flush=True)

# Real service + journal + TCP failure, not just injected incident rows.
unit = "casper-correlation-" + uuid.uuid4().hex[:10] + ".service"
unit_file = Path("/run/systemd/system") / unit
unit_file.write_text(
    "[Unit]\nDescription=Disposable Casper correlation validation\n[Service]\n"
    "Type=oneshot\nRemainAfterExit=yes\n"
    f"ExecStart=/bin/sh -c 'echo connection refused to {address} | /usr/bin/systemd-cat -p err; "
    f"echo connection refused to {address} | /usr/bin/systemd-cat -p err; exit 1'\n"
)
try:
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "start", unit], check=False)
    run(["journalctl", "--sync"])
    config = root / "correlation.yaml"
    config.write_text(
        "monitoring:\n  interval: 2s\n"
        "  thresholds: {cpu: 100, memory: 100, disk: 100, inodes: 100}\n"
        "network: {enabled: false}\njournal:\n  errors_per_window: 2\n"
        "dependencies:\n  timeout: 1s\n  checks:\n"
        f"    - {{name: db, kind: tcp, target: '{address}'}}\n"
    )
    state = root / "correlation-state"
    casper(config, state, "start", "--iterations", "2")
    groups = data(config, state, "incidents")
    group = next(g for g in groups if g["metric"] == "dependency:db")
    children = {i["metric"]: i for i in group["related_incidents"]}
    assert f"service:{unit}" in children and f"journal:{unit}" in children, groups
    service = children[f"service:{unit}"]
    assert service["correlation"]["certainty"] == "hypothesis", service
    assert service["correlation"]["evidence_cursors"], service
    individual = data(config, state, "incident", service["id"])
    assert individual["id"] == service["id"] and individual["status"] == service["status"]
    unit_file.write_text(
        "[Unit]\nDescription=Disposable Casper correlation validation\n[Service]\n"
        "Type=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n"
    )
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "reset-failed", unit])
    run(["systemctl", "start", unit])
    casper(config, state, "start", "--iterations", "3")
    assert data(config, state, "incident", service["id"])["status"] == "resolved"
    assert data(config, state, "incident", group["id"])["status"] != "resolved"
    print("PASS real service/journal/dependency causal hypothesis, evidence cursors, independent recovery", flush=True)
finally:
    run(["systemctl", "stop", unit], check=False)
    run(["systemctl", "reset-failed", unit], check=False)
    unit_file.unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"])

# Maximum 16 configured + 16 discovered log sources, shared 1 MiB budget.
max_logs = root / "max-logs"
max_logs.mkdir()
sources = []
for index in range(32):
    path = max_logs / f"source-{index:02}.log"
    record = json.dumps({"msg": "info " + "x" * 800, "level": "info"}) + "\n"
    path.write_text(record * 38)
    if index < 16:
        sources.append({"name": f"configured-{index}", "path": str(path), "format": "json"})
config = root / "max-logs.yaml"
config.write_text(BASE + "network: {enabled: false}\napplication_logs:\n"
                  "  discover: true\n  max_discovered: 16\n"
                  "  max_bytes_per_poll: 1048576\n  max_lines_per_poll: 5000\n"
                  f"  discovery_roots: [{max_logs}]\n  sources: {json.dumps(sources)}\n")
for name, args in (("maximum-logs", ("start", "--once")),
                   ("idle-maximum-logs", ("start", "--iterations", "3"))):
    report = root / f"{name}.txt"
    start = time.monotonic()
    out = casper(config, root / name, *args,
                 prefix=("/usr/bin/time", "-f", "%U %S %M", "-o", str(report)))
    elapsed = time.monotonic() - start
    user, system, rss = map(float, report.read_text().split())
    cpu = 100 * (user + system) / elapsed
    assert rss * 1024 < 50_000_000, (cpu, rss)
    with sqlite3.connect(root / name / "casper.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM file_positions").fetchone()[0] == 32
    assert out.stdout == "", out.stdout
    if name == "idle-maximum-logs":
        assert cpu < 1, cpu
    print(f"PASS {name}: {cpu:.2f}% CPU, {rss/1024:.2f} MiB RSS, {elapsed:.2f}s", flush=True)

# Maximum configured file bytes and endpoint inventory, fresh processes.
# No inferred address is connected to. Truncation must remain explicit.
paths = []
for index in range(8):
    path = root / f"large-{index}.conf"
    body = "".join(f"API_URL=https://candidate-{i}.example/unused\n" for i in range(4096))
    path.write_bytes(body.encode()[:131072])
    assert path.stat().st_size == 131072
    paths.append(str(path))
config = root / "max-inference.yaml"
config.write_text(BASE + "dependencies:\n  infer: true\n  max_inferred: 128\n"
                  f"  config_paths: {json.dumps(paths)}\n")
for name, args in (("maximum", ("start", "--once")),
                   ("idle-maximum", ("start", "--iterations", "3"))):
    report = root / f"{name}.txt"
    start = time.monotonic()
    out = casper(config, root / name, *args,
                 prefix=("/usr/bin/time", "-f", "%U %S %M", "-o", str(report)))
    elapsed = time.monotonic() - start
    user, system, rss = map(float, report.read_text().split())
    cpu = 100 * (user + system) / elapsed
    assert rss * 1024 < 50_000_000, (cpu, rss)
    current = data(config, root / name, "status")["sample"]["network"]
    assert len(current["inferred_dependencies"]) == 128
    assert any("truncated" in w for w in current["inference_warnings"])
    assert out.stdout == "", out.stdout
    if name == "idle-maximum":
        assert cpu < 1, cpu
    print(f"PASS {name}: {cpu:.2f}% CPU, {rss/1024:.2f} MiB RSS, {elapsed:.2f}s", flush=True)
print(f"State and reports retained at {root}", flush=True)
