#!/usr/bin/env python3
"""Validate detection only on an authorized disposable Linux VM, as root.

Creates one transient, 32 MiB memory-limited systemd unit to trigger a cgroup OOM.
Keeps private test state and a resource report in the printed temporary directory.
Usage: python3 validate-detection-vm.py /path/to/linux/casper
"""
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


def run(args, *, check=True, **kwargs):
    return subprocess.run(
        args, check=check, capture_output=True, text=True, timeout=150, **kwargs
    )


assert sys.platform == "linux" and os.geteuid() == 0, "requires a disposable Linux VM and root"
root = Path(tempfile.mkdtemp(prefix="casper-detection-"))
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o700)
config = root / "config.yaml"
config.write_text(
    "monitoring:\n  interval: 1s\n  thresholds:\n"
    "    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n"
    "journal:\n  initial_lookback: 10s\n  error_window: 5s\n  errors_per_window: 10\n"
)
state = root / "state"


def casper(*args, config_file=config, state_dir=state, prefix=()):
    return run([
        *prefix, str(binary), "--config", str(config_file),
        "--state", str(state_dir), "--json", *args,
    ])


def data(*args, **kwargs):
    return json.loads(casper(*args, **kwargs).stdout)


casper("start", "--once")
unit = f"casper-oom-{uuid.uuid4().hex}"
try:
    oom = run([
        "systemd-run", f"--unit={unit}", "--wait", "--collect",
        "--property=MemoryMax=32M", "--property=MemorySwapMax=0",
        "/usr/bin/python3", "-c", "x = bytearray(128 * 1024 * 1024)",
    ], check=False)
    assert oom.returncode != 0, "cgroup OOM fixture unexpectedly succeeded"
    casper("start", "--iterations", "2")
    kernel = next(i for i in data("incidents") if i["metric"] == "kernel:oom")
    assert kernel["status"] == "needs_review", kernel
    assert kernel["evidence"]["entry"]["source"] == "kernel"
    assert any(e["source"] == "kernel" and unit in e["message"]
               for e in data("logs", "--limit", "1000")), kernel
    print("PASS real memory-limited cgroup OOM, trusted kernel origin, persisted incident", flush=True)
finally:
    run(["systemctl", "stop", unit], check=False)
    run(["systemctl", "reset-failed", unit], check=False)

marker = f"casper-burst-{uuid.uuid4().hex}"


def burst():
    run(["systemd-cat", f"--identifier={marker}", "--priority=err", "/usr/bin/printf",
         "".join(f"{marker} error {i} token=synthetic-credential\n" for i in range(12))])
    casper("start", "--iterations", "2")


burst()
logs = [e for e in data("logs", "--limit", "1000") if marker in e["message"]]
assert len(logs) == 12, len(logs)
assert all("synthetic-credential" not in e["message"] for e in logs)
source = logs[0]["source"]
rate = next(i for i in data("incidents") if i["metric"] == f"journal:{source}")
assert rate["status"] == "awaiting_recovery"
rate_id = rate["id"]
casper("start", "--iterations", "7")
rate = data("incident", rate_id)
assert rate["status"] == "resolved", rate
assert data("incident", kernel["id"])["status"] == "needs_review"
burst()
rate = data("incident", rate_id)
assert rate["status"] == "awaiting_recovery" and rate["reopen_count"] == 1, rate
print("PASS real journal error burst, redaction, verified recovery, reopening, OOM stays open", flush=True)

network_config = root / "network.yaml"
network_config.write_text(config.read_text() +
    f"network:\n  dns_names: [localhost, casper-{uuid.uuid4().hex}.invalid]\n  dns_timeout: 2s\n")
network_state = root / "network"
left, right = f"cv{uuid.uuid4().hex[:8]}", f"cv{uuid.uuid4().hex[:8]}"
run(["ip", "link", "add", left, "type", "veth", "peer", "name", right])
try:
    run(["ip", "link", "set", left, "up"])
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        casper("start", "--iterations", "2", config_file=network_config, state_dir=network_state)
        snapshot = data("status", config_file=network_config, state_dir=network_state)["sample"]["network"]
        assert any(l["protocol"] == "tcp" and l["address"] == "127.0.0.1" and l["port"] == port
                   for l in snapshot["listeners"]), snapshot
    incidents = data("incidents", config_file=network_config, state_dir=network_state)
    link = next(i for i in incidents if i["metric"] == f"network:link:{left}")
    dns = next(i for i in incidents if i["metric"].startswith("network:dns:casper-"))
    assert link["status"] == dns["status"] == "awaiting_recovery"
    assert snapshot["dns"]["localhost"] is True
    run(["ip", "link", "set", right, "up"])
    # Remove the failed name, not the probe: localhost establishes DNS health.
    # A removed target must not resolve its existing incident.
    network_config.write_text(config.read_text() + "network:\n  dns_names: [localhost]\n")
    casper("start", "--iterations", "3", config_file=network_config, state_dir=network_state)
    assert data("incident", link["id"], config_file=network_config, state_dir=network_state)["status"] == "resolved"
    assert data("incident", dns["id"], config_file=network_config, state_dir=network_state)["status"] == "awaiting_recovery"
    print("PASS real veth link failure/recovery, loopback listener, host resolver failure, removed probe stays open", flush=True)
finally:
    run(["ip", "link", "delete", left], check=False)

# Build an actual v2 database from a full real service sample, then exercise
# migration in a fresh Casper process at the default maximum of 10,000 samples.
sample = data("status")["sample"]
inventory = data("inventory")["services"]
assert inventory, "requires service inventory"
sample["services"] = inventory
sample.pop("network", None)  # Schema 2 predates network snapshots.
payload = json.dumps(sample, separators=(",", ":"))
conn = sqlite3.connect(state / "casper.db")
conn.execute("DELETE FROM samples")
conn.executemany(
    "INSERT INTO samples(timestamp,data) VALUES(?,?)",
    ((sample["timestamp"], payload) for _ in range(10000)),
)
conn.executescript(
    "DROP INDEX journal_source_time; ALTER TABLE journal_entries DROP COLUMN source;"
    "DROP TABLE journal_coverage; DROP TABLE operational_snapshot; PRAGMA user_version=2;"
)
conn.commit()
conn.close()
assert len(data("status")["sample"]["services"]) == len(inventory)
before = len(payload) * 10000
start = time.monotonic()
casper("start", "--once")
migration_seconds = time.monotonic() - start
conn = sqlite3.connect(state / "casper.db")
after, max_sample = conn.execute("SELECT sum(length(data)),max(length(data)) FROM samples").fetchone()
assert max_sample < 1024, max_sample
assert after < before / 10, (before, after)
assert len(data("status")["sample"]["services"]) == len(inventory)
assert data("incident", rate_id)["reopen_count"] == 1
conn.close()
print(f"PASS v2 migration: {len(inventory)} services, 10000 samples, "
      f"JSON {before} -> {after} bytes, max sample {max_sample} bytes, "
      f"{migration_seconds:.2f}s fresh-process migration and poll", flush=True)

idle_config = root / "idle.yaml"
idle_config.write_text("monitoring:\n  thresholds:\n    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n")
resource = root / "idle-resource.txt"
start = time.monotonic()
casper("start", "--iterations", "3", config_file=idle_config, state_dir=root / "idle",
       prefix=("/usr/bin/time", "-f", "%U %S %M", "-o", str(resource)))
elapsed = time.monotonic() - start
user, system, rss_kib = map(float, resource.read_text().split())
cpu = 100 * (user + system) / elapsed
rss_mib = rss_kib / 1024
assert cpu < 1 and rss_kib * 1024 < 50_000_000, (cpu, rss_mib)
print(f"PASS default idle resource gate: {cpu:.2f}% CPU, {rss_mib:.2f} MiB RSS, "
      f"{elapsed:.2f}s fresh process", flush=True)
print(f"State and report retained at {root}", flush=True)
