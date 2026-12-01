#!/usr/bin/env python3
"""Run the seedable PRD benchmark scenarios on an authorized disposable Linux VM.

Usage: python3 benchmark-vm.py /path/to/linux/casper
Requires root. Seeds real load with transient systemd units, fallocate, and
bounded file creation; every fixture is removed in finally blocks. Scenarios:
CPU saturation, memory growth, disk exhaustion, inode exhaustion (and its
distinction from capacity), a transient spike producing no incident, and
journal error deduplication. Keeps state and a resource report in the
printed temporary directory.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

assert sys.platform == "linux" and os.geteuid() == 0, "requires a disposable Linux VM and root"
root = Path(tempfile.mkdtemp(prefix="casper-benchmark-"))
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o700)


def run(args, *, check=True, **kwargs):
    return subprocess.run(
        [str(a) for a in args], check=check, capture_output=True, text=True,
        timeout=300, **kwargs,
    )


def write_config(state, cpu=100.0, memory=100.0, disk=100.0, inodes=100.0, journal=False):
    path = state / "config.yaml"
    path.write_text(
        "monitoring:\n  interval: 1s\n  sustained_samples: 2\n  recovery_samples: 2\n"
        f"  thresholds:\n    cpu: {cpu}\n    memory: {memory}\n    disk: {disk}\n    inodes: {inodes}\n"
        "services:\n  enabled: false\n"
        f"journal:\n  enabled: {'true' if journal else 'false'}\n"
        "  initial_lookback: 10s\n  error_window: 5s\n  errors_per_window: 10\n"
        "network:\n  enabled: false\n"
    )
    return path


def casper(state, *args):
    return run([binary, "--config", state / "config.yaml", "--state", state, "--json", *args])


def data(state, *args):
    return json.loads(casper(state, *args).stdout)


def poll(state, iterations=3):
    casper(state, "start", "--iterations", str(iterations))


def incident(state, metric):
    return next(i for i in data(state, "incidents") if i["metric"] == metric)


def scenario(name):
    state = root / name
    state.mkdir(mode=0o700)
    return state


def current_metrics(state):
    poll(state, 1)
    return data(state, "status")["sample"]["metrics"]


def verified_recovery(state, ident):
    # Memory availability in particular settles gradually after the load is
    # removed, so give recovery verification up to half a minute.
    # Three iterations per round: the first sample of a fresh process has no
    # CPU delta and resets signal counters, so two would never reach the
    # recovery threshold.
    deadline = time.monotonic() + 45
    while True:
        poll(state, 3)
        current = data(state, "incident", ident)
        if current["status"] == "resolved" or time.monotonic() >= deadline:
            return current
        time.sleep(1)


# CPU saturation: all cores pinned must cross the threshold and recover.
state = scenario("cpu")
write_config(state, cpu=60.0)
unit = f"casper-bench-cpu-{uuid.uuid4().hex[:8]}"
cores = os.cpu_count() or 1
try:
    run(["systemd-run", f"--unit={unit}", "--collect", "/bin/sh", "-c",
         f"for i in $(seq {cores}); do while :; do :; done & done; wait"])
    poll(state)
    cpu = incident(state, "cpu")
    assert cpu["status"] == "awaiting_recovery", cpu
    assert cpu["evidence"]["source"] == "deterministic_collector"
    assert cpu["evidence"]["value_percent"] >= 60.0, cpu
finally:
    run(["systemctl", "stop", unit], check=False)
    run(["systemctl", "reset-failed", unit], check=False)
assert verified_recovery(state, cpu["id"])["status"] == "resolved"
print(f"PASS CPU saturation: {cores} cores pinned, detected at "
      f"{cpu['evidence']['value_percent']:.0f}%, verified recovery", flush=True)

# Memory growth: a steadily growing allocator must cross the threshold.
state = scenario("memory")
write_config(state)
metrics = current_metrics(state)
threshold = min(round(metrics["memory"] + 3.0, 1), 90.0)
write_config(state, memory=threshold)
mem_total_kib = int(next(l.split()[1] for l in Path("/proc/meminfo").read_text().splitlines()
                         if l.startswith("MemTotal")))
grow_mib = max(int(mem_total_kib / 1024 * 0.08), 64)
unit = f"casper-bench-mem-{uuid.uuid4().hex[:8]}"
try:
    run(["systemd-run", f"--unit={unit}", "--collect", "/usr/bin/python3", "-c",
         f"import time\nx = bytearray()\n"
         f"[x.extend(bytes(8 * 1024 * 1024)) or time.sleep(0.2) for _ in range({grow_mib // 8})]\n"
         f"time.sleep(600)"])
    poll(state, 5)
    memory = incident(state, "memory")
    assert memory["status"] == "awaiting_recovery", memory
    assert memory["evidence"]["value_percent"] >= threshold, memory
finally:
    run(["systemctl", "stop", unit], check=False)
    run(["systemctl", "reset-failed", unit], check=False)
assert verified_recovery(state, memory["id"])["status"] == "resolved"
print(f"PASS memory growth: +{grow_mib} MiB allocator crossed {threshold}%, "
      f"verified recovery after termination", flush=True)

# Disk exhaustion: a real file on the root filesystem must cross the threshold
# while inode usage stays quiet.
state = scenario("disk")
write_config(state)
metrics = current_metrics(state)
threshold = round(metrics["disk"] + 1.0, 1)
assert threshold < 92.0, f"root filesystem already {metrics['disk']:.1f}% full"
write_config(state, disk=threshold)
stat = os.statvfs("/")
fill_bytes = min(int((threshold + 3.0 - metrics["disk"]) / 100 * stat.f_blocks * stat.f_frsize),
                 3 * 1024**3)
fill = Path("/var/tmp") / f"casper-bench-fill-{uuid.uuid4().hex[:8]}"
try:
    run(["fallocate", "-l", str(fill_bytes), fill])
    poll(state)
    disk = incident(state, "disk")
    assert disk["status"] == "awaiting_recovery", disk
    assert not any(i["metric"] == "inodes" for i in data(state, "incidents")), "inode false positive"
finally:
    fill.unlink(missing_ok=True)
assert verified_recovery(state, disk["id"])["status"] == "resolved"
print(f"PASS disk exhaustion: {fill_bytes // 1024**2} MiB file crossed {threshold}%, "
      f"no inode incident, verified recovery", flush=True)

# Inode exhaustion: many small files must be distinguished from capacity.
state = scenario("inodes")
write_config(state)
metrics = current_metrics(state)
threshold = round(metrics["inodes"] + 0.2, 1)
assert threshold < 92.0, f"root filesystem already {metrics['inodes']:.1f}% inode used"
write_config(state, inodes=threshold)
stat = os.statvfs("/")
count = min(int((threshold + 0.3 - metrics["inodes"]) / 100 * stat.f_files), 150_000)
files = Path("/var/tmp") / f"casper-bench-inodes-{uuid.uuid4().hex[:8]}"
files.mkdir()
try:
    for i in range(count):
        (files / str(i)).touch()
    poll(state)
    inodes = incident(state, "inodes")
    assert inodes["status"] == "awaiting_recovery", inodes
    assert not any(i["metric"] == "disk" for i in data(state, "incidents")), "disk false positive"
finally:
    shutil.rmtree(files)
assert verified_recovery(state, inodes["id"])["status"] == "resolved"
print(f"PASS inode exhaustion: {count} files crossed {threshold}%, distinguished "
      f"from capacity, verified recovery", flush=True)

# Transient spike: one saturated interval must not open an incident.
state = scenario("transient")
write_config(state, cpu=40.0)
run(["/bin/sh", "-c",
     f"for i in $(seq {cores}); do (end=$(($(date +%s%N) + 1200000000)); "
     "while [ $(date +%s%N) -lt $end ]; do :; done) & done; wait"])
poll(state, 4)
assert not any(i["metric"] == "cpu" for i in data(state, "incidents")), "transient spike alerted"
print("PASS transient spike: one saturated interval, no incident, no notification", flush=True)

# Repeated errors: one burst correlates into exactly one incident.
state = scenario("errors")
write_config(state, journal=True)
marker = f"casper-bench-errors-{uuid.uuid4().hex[:8]}"
run(["systemd-cat", f"--identifier={marker}", "--priority=err", "/usr/bin/printf",
     "".join(f"{marker} error {i}\n" for i in range(12))])
poll(state, 2)
logs = [e for e in data(state, "logs", "--limit", "1000") if marker in e["message"]]
assert logs, "journal burst not collected"
matching = [i for i in data(state, "incidents") if i["metric"] == f"journal:{logs[0]['source']}"]
assert len(matching) == 1, f"burst correlated into {len(matching)} incidents"
print(f"PASS repeated errors: 12 errors correlated into exactly one incident "
      f"({matching[0]['metric']})", flush=True)

# Idle resource gate, same shape as the other harnesses.
state = scenario("idle")
write_config(state)
report = root / "idle-resource.txt"
start = time.monotonic()
run(["/usr/bin/time", "-f", "%U %S %M", "-o", report,
     binary, "--config", state / "config.yaml", "--state", state,
     "start", "--iterations", "3"])
elapsed = time.monotonic() - start
user, system, rss_kib = map(float, report.read_text().split())
cpu = 100 * (user + system) / elapsed
rss_mib = rss_kib / 1024
assert cpu < 1 and rss_kib * 1024 < 50_000_000, (cpu, rss_mib)
print(f"PASS idle resource gate: {cpu:.2f}% CPU, {rss_mib:.2f} MiB RSS", flush=True)
print(f"State and report retained at {root}", flush=True)
