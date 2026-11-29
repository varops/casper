#!/usr/bin/env python3
"""Run only on an explicitly authorized disposable Linux VM, as root.

Usage: python3 validate-operational-vm.py /path/to/linux/casper
Creates one uniquely named systemd fixture, then removes it in finally.
Keeps test state and a resource report in the printed temporary directory.
"""
import json
import os
from pathlib import Path
import pwd
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import uuid


def run(args, *, check=True, **kwargs):
    return subprocess.run(
        args, check=check, capture_output=True, text=True, timeout=150, **kwargs
    )


assert sys.platform == "linux" and os.geteuid() == 0, "requires a disposable Linux VM and root"
root = Path(tempfile.mkdtemp(prefix="casper-validation-"))
root.chmod(0o755)
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o755)
config = root / "config.yaml"
config.write_text(
    "monitoring:\n  interval: 1s\n  thresholds:\n"
    "    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n"
    "journal:\n  initial_lookback: 1m\n"
)
state = root / "state"
unit_name = f"casper-validation-{uuid.uuid4().hex}.service"
unit_path = Path("/etc/systemd/system") / unit_name
unit_path.touch(exist_ok=False)


def casper(*args, state_dir=state, prefix=(), config_file=config):
    return run([
        *prefix, str(binary), "--config", str(config_file),
        "--state", str(state_dir), "--json", *args,
    ])


def data(*args, **kwargs):
    return json.loads(casper(*args, **kwargs).stdout)


def poll(**kwargs):
    casper("start", "--iterations", "3", **kwargs)
    status = data("status", **kwargs)
    assert status["sample"]["services"] is not None, status["sample"]["warnings"]
    return status


def fixture(command, restart="no"):
    run(["systemctl", "stop", unit_name], check=False)
    unit_path.write_text(
        f"[Unit]\nDescription=Disposable Casper validation fixture\nStartLimitIntervalSec=0\n"
        f"[Service]\nType=simple\nExecStart={command}\nRestart={restart}\nRestartSec=1s\n"
    )
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "reset-failed", unit_name], check=False)
    run(["systemctl", "start", unit_name], check=False)


def incident():
    return next(i for i in data("incidents") if i["metric"] == f"service:{unit_name}")


try:
    fixture("/usr/bin/false")
    poll()
    assert incident()["status"] == "awaiting_recovery"
    incident_id = incident()["id"]
    print("PASS sustained service failure and persisted incident", flush=True)

    fixture("/usr/bin/false", "on-failure")
    poll()
    history = data("history", "--limit", "1000")
    assert any(
        a["event"] == "service.restarted" and a["details"]["unit"] == unit_name
        for a in history
    )
    print("PASS automatic restart counter tracking", flush=True)

    fixture("/usr/bin/sleep infinity")
    poll()
    assert incident()["status"] == "resolved" and incident()["id"] == incident_id
    fixture("/usr/bin/false")
    poll()
    assert incident()["status"] == "awaiting_recovery"
    assert incident()["reopen_count"] == 1 and incident()["id"] == incident_id
    print("PASS verified recovery, process restart restoration, and reopening", flush=True)

    marker = f"casper-evidence-{uuid.uuid4().hex}"
    for worker in (123, 456):
        run(["logger", "-p", "user.err", "-t", "casper-validation",
             f"{marker} worker {worker} failed password=synthetic-credential"])
    poll()
    conn = sqlite3.connect(state / "casper.db")
    rows = conn.execute(
        "SELECT message,error_group FROM journal_entries WHERE message LIKE ?",
        (f"%{marker}%",),
    ).fetchall()
    assert len(rows) == 2, rows
    assert all("synthetic-credential" not in message for message, _ in rows)
    assert rows[0][1] == rows[1][1]
    poll()
    assert conn.execute(
        "SELECT count(*) FROM journal_entries WHERE message LIKE ?", (f"%{marker}%",)
    ).fetchone()[0] == 2
    conn.execute("UPDATE journal_position SET cursor='invalid-casper-test-cursor'")
    conn.commit()
    poll()
    assert conn.execute(
        "SELECT count(*) FROM activity WHERE event='journal.cursor_reset'"
    ).fetchone()[0] == 1
    assert conn.execute(
        "SELECT count(*) FROM journal_entries WHERE message LIKE ?", (f"%{marker}%",)
    ).fetchone()[0] == 2
    print("PASS journal resume, deduplication, invalid-cursor fallback, redaction, grouping", flush=True)

    nobody = pwd.getpwnam("nobody")
    unprivileged_state = root / "unprivileged-state"
    unprivileged_state.mkdir(mode=0o700)
    os.chown(unprivileged_state, nobody.pw_uid, nobody.pw_gid)
    prefix = ["runuser", "-u", "nobody", "--"]
    status = poll(state_dir=unprivileged_state, prefix=prefix)
    assert any("Journal coverage unavailable" in w for w in status["sample"]["warnings"])
    assert not status["healthy"]
    prefix = ["runuser", "-u", "nobody", "-g", "systemd-journal", "--"]
    status = poll(state_dir=unprivileged_state, prefix=prefix)
    assert not any("Journal coverage unavailable" in w for w in status["sample"]["warnings"])
    print("PASS unprivileged service reads and journal permission reporting", flush=True)

    # Fresh process and default 30s interval, with a >1 MiB journal backlog.
    fixture("/usr/bin/sleep infinity")
    run(["systemd-cat", "-t", "casper-validation-load", "-p", "info"],
        input="".join(f"bounded-load {i} {'x' * 2048}\n" for i in range(600)))
    resource_config = root / "default-config.yaml"
    resource_config.write_text("{}\n")

    def measure(label, iterations):
        report = root / f"resources-{label}.txt"
        run([
            "/usr/bin/time", "-f", "%e %U %S %M", "-o", str(report),
            str(binary), "--config", str(resource_config),
            "--state", str(root / "resource-state"), "start", "--iterations", str(iterations),
        ])
        elapsed, user, system, rss_kib = map(float, report.read_text().split())
        cpu_percent = 100 * (user + system) / elapsed
        print(f"{label}: {elapsed:.2f}s, {rss_kib / 1024:.2f} MiB peak RSS, "
              f"{cpu_percent:.3f}% of one CPU (parent and child CPU time)", flush=True)
        return rss_kib, cpu_percent

    # Backlog draining is reported, not gated; the PRD target is idle cost.
    backlog_rss, _ = measure("backlog", 3)
    idle_rss, idle_cpu = measure("idle", 4)
    assert max(backlog_rss, idle_rss) * 1024 < 50_000_000
    assert idle_cpu < 1, idle_cpu
    print("PASS idle resources under PRD targets", flush=True)
    print(f"Validation state and report: {root}", flush=True)
finally:
    run(["systemctl", "stop", unit_name], check=False)
    unit_path.unlink()
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "reset-failed", unit_name], check=False)
