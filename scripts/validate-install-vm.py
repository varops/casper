#!/usr/bin/env python3
"""Run only on an authorized disposable Linux VM, as root.

Usage: python3 scripts/validate-install-vm.py /absolute/path/to/casper
Exercises the real installer and systemd unit from this distribution. Refuses
an existing installation. Uninstalls in finally; keeps config/state/account,
matching the uninstall contract. Save needed data before reusing this VM.
"""
import json
import os
from pathlib import Path
import pwd
import sqlite3
import subprocess
import sys
import time
import uuid

BASE = Path(__file__).resolve().parent.parent
CONFIG = Path("/etc/casper/config.yaml")
ENV = Path("/etc/casper/casper.env")
STATE = Path("/var/lib/casper")
BINARY = Path("/usr/local/bin/casper")
UNIT = Path("/etc/systemd/system/casper.service")


def run(args, check=True, **kwargs):
    return subprocess.run(
        [str(a) for a in args], capture_output=True, text=True,
        check=check, timeout=60, **kwargs,
    )


def wait_for(predicate, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.25)
    raise AssertionError("condition did not become true before timeout")


def property_value(name):
    return run(["systemctl", "show", "casper.service", f"--property={name}", "--value"]).stdout.strip()


def db_query(sql):
    if not (STATE / "casper.db").exists():
        return []
    with sqlite3.connect(f"file:{STATE}/casper.db?mode=ro", uri=True) as db:
        return db.execute(sql).fetchall()


def cli(*args):
    # Unlike sudo -u, a transient systemd unit loads the protected env file.
    return json.loads(run([
        "systemd-run", "--quiet", "--pipe", "--wait", "--collect",
        "--uid=casper", "--gid=casper", "--property=EnvironmentFile=/etc/casper/casper.env",
        BINARY, "--config", CONFIG, "--state", STATE, "--json", *args,
    ]).stdout)


def config(memory=100, interval="${CASPER_TEST_INTERVAL}"):
    CONFIG.write_text(
        f"monitoring:\n  interval: {interval}\n  thresholds:\n"
        f"    cpu: 100\n    memory: {memory}\n    disk: 100\n    inodes: 100\n"
        "storage:\n  diagnostic_retention: ${CASPER_TEST_RETENTION}\n"
        "journal:\n  initial_lookback: 1m\n"
    )


assert sys.platform == "linux" and os.geteuid() == 0
assert len(sys.argv) == 2 and Path(sys.argv[1]).is_absolute()
for path in (BINARY, UNIT, CONFIG.parent, STATE, Path("/usr/share/doc/casper")):
    assert not path.exists() and not path.is_symlink(), f"existing installation: {path}"
assert run(["getent", "passwd", "casper"], check=False).returncode != 0, "existing account"

installed = False
try:
    # Refusal paths must not overwrite an unmanaged binary or follow a symlink.
    BINARY.symlink_to(sys.argv[1])
    try:
        assert run(["sh", BASE / "scripts/install.sh", sys.argv[1]], check=False).returncode != 0
        assert BINARY.is_symlink()
    finally:
        BINARY.unlink()
    BINARY.write_text("unmanaged installation fixture\n")
    try:
        assert run(["sh", BASE / "scripts/install.sh", sys.argv[1]], check=False).returncode != 0
        assert BINARY.read_text() == "unmanaged installation fixture\n"
    finally:
        BINARY.unlink()
    assert run(["runuser", "-u", "nobody", "--", "sh", BASE / "scripts/install.sh",
                sys.argv[1]], check=False).returncode != 0
    print("PASS symlink/unmanaged target and non-root installation refusal", flush=True)

    result = run(["sh", BASE / "scripts/install.sh", sys.argv[1]])
    installed = True
    assert "Journal access not granted" in result.stdout
    assert property_value("ActiveState") == "inactive"
    user = pwd.getpwnam("casper")
    assert user.pw_uid != 0 and user.pw_gid != 0 and user.pw_shell.endswith("nologin")
    assert CONFIG.stat().st_uid == 0 and CONFIG.stat().st_mode & 0o777 == 0o640
    assert ENV.stat().st_uid == 0 and ENV.stat().st_mode & 0o777 == 0o600
    assert STATE.stat().st_uid == user.pw_uid and STATE.stat().st_mode & 0o777 == 0o700
    assert run(["runuser", "-u", "casper", "--", "test", "-r", ENV], check=False).returncode != 0
    assert run(["runuser", "-u", "casper", "--", "test", "-w", CONFIG], check=False).returncode != 0
    run(["systemd-analyze", "verify", UNIT])
    print("PASS offline install, dedicated identity, private files, protected credentials, valid unit", flush=True)

    CONFIG.write_text("monitoring:\n  interval: ${CASPER_TEST_UNSET_INTERVAL}\n")
    assert run(["systemctl", "start", "casper.service"], check=False).returncode != 0
    assert property_value("MainPID") == "0"
    run(["systemctl", "stop", "casper.service"])
    run(["systemctl", "reset-failed", "casper.service"], check=False)
    print("PASS missing EnvironmentFile variable prevents monitoring startup", flush=True)

    # Existing files survive reinstall exactly; journal access is explicit.
    ENV.write_text("CASPER_TEST_INTERVAL=1s\nCASPER_TEST_RETENTION=72h\n")
    config()
    before_config, before_env = CONFIG.read_bytes(), ENV.read_bytes()
    run(["sh", BASE / "scripts/install.sh", sys.argv[1], "--start", "--journal-access"])
    assert CONFIG.read_bytes() == before_config and ENV.read_bytes() == before_env
    wait_for(lambda: bool(db_query("SELECT timestamp FROM samples LIMIT 1")))
    status = cli("status")
    assert status["sample"]["services"] is not None
    assert not any("Journal coverage unavailable" in w for w in status["sample"]["warnings"])
    pid = int(property_value("MainPID"))
    proc_status = Path(f"/proc/{pid}/status").read_text()
    assert f"Uid:\t{user.pw_uid}\t{user.pw_uid}" in proc_status
    assert "CapEff:\t0000000000000000" in proc_status
    assert "NoNewPrivs:\t1" in proc_status
    assert property_value("ProtectSystem") == "strict"
    assert property_value("KillMode") == "control-group"
    print("PASS EnvironmentFile substitution, explicit journal access, unprivileged sandbox", flush=True)

    marker = f"casper-install-{uuid.uuid4().hex}"
    run(["logger", "-p", "user.err", "-t", "casper-install-validation", marker])
    wait_for(lambda: bool(db_query(f"SELECT 1 FROM journal_entries WHERE message='{marker}'")))
    config(0)
    run(["systemctl", "restart", "casper.service"])
    wait_for(lambda: bool(db_query("SELECT id FROM incidents WHERE metric='memory'")))
    incident_id = db_query("SELECT id FROM incidents WHERE metric='memory'")[0][0]
    # SIGKILL exercises systemd's on-failure restart, not an explicit restart.
    pid = int(property_value("MainPID"))
    run(["systemctl", "kill", "--kill-whom=main", "--signal=KILL", "casper.service"])
    wait_for(lambda: int(property_value("MainPID")) not in (0, pid))
    wait_for(lambda: cli("incident", incident_id)["status"] == "awaiting_recovery")
    assert len(db_query("SELECT id FROM incidents WHERE metric='memory'")) == 1
    assert int(property_value("NRestarts")) >= 1
    print("PASS real journal ingestion, sustained incident, crash restart and incident restoration", flush=True)

    before_config, before_env = CONFIG.read_bytes(), ENV.read_bytes()
    pid = int(property_value("MainPID"))
    run(["sh", BASE / "scripts/install.sh", sys.argv[1]])
    assert int(property_value("MainPID")) not in (0, pid)
    assert CONFIG.read_bytes() == before_config and ENV.read_bytes() == before_env
    assert cli("incident", incident_id)["id"] == incident_id
    config()
    run(["systemctl", "restart", "casper.service"])
    wait_for(lambda: cli("incident", incident_id)["status"] == "resolved")
    print("PASS live upgrade preserves configuration, credentials and incidents; verified recovery", flush=True)

    # Measure installed monitoring at the default interval from a fresh process.
    # Controlled test restarts would otherwise hit the shipped 5-start/60s
    # crash-loop guard. Keep that guard intact; reset only the test counter.
    run(["systemctl", "reset-failed", "casper.service"], check=False)
    config(interval="30s")
    begin = time.monotonic()
    run(["systemctl", "restart", "casper.service"])
    pid = int(property_value("MainPID"))
    ticks = os.sysconf("SC_CLK_TCK")
    def usage():
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return sum(int(fields[i]) for i in (11, 12, 13, 14)) / ticks
    peak_rss = 0
    while time.monotonic() - begin < 95:
        assert int(property_value("MainPID")) == pid, "daemon restarted while measuring"
        values = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
        peak_rss = max(peak_rss, int(values["VmHWM"].split()[0]) * 1024)
        time.sleep(1)
    elapsed = time.monotonic() - begin
    cpu = 100 * usage() / elapsed
    assert peak_rss < 50_000_000, peak_rss
    assert cpu < 1, cpu
    print(f"PASS installed default-interval idle resources: {cpu:.3f}% CPU, "
          f"{peak_rss / 1024 / 1024:.2f} MiB RSS over {elapsed:.1f}s", flush=True)

    run(["systemctl", "stop", "casper.service"])
    assert property_value("ActiveState") == "inactive"
    assert property_value("Result") == "success"
    assert not Path(f"/proc/{pid}").exists()
    before_config, before_env = CONFIG.read_bytes(), ENV.read_bytes()
    before_state = (STATE / "casper.db").read_bytes()
    # Uninstall must not remove unrelated files added to the docs directory.
    extra = Path("/usr/share/doc/casper/local-note.txt")
    extra.write_text("local operator note\n")
    run(["sh", BASE / "scripts/uninstall.sh"])
    installed = False
    assert not BINARY.exists() and not UNIT.exists()
    assert not Path("/etc/systemd/system/multi-user.target.wants/casper.service").exists()
    assert CONFIG.read_bytes() == before_config and ENV.read_bytes() == before_env
    assert (STATE / "casper.db").read_bytes() == before_state
    assert extra.read_text() == "local operator note\n"
    assert pwd.getpwnam("casper").pw_uid == user.pw_uid
    assert run(["sh", BASE / "scripts/uninstall.sh"], check=False).returncode != 0
    print("PASS graceful shutdown and uninstall preserve data, account, credentials and local files", flush=True)

    run(["sh", BASE / "scripts/install.sh", sys.argv[1]])
    installed = True
    assert CONFIG.read_bytes() == before_config and ENV.read_bytes() == before_env
    assert (STATE / "casper.db").read_bytes() == before_state
    assert extra.read_text() == "local operator note\n"
    assert pwd.getpwnam("casper").pw_uid == user.pw_uid
    run(["sh", BASE / "scripts/uninstall.sh"])
    installed = False
    print("PASS reinstall reuses preserved identity/data and keeps operator documentation", flush=True)
finally:
    if installed:
        run(["sh", BASE / "scripts/uninstall.sh"], check=False)
