#!/usr/bin/env python3
"""Exercise application-file tails only on an authorized disposable Linux VM.

Usage: python3 validate-application-logs-vm.py /path/to/linux/casper
Creates fixtures and private state in one temporary directory. Keeps evidence
and fresh-process resource reports there. Does not modify host services.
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

assert sys.platform == "linux", "requires the authorized disposable Linux VM"
root = Path(tempfile.mkdtemp(prefix="casper-file-validation-"))
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o755)
config = root / "config.yaml"
state = root / "state"
log = root / "worker.log"


def run(args, *, check=True, **kwargs):
    return subprocess.run(args, check=check, capture_output=True, text=True,
                          timeout=180, **kwargs)


def command(*args, config_file=config, state_dir=state):
    return [str(binary), "--config", str(config_file), "--state",
            str(state_dir), "--json", *args]


def casper(*args, **kwargs):
    return run(command(*args, **kwargs))


def data(*args, **kwargs):
    return json.loads(casper(*args, **kwargs).stdout)


def poll():
    casper("start", "--once")


config.write_text(
    "monitoring:\n  interval: 1s\n  thresholds:\n"
    "    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n"
    "services:\n  enabled: false\njournal:\n  enabled: false\n"
    "network:\n  enabled: false\napplication_logs:\n"
    "  max_lines_per_poll: 1\n  sources:\n"
    f"    - name: worker\n      path: {log}\n      format: text\n"
    "      error_pattern: '^ERROR'\n"
)
log.write_text("ERROR worker 123 token=synthetic123\n"
               "ERROR worker 456 token=synthetic456\npartial")
poll()
poll()
assert len(data("logs", "--errors")) == 2
assert len(data("logs", "--groups")) == 1
assert "synthetic" not in json.dumps(data("logs"))
poll()
assert len(data("logs")) == 2, "restart duplicated already consumed lines"
with log.open("a") as file:
    file.write("\nold-one\nold-two\n")
poll()
log.rename(root / "worker.log.1")
log.write_text("new-generation\n")
for _ in range(6):
    poll()
messages = [entry["message"] for entry in data("logs")]
assert messages[:3] == ["new-generation", "old-two", "old-one"], messages
log.write_text("copytruncate-and-regrow-is-longer-than-the-prior-offset\n")
poll()
assert any("truncated" in warning for warning in data("status")["sample"]["warnings"])
assert data("logs")[0]["message"].startswith("copytruncate")
log.unlink()
(root / "worker.log.1").unlink()
poll()
assert any("unavailable" in warning for warning in data("status")["sample"]["warnings"])
assert run(command("health"), check=False).returncode == 2
os.mkfifo(log)
poll()
assert any("unavailable" in warning for warning in data("status")["sample"]["warnings"])
log.unlink()
log.symlink_to("/dev/null")
poll()
assert any("unavailable" in warning for warning in data("status")["sample"]["warnings"])
log.unlink()
log.write_text("ERROR token=synthetic789 " + "x" * 140000 + "\nERROR after-oversized\n")
for _ in range(4):
    poll()
assert data("logs")[0]["message"] == "ERROR after-oversized"
assert "synthetic789" not in json.dumps(data("logs"))
if os.geteuid() == 0:
    root.chmod(0o755)
    nobody = pwd.getpwnam("nobody")
    permission_state = root / "permission-state"
    permission_state.mkdir(mode=0o700)
    os.chown(permission_state, nobody.pw_uid, nobody.pw_gid)
    log.chmod(0o000)
    run(["runuser", "-u", "nobody", "--",
         *command("start", "--once", state_dir=permission_state)])
    result = run(["runuser", "-u", "nobody", "--",
                  *command("status", state_dir=permission_state)])
    assert any("unavailable" in warning
               for warning in json.loads(result.stdout)["sample"]["warnings"])
    log.chmod(0o600)
with sqlite3.connect(state / "casper.db") as conn:
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    position = conn.execute("SELECT data FROM file_positions").fetchone()[0]
    assert "synthetic" not in position

# File error-rate incidents: initial backlog is not a burst; new appends are.
rate_config = root / "rate.yaml"
rate_state = root / "rate-state"
rate_log = root / "rate.log"
rate_config.write_text(
    "monitoring:\n  interval: 1s\n  thresholds:\n"
    "    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n"
    "services:\n  enabled: false\njournal:\n  enabled: false\n"
    "  error_window: 5s\n  errors_per_window: 3\n"
    "network:\n  enabled: false\napplication_logs:\n  sources:\n"
    f"    - name: rate\n      path: {rate_log}\n      error_pattern: '^ERROR'\n"
)
rate_log.write_text("ERROR historical\n" * 50)
casper("start", "--once", config_file=rate_config, state_dir=rate_state)
assert data("incidents", config_file=rate_config, state_dir=rate_state) == []
with rate_log.open("a") as file:
    file.write("ERROR new-1\nERROR new-2\nERROR new-3\n")
casper("start", "--once", config_file=rate_config, state_dir=rate_state)
incidents = data("incidents", config_file=rate_config, state_dir=rate_state)
assert [(i["metric"], i["status"]) for i in incidents] == [("file:rate", "awaiting_recovery")], incidents
casper("start", "--iterations", "10", config_file=rate_config, state_dir=rate_state)
incidents = data("incidents", config_file=rate_config, state_dir=rate_state)
assert incidents[0]["status"] == "resolved", incidents
print("PASS file error-rate detection ignores initial backlog, verified recovery", flush=True)
# Three fresh processes: maximum byte budget, maximum line count, then idle at
# the default 30s polling interval with all 16 configured file sources.
resource_config = root / "resources.yaml"
sources = [root / f"resource-{i}.log" for i in range(16)]
resource_config.write_text(
    "monitoring:\n  thresholds:\n"
    "    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n"
    "application_logs:\n  max_bytes_per_poll: 1048576\n"
    "  max_lines_per_poll: 5000\n  sources:\n" +
    "".join(f"    - name: source-{i:057d}\n      path: {path}\n"
            "      error_pattern: '^ERROR'\n" for i, path in enumerate(sources))
)
reports = {}


def measure(label, *args):
    output = root / f"{label}.time"
    measured_state = root / f"{label}-state"
    result = run(["/usr/bin/time", "-f", "%e %U %S %M", "-o", str(output),
                  *command("start", *args, config_file=resource_config,
                           state_dir=measured_state)])
    elapsed, user, system, rss = map(float, output.read_text().split())
    report = {"elapsed_s": elapsed, "cpu_percent": 100 * (user + system) / elapsed,
              "rss_mib": rss / 1024}
    assert report["rss_mib"] < 50, report
    assert result.stdout == "", "healthy resource fixture emitted incidents"
    reports[label] = report
    return measured_state


for source in sources:
    source.write_text(("ERROR " + "x" * 2000 + "\n") * 100)
byte_state = measure("maximum_bytes", "--once")
with sqlite3.connect(byte_state / "casper.db") as conn:
    assert conn.execute("SELECT count(*) FROM journal_entries WHERE source LIKE 'file:%'").fetchone()[0] == 512
for source in sources:
    source.write_text("ERROR\n" * 1000)
line_state = measure("maximum_lines", "--once")
with sqlite3.connect(line_state / "casper.db") as conn:
    assert conn.execute("SELECT count(*) FROM journal_entries WHERE source LIKE 'file:%'").fetchone()[0] == 4992
for source in sources:
    source.write_text("")
measure("idle_16_sources", "--iterations", "3")
assert reports["idle_16_sources"]["cpu_percent"] < 1, reports
print(json.dumps({"result": "PASS", "resources": reports, "state": str(root)}, indent=2))
