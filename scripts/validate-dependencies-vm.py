#!/usr/bin/env python3
"""Exercise external dependency checks only on an authorized disposable Linux VM.

Usage: python3 validate-dependencies-vm.py /path/to/linux/casper
Requires root, outbound network, and iptables. Temporarily inserts one REJECT
rule for TCP to 1.1.1.1:53 and always removes it. Casper runs as `nobody`.
"""
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile

assert sys.platform == "linux", "requires the authorized disposable Linux VM"
root = Path(tempfile.mkdtemp(prefix="casper-dependency-validation-"))
root.chmod(0o755)
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o755)
nobody = pwd.getpwnam("nobody")
RULE = ["OUTPUT", "-d", "1.1.1.1", "-p", "tcp", "--dport", "53", "-j", "REJECT",
        "--reject-with", "tcp-reset"]


def run(args, *, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=300)


def private_dir(name):
    path = root / name
    path.mkdir(mode=0o700)
    os.chown(path, nobody.pw_uid, nobody.pw_gid)
    return path


def write_config(name, checks, interval="5s"):
    path = root / name
    path.write_text("\n".join([
        "monitoring:", f"  interval: {interval}",
        "  thresholds: {cpu: 100, memory: 100, disk: 100, inodes: 100}",
        "services: {enabled: false}", "journal: {enabled: false}",
        "network: {enabled: false}", "dependencies:", "  timeout: 3s", "  checks:",
        *(f"    - {json.dumps(c)}" for c in checks)]) + "\n")
    path.chmod(0o644)
    return path


def casper(config, state, *args, check=True):
    return run(["runuser", "-u", "nobody", "--", str(binary), "--config", str(config),
                "--state", str(state), "--json", *args], check=check)


def incidents(config, state):
    return {i["metric"]: i for i in json.loads(casper(config, state, "incidents").stdout)}


checks = [
    {"name": "resolver-tcp", "kind": "tcp", "target": "1.1.1.1:53"},
    {"name": "example", "kind": "http", "target": "https://example.com/"},
    {"name": "github", "kind": "statuspage",
     "target": "https://www.githubstatus.com/api/v2/status.json"},
    {"name": "blackhole", "kind": "tcp", "target": "192.0.2.1:443"},
]
config = write_config("config.yaml", checks)
state = private_dir("state")
casper(config, state, "start", "--iterations", "2")
current = {c["name"]: c for c in json.loads(
    casper(config, state, "status").stdout)["sample"]["dependencies"]}
assert current["resolver-tcp"]["ok"] is True, current
assert current["example"]["ok"] is True and current["example"]["status_code"] == 200, current
assert current["github"]["indicator"] is not None, current
assert current["blackhole"]["ok"] is False and current["blackhole"]["error"] == "timeout"
assert current["blackhole"]["latency_ms"] <= 3500, current
assert set(incidents(config, state)) == {"dependency:blackhole"}
print(f"PASS real TCP/HTTPS/status page checks; github indicator "
      f"{current['github']['indicator']}; unroutable target times out", flush=True)

run(["iptables", "-I", *RULE])
try:
    # A first poll within one interval of the previous run is skipped.
    casper(config, state, "start", "--iterations", "3")
    found = incidents(config, state)["dependency:resolver-tcp"]
    assert found["status"] == "awaiting_recovery"
    assert found["evidence"]["check"]["error"] == "connect", found
finally:
    run(["iptables", "-D", *RULE])
casper(config, state, "start", "--iterations", "3")
assert incidents(config, state)["dependency:resolver-tcp"]["status"] == "resolved"
print("PASS firewall rejection detected, verified recovery after rule removal", flush=True)

idle_checks = [{"name": f"local-{i}", "kind": "tcp", "target": "1.1.1.1:53"} for i in range(8)]
idle_checks += [{"name": f"web-{i}", "kind": "http", "target": "https://example.com/"}
                for i in range(8)]
idle_config = write_config("idle.yaml", idle_checks, "30s")
idle_state = private_dir("idle-state")
timing = private_dir("timing") / "idle.time"
result = run(["runuser", "-u", "nobody", "--", "/usr/bin/time", "-f", "%e %U %S %M",
              "-o", str(timing), str(binary), "--config", str(idle_config), "--state",
              str(idle_state), "--json", "start", "--iterations", "3"])
elapsed, user, system, rss = map(float, timing.read_text().split())
report = {"checks": 16, "elapsed_s": elapsed,
          "cpu_percent": 100 * (user + system) / elapsed, "rss_mib": rss / 1024}
assert result.stdout == "", result.stdout
assert report["cpu_percent"] < 1 and report["rss_mib"] < 50, report
print(json.dumps({"result": "PASS", "idle": report, "state": str(root)}, indent=2))
