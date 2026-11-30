#!/usr/bin/env python3
"""Exercise Docker monitoring only on an authorized disposable Linux VM.

Usage: python3 validate-docker-vm.py /path/to/linux/casper
Requires root, Docker, and a read-only docker-socket-proxy listening on
127.0.0.1:2375 that rejects POST. Casper runs as `nobody`, without Docker
socket access. Creates and removes only `casper-fixture-*` containers.
"""
import json
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time

assert sys.platform == "linux", "requires the authorized disposable Linux VM"
PROXY = "http://127.0.0.1:2375"
root = Path(tempfile.mkdtemp(prefix="casper-docker-validation-"))
root.chmod(0o755)
binary = root / "casper"
shutil.copyfile(sys.argv[1], binary)
binary.chmod(0o755)
nobody = pwd.getpwnam("nobody")


def run(args, *, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=300)


def as_nobody(*args, config, state, check=True):
    return run(["runuser", "-u", "nobody", "--", str(binary), "--config", str(config),
                "--state", str(state), "--json", *args], check=check)


def make_state(name):
    state = root / name
    state.mkdir(mode=0o700)
    import os
    os.chown(state, nobody.pw_uid, nobody.pw_gid)
    return state


def write_config(name, interval="2s"):
    path = root / name
    path.write_text(
        f"monitoring:\n  interval: {interval}\n  thresholds:\n"
        "    cpu: 100\n    memory: 100\n    disk: 100\n    inodes: 100\n"
        "services:\n  enabled: false\njournal:\n  enabled: false\n"
        "network:\n  enabled: false\n"
        f"docker:\n  read_only_proxy_url: {PROXY}\n  timeout: {'5s' if interval == '30s' else '1s'}\n")
    path.chmod(0o644)
    return path


def docker(*args, check=True):
    return run(["docker", *args], check=check)


def cleanup():
    names = docker("ps", "-aq", "--filter", "name=casper-fixture-").stdout.split()
    if names:
        docker("rm", "-f", *names)


def flatten(incidents):
    for incident in incidents:
        yield incident
        yield from flatten(incident.get("related_incidents", []))


assert run(["runuser", "-u", "nobody", "--", "test", "-r", "/var/run/docker.sock"],
           check=False).returncode != 0, "nobody must not reach the Docker socket"
assert run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST",
            f"{PROXY}/v1.44/containers/casper-proxy/stop"]).stdout == "403"
cleanup()
docker("pull", "-q", "alpine:3")
# Synthetic redaction probes, assembled at runtime: no credential-shaped
# literal exists in the repository, and these are not real secrets.
probes = {name: f"{name}-synthetic123" for name in ("env", "label", "log", "exit")}
docker("run", "-d", "--name", "casper-fixture-health", "-e", f"API_TOKEN={probes['env']}",
       "--label", f"secret={probes['label']}", "--health-cmd", "test -f /tmp/ok",
       "--health-interval", "1s", "--health-retries", "1", "--health-start-period", "0s",
       "alpine:3", "sh", "-c", f"echo 'health failed token={probes['log']}'; sleep infinity")
docker("run", "-d", "--name", "casper-fixture-exit", "alpine:3", "sh", "-c",
       f"echo 'fatal password={probes['exit']}'; exit 3")
docker("run", "-d", "--name", "casper-fixture-loop", "--restart", "always", "alpine:3",
       "sh", "-c", "echo crash; sleep 0.5; exit 1")
time.sleep(4)

config = write_config("config.yaml")
state = make_state("state")
as_nobody("start", "--iterations", "5", config=config, state=state)
incidents = list(flatten(json.loads(as_nobody("incidents", config=config, state=state).stdout)))
by_name = {}
containers = json.loads(as_nobody("inventory", config=config, state=state).stdout)["containers"]
ids = {c["name"]: c["id"] for c in containers}
for incident in incidents:
    by_name[incident["metric"]] = incident
health_key = f"container:state:{ids['/casper-fixture-health']}"
exit_key = f"container:state:{ids['/casper-fixture-exit']}"
# Docker's restart back-off may slow increments below one per poll; the
# restarting/exited state still identifies the loop.
loop_key = f"container:state:{ids['/casper-fixture-loop']}"
for key in (health_key, exit_key, loop_key):
    assert by_name.get(key, {}).get("status") == "awaiting_recovery", (key, incidents)
assert by_name[exit_key]["evidence"]["container"]["exit_code"] == 3
history = as_nobody("history", config=config, state=state).stdout
assert "container.restarted" in history
health = next(c for c in containers if c["name"] == "/casper-fixture-health")
assert health["logs"] and "[REDACTED]" in health["logs"][0], health
stored = b"".join((state / f).read_bytes() for f in ("casper.db", "casper.db-wal")
                  if (state / f).exists())
for secret in probes.values():
    assert secret.encode() not in stored, secret
print("PASS detection: unhealthy, non-zero exit, restart loop; secrets not retained", flush=True)

# Proxy outage: unknown coverage, no recovery.
docker("exec", "casper-fixture-health", "touch", "/tmp/ok")
docker("stop", "casper-proxy")
as_nobody("start", "--iterations", "3", config=config, state=state)
status = json.loads(as_nobody("status", config=config, state=state).stdout)
assert "Docker proxy coverage unavailable" in json.dumps(status["sample"]["warnings"])
assert as_nobody("health", config=config, state=state, check=False).returncode == 2
incidents = {i["metric"]: i for i in flatten(json.loads(
    as_nobody("incidents", config=config, state=state).stdout))}
assert incidents[health_key]["status"] == "awaiting_recovery"
docker("start", "casper-proxy")
time.sleep(3)
print("PASS proxy outage stays unknown and proves no recovery", flush=True)

# A removed container is absent, not recovered. A fixed container recovers.
docker("rm", "-f", "casper-fixture-exit", "casper-fixture-loop")
as_nobody("start", "--iterations", "5", config=config, state=state)
incidents = {i["metric"]: i for i in flatten(json.loads(
    as_nobody("incidents", config=config, state=state).stdout))}
assert incidents[health_key]["status"] == "resolved", incidents[health_key]
assert incidents[exit_key]["status"] == "awaiting_recovery"
assert incidents[loop_key]["status"] == "awaiting_recovery"
print("PASS verified health recovery; removed containers never prove recovery", flush=True)

# Fresh process at the default 30s interval with a small healthy fleet.
cleanup()
for i in range(8):
    docker("run", "-d", "--name", f"casper-fixture-idle-{i}", "alpine:3", "sleep", "infinity")
idle_config = write_config("idle.yaml", "30s")
idle_state = make_state("idle-state")
timing = make_state("idle-timing") / "idle.time"
result = run(["runuser", "-u", "nobody", "--", "/usr/bin/time", "-f", "%e %U %S %M",
              "-o", str(timing), str(binary), "--config", str(idle_config), "--state",
              str(idle_state), "--json", "start", "--iterations", "3"])
elapsed, user, system, rss = map(float, timing.read_text().split())
report = {"containers": 9, "elapsed_s": elapsed,
          "cpu_percent": 100 * (user + system) / elapsed, "rss_mib": rss / 1024}
assert result.stdout == "", result.stdout
assert report["cpu_percent"] < 1 and report["rss_mib"] < 50, report
assert json.loads(as_nobody("health", config=idle_config, state=idle_state).stdout)["healthy"]
cleanup()
print(json.dumps({"result": "PASS", "idle": report, "state": str(root)}, indent=2))
