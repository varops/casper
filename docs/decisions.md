# Confirmed product decisions

Date: 2026-11-29.

These decisions supersede conflicting proposals in the original PRD.

1. Product, executable, and repository name: **Casper** (`casper`), the friendly
   ghost in the machine. Repository: `automazeio/casper`, private.
2. Oscar source: https://gitlab.com/ArkHost/oscar-agent. Adopt useful source as
   an independently maintained starting point, not a continuously synced fork.
3. Start with a working discovery → monitoring → SQLite incidents → CLI
   vertical slice. Continue toward the full MVP in subsequent milestones.
4. V1 unattended operation is recommendation-only. No incident-driven execution.
   Explicit user requests allow general shell changes, like a coding agent.
   Interactive execution must be isolated from the unattended agent's tool set.
   Authentication, exact-command approvals, audit records, timeouts, protected
   credentials/state, and recovery verification remain requirements.
5. Initial inference adapters: OpenAI-compatible endpoints and Anthropic.
6. Validate as much as possible in Docker. A disposable Linux VM will follow.
7. Oscar's source license is MIT, but Casper is not required to use MIT for new
   work. Preserve inherited notices. Casper's top-level license remains undecided.

## First-milestone boundaries

No inference, gateway, arbitrary diagnostics, or execution is wired into the
first milestone. Provider/source adoption is preparatory, not evidence of
working AI integration. This milestone can monitor without inference credentials.
That is an incremental delivery choice, not a removal of the final AI requirement.

Resource readings in Docker describe the kernel/filesystem view visible inside
the container, not necessarily the Docker host or the container's cgroup quota.
The Linux VM will be the host-monitoring validation environment.
