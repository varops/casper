# Confirmed product decisions

Date: 2026-11-29.

These decisions supersede conflicting proposals in the original PRD.

1. Product, executable, and repository name: **Casper** (`casper`), the friendly
   ghost in the machine. Repository: `varops/casper`, private.
2. Adopt an existing MIT-licensed Rust agent harness (Copyright ArkHost) as an
   independently maintained starting point, not a continuously synced fork.
3. Start with a working discovery → monitoring → SQLite incidents → CLI
   vertical slice. Continue toward the full MVP in subsequent milestones.
4. V1 unattended operation is recommendation-only. No incident-driven execution.
   Explicit user requests allow general shell changes, like a coding agent.
   Interactive execution must be isolated from the unattended agent's tool set.
   Authentication, exact-command approvals, audit records, timeouts, protected
   credentials/state, and recovery verification remain requirements.
5. Initial inference adapters: OpenAI-compatible endpoints and Anthropic.
6. Validate as much as possible in Docker. A disposable Linux VM will follow.
7. The adopted harness is MIT-licensed, but Casper is not required to use MIT
   for new work. Preserve the inherited notice (LICENSE-MIT). Casper's own code
   is licensed under Apache-2.0 (decided 2026-11-29).

## First-milestone boundaries

No inference, gateway, arbitrary diagnostics, or execution is wired into the
first milestone. Provider/source adoption is preparatory, not evidence of
working AI integration. This milestone can monitor without inference credentials.
That is an incremental delivery choice, not a removal of the final AI requirement.

Resource readings in Docker describe the kernel/filesystem view visible inside
the container, not necessarily the Docker host or the container's cgroup quota.
The Linux VM will be the host-monitoring validation environment.

## Harness features (2026-11-29)

8. Keep every provider option, including subscription sign-in (OAuth, e.g.
   ChatGPT/Codex), Claude Code as the model, AWS Bedrock, Google Vertex,
   OpenCode routing (`affinity`), the models.dev catalogue, failover and rate
   limiting. Users already pay for these.
9. Keep from the agent core: helper agents (`task`, `background`, `stall`),
   `clarify` (chat sessions only), the persona part of `identity` (for
   Casper's SRE instructions), tool search, compression, cost, and redaction.
10. Remove: mixture of agents (`moa`), side questions and goals (`side`),
    verify-after-code-edits (`verify`), external memory providers
    (`memory_provider`), image handling (`vision`), and project-file loading
    (`AGENTS.md`, `CLAUDE.md`, …) from `identity`.
11. Bring in from the harness source: tools (user-requested shell sessions),
    gateway (chat access control, bound approvals, delivery ledger), state
    (conversation storage), and cron (scheduled assessments and digests), as
    `casper-*` crates. Consider MCP, skills, and learning later.
12. The persona is built in and compiled into Casper. `SOUL.md` is not read,
    so files on a monitored host cannot change the agent's instructions.
13. The repository lives in the VarOps organisation (`varops/casper`). Asked
    who or what it is, the agent says it is "Casper by VarOps".
14. Copyright holder: VarOps LLC (NOTICE). The upstream project's name is
    removed from code, docs, crate names, file names, wire identifiers
    (user agent, OAuth originator, MCP server name), environment variables
    (`CASPER_*`), and home paths (`~/.casper`). Only the ArkHost MIT copyright
    and license text remain, as the license requires. The `vision_analyze`
    approval gate and alias are removed.
15. Ladybug is a separate, unrelated project. Casper has no Ladybug
    integration, now or on the roadmap; this supersedes PRD section 17 and
    the v0.5 roadmap entry. Generic outbound webhooks and MCP stay planned.
