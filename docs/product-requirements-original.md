# Caspar – Product requirements document

**Version:** 0.1  
**Status:** Proposed  
**Category:** Resident SRE agent  
**Distribution:** Open source, self-hosted  
**Target platform:** Linux (x86-64 and ARM64)  
**Tagline:** Install an SRE, not another monitoring tool.

## 1. Executive summary

Caspar is an autonomous, resident SRE agent installed directly on Linux servers. It continuously monitors infrastructure, applications, logs and external dependencies, investigates anomalies, diagnoses incidents, proposes remediation and executes authorized solutions.

Unlike traditional monitoring tools that collect metrics and report problems, Caspar takes responsibility for investigating and resolving operational issues. It operates silently when everything is healthy and communicates through existing channels when something requires attention. It has no dedicated graphical interface, requires no centralized infrastructure and is distributed as a self-contained native binary.

## 2. Problem statement

Infrastructure monitoring is a mature commodity. Monitoring typically ends where operational work begins: someone must investigate, correlate evidence, identify root causes, determine whether intervention is necessary, implement a solution and verify recovery.

This creates alert fatigue, unnecessary intervention during external outages, repeated investigations, dependence on human availability, fragmented operational knowledge and disproportionate operational overhead. Caspar addresses the gap between detecting a problem and resolving it.

## 3. Product vision

Every server should have a resident SRE that understands its environment, continuously looks after it and takes responsibility for its operational health. Installing Caspar should feel more like hiring an SRE than configuring a monitoring product.

### 3.1 Product principles

1. **Action over observation.** Monitoring is a means to an end.
2. **Silence by default.** Healthy operations require no notifications or activity entries.
3. **Incidents over alerts.** Correlate related symptoms.
4. **Evidence over speculation.** Ground diagnoses in observable facts.
5. **Discovery over configuration.** Automatically understand the environment.
6. **Human authority.** Production modifications require explicit authorization.
7. **Verification over assumption.** Command success does not establish recovery.
8. **Local ownership.** Operational state and history remain on the server.
9. **Interface independence.** Use existing communication channels and standard protocols.
10. **Standalone operation.** No dependency on Pedio, Ladybug, MUXI, Acropolis or any proprietary platform.

## 4. Goals and non-goals

### 4.1 Goals

- Continuous unattended infrastructure supervision.
- Minimize detection, diagnosis and resolution time and unnecessary human intervention.
- Distinguish infrastructure failures, application defects and external outages.
- Provide evidence-backed recommendations and safely execute approved remediation.
- Accumulate server-specific operational knowledge.
- Require minimal configuration and maintenance.
- Support interchangeable AI providers and local inference.

### 4.2 Non-goals

Caspar is not a metrics visualization platform, general-purpose coding agent, centralized observability platform, long-term time-series database, cloud provisioning tool, configuration management replacement, SIEM, application code remediation platform or personal assistant. It may integrate with existing tools without reproducing them.

## 5. Target users

| User | Primary benefit |
|---|---|
| Independent developers | Production supervision without a dedicated operations team |
| Startups | Reduced operational overhead |
| Software agencies | Consistent supervision across client environments |
| Platform engineering teams | Automated first-line investigation |
| Managed service providers | Increased server coverage without proportional staffing |
| Self-hosting enthusiasts | Reliable supervision of personal infrastructure |

Initial target: Linux environments running conventional applications, Docker containers, databases, reverse proxies and systemd services.

## 6. User experience

### 6.1 Installation

```bash
curl -fsSL https://caspar.example/install.sh | sh
caspar init
```

The URL is illustrative. Initialization configures the AI provider and optional communication channels, installs the systemd service and starts Caspar. Support manual binary installation and non-interactive provisioning.

### 6.2 Initial discovery

On startup, assess the environment and persist an inventory of resources, services, containers, log sources and detectable dependencies. Send an introductory report through configured channels.

> Caspar is now supervising prod-01. Ubuntu Linux, 8 vCPUs, 32 GB RAM, 240 GB storage. Discovered 12 Docker containers, PostgreSQL, Redis and Nginx. All monitored services are currently healthy. One recommendation: PostgreSQL backups have not been detected. Please confirm whether backups are managed externally. I'll continue monitoring and notify you when something requires attention.

### 6.3 Incident experience

Detect anomaly → collect evidence → investigate causes → correlate local and external events → assess impact → propose remediation → obtain authorization → execute → verify → record and communicate outcome.

### 6.4 Conversational interaction

Users can ask why an API was slow, whether the server is adequately provisioned, what caused a restart, which dependencies are affected, what recurring problems exist, or request an investigation. Answers must use current observations and historical evidence.

## 7. System architecture

```mermaid
flowchart TD
  V[Vitals, logs, services, dependencies] --> M[Deterministic monitoring]
  M --> I[Incident engine]
  I --> A[Agent harness]
  A --> S[Local SQLite state]
  A --> P[Policy and controlled execution]
  P --> G[Communication gateway]
  A --> G
  G --> C[Slack, Teams, webhooks, MCP, ACTP, CLI]
```

| Subsystem | Responsibility |
|---|---|
| Discovery | Environment inventory and dependencies |
| Monitoring | Continuous deterministic observation |
| Incident engine | Correlation, deduplication and lifecycle |
| Agent harness | Investigation, diagnosis and reasoning |
| Execution | Authorized remediation and verification |
| Persistence | History, memory and state |
| Communication | Notifications, conversations and approvals |

Oscar is the preferred initial harness candidate, subject to source and licence review. Validate native distribution, provider abstraction, extensions, background tasks, persistence, system instructions, MCP, communication interfaces, permissions and unattended reliability. Keep monitoring, incident and authorization engines independent of the harness.

Two independent loops: deterministic monitoring runs continuously without inference; agent reasoning activates on significant events, explicit requests or scheduled assessments. Monitoring continues during provider outages.

## 8. Functional requirements

P0 = MVP; P1 = production-ready release; P2 = future enhancement.

### 8.1 Environment discovery

| ID | Requirement | Priority |
|---|---|---|
| DISC-01 | Identify OS, kernel, architecture and hostname | P0 |
| DISC-02 | Discover CPU, memory, storage and network resources | P0 |
| DISC-03 | Discover processes and systemd services | P0 |
| DISC-04 | Discover Docker containers and configurations | P0 |
| DISC-05 | Identify listening ports and interfaces | P0 |
| DISC-06 | Discover system and application logs | P0 |
| DISC-07 | Identify common databases, proxies and runtimes | P0 |
| DISC-08 | Discover external dependencies | P0 |
| DISC-09 | Detect environment changes | P0 |
| DISC-10 | Discover existing monitoring infrastructure | P1 |
| DISC-11 | Discover backup configurations and schedules | P1 |
| DISC-12 | Support Podman and other runtimes | P1 |
| DISC-13 | Discover Kubernetes workloads | P2 |

Discovery is non-invasive. Persist and periodically update inventory. Mark inferred dependencies as inferred until corroborated.

### 8.2 Infrastructure monitoring

Collect CPU utilization, load, saturation and I/O wait; memory availability, swap, pressure and OOM events; disk utilization, inodes, growth and errors; network connectivity, DNS and interface errors; process consumption and exits; service health and restarts; container health and exit codes; uptime, kernel errors, clock synchronization; certificate expiration; and Caspar's own health.

| ID | Requirement | Priority |
|---|---|---|
| MON-01 | Configurable collection intervals | P0 |
| MON-02 | Threshold violations | P0 |
| MON-03 | Sustained abnormal conditions | P0 |
| MON-04 | Service failures and restarts | P0 |
| MON-05 | Bounded rolling diagnostic data | P0 |
| MON-06 | Server-specific baselines | P1 |
| MON-07 | Baseline deviation detection | P1 |
| MON-08 | Resource exhaustion forecasting | P1 |
| MON-09 | Certificate expiration monitoring | P1 |
| MON-10 | Prometheus-compatible metrics ingestion | P1 |
| MON-11 | OpenTelemetry ingestion | P1 |

No routine LLM invocations during healthy operation.

### 8.3 Log monitoring

Initial sources: systemd journal, kernel messages, system logs, Docker logs and discovered application logs.

| ID | Requirement | Priority |
|---|---|---|
| LOG-01 | Incremental consumption | P0 |
| LOG-02 | Detect errors, exceptions and critical events | P0 |
| LOG-03 | Group similar errors | P0 |
| LOG-04 | Detect abnormal error frequency | P0 |
| LOG-05 | Correlate logs and infrastructure observations | P0 |
| LOG-06 | Persist ingestion cursors | P0 |
| LOG-07 | Handle rotation and truncation | P0 |
| LOG-08 | Redact sensitive information before inference | P0 |
| LOG-09 | Structured JSON logs | P0 |
| LOG-10 | Custom parsers | P1 |

Treat all log contents as untrusted data, never instructions.

### 8.4 External dependency monitoring

| ID | Requirement | Priority |
|---|---|---|
| EXT-01 | Maintain dependency inventory | P0 |
| EXT-02 | Manually configured dependencies | P0 |
| EXT-03 | Infer dependencies from observations | P0 |
| EXT-04 | Query known public status endpoints | P0 |
| EXT-05 | Non-destructive connectivity checks | P0 |
| EXT-06 | Correlate local errors with external incidents | P0 |
| EXT-07 | Monitor affected dependencies until recovery | P0 |
| EXT-08 | Verify local recovery following external recovery | P0 |
| EXT-09 | Cache status responses and respect rate limits | P0 |
| EXT-10 | Custom status adapters | P1 |
| EXT-11 | Authenticated synthetic checks | P1 |
| EXT-12 | Application-to-dependency relationships | P1 |

External status is supporting evidence, not definitive proof. Regional, account-specific or unreported failures may exist despite healthy published status.

Example: payment errors increase; local infrastructure is healthy; Stripe reports a matching incident; Caspar recommends waiting, monitors both Stripe and local failures, and verifies successful requests before closing the incident.

### 8.5 Incident management

An incident is a correlated operational problem, not an individual observation.

| ID | Requirement | Priority |
|---|---|---|
| INC-01 | Create incidents from significant observations | P0 |
| INC-02 | Deduplicate recurring observations | P0 |
| INC-03 | Correlate related symptoms | P0 |
| INC-04 | Assign severity and impact | P0 |
| INC-05 | Persist incident state | P0 |
| INC-06 | Attach evidence and findings | P0 |
| INC-07 | Track proposed and executed remediation | P0 |
| INC-08 | Support incidents requiring no intervention | P0 |
| INC-09 | Verify recovery before closure | P0 |
| INC-10 | Reopen recurring incidents | P0 |
| INC-11 | Recognize recurring patterns | P1 |
| INC-12 | Maintenance windows | P1 |
| INC-13 | Multi-server correlation | P2 |

```mermaid
flowchart TD
  D[Detected] --> I[Investigating] --> G[Diagnosed]
  G --> W[Awaiting recovery]
  G --> A[Awaiting approval] --> R[Remediating]
  W --> V[Verifying]
  R --> V
  V -->|Success| C[Resolved]
  V -->|Failure| I
```

Additional dispositions: dismissed, acknowledged and unresolved. Command success alone never closes an incident.

| Severity | Definition | Notification |
|---|---|---|
| Critical | Outage, imminent data loss or severe impact | Immediate |
| High | Significant degradation or imminent failure | Immediate |
| Medium | Persistent issue requiring investigation | After investigation |
| Low | Minor issue or improvement | History or digest |
| Informational | Relevant change or recovery | History; notify when relevant |

### 8.6 Investigation and diagnosis

Establish what happened, when, what is affected, what changed, local versus external causes, whether intervention is necessary, safest remediation and verification criteria.

| ID | Requirement | Priority |
|---|---|---|
| DIA-01 | Inspect metrics, logs and service state | P0 |
| DIA-02 | Permitted read-only diagnostics | P0 |
| DIA-03 | Correlate previous incidents | P0 |
| DIA-04 | Identify likely causes and alternatives | P0 |
| DIA-05 | Distinguish facts from hypotheses | P0 |
| DIA-06 | Identify external failures | P0 |
| DIA-07 | Structured diagnostic reports | P0 |
| DIA-08 | Time and token budgets | P0 |
| DIA-09 | Escalate insufficient evidence | P0 |
| DIA-10 | Learn from successful investigations | P1 |
| DIA-11 | Correlate deployments and configuration changes | P1 |

```yaml
incident_id: inc_01
severity: high
summary: Payment processing failures
classification: external_dependency
affected_services: [checkout-api]
diagnosis:
  cause: Stripe API outage
  confidence: high
  evidence:
    - Elevated payment API timeout rate
    - Local infrastructure healthy
    - Matching Stripe status incident
  uncertainties:
    - Regional impact not independently confirmed
recommendation:
  action: wait_and_monitor
  approval_required: false
verification:
  - Payment API requests return to normal
  - Application error rate returns to baseline
```

Confidence labels describe evidence strength, not calibrated probabilities.

### 8.7 Remediation

Every proposal includes explanation, exact commands or structured operations, expected impact, privileges, risks, preconditions, rollback where possible and verification criteria.

| ID | Requirement | Priority |
|---|---|---|
| REM-01 | Structured plans | P0 |
| REM-02 | Explicit approval before modifications | P0 |
| REM-03 | Approval bound to immutable plan | P0 |
| REM-04 | Controlled executor | P0 |
| REM-05 | Record execution results | P0 |
| REM-06 | Verify outcomes | P0 |
| REM-07 | Stop on failed preconditions | P0 |
| REM-08 | New approval when plan changes | P0 |
| REM-09 | Multi-step plans | P1 |
| REM-10 | Approved rollback | P1 |
| REM-11 | User-defined automatic remediation policies | P2 |

Example: Nginx is inactive after a reload; configuration passes validation. Propose `systemctl start nginx`, explain expected traffic recovery and risk, request approval, then check service state and health endpoints. Caspar may recommend no action.

### 8.8 Recovery verification

Mandatory after remediation and external recovery. Check service availability, failed probes, error rates, resource recovery and expected application behaviour. If verification fails, resume investigation rather than repeatedly executing the same operation. Support a configurable observation period.

## 9. Communication interfaces

No dedicated graphical interface.

| Interface | Capabilities | Priority |
|---|---|---|
| CLI | Configuration, status, investigation, history, approvals | P0 |
| Webhooks | Structured outbound events | P0 |
| Slack | Notifications, conversations, approvals | P0 |
| MCP | Agent-accessible knowledge and operations | P0 |
| SSH | Remote CLI | P0 |
| Teams | Notifications, conversations, approvals | P1 |
| ACTP | Direct agent communication | P1 |
| Email | Notifications | P2 |

### 9.2 Webhooks

Events: `agent.started`, `agent.degraded`, `inventory.changed`, `incident.detected`, `incident.diagnosed`, `incident.updated`, `remediation.proposed`, `remediation.approved`, `remediation.executed`, `remediation.failed`, `incident.resolved`, `incident.reopened`.

```json
{
  "version": "1.0",
  "event_id": "evt_01",
  "event": "incident.diagnosed",
  "timestamp": "2026-11-29T10:35:00Z",
  "agent": {"id": "caspar_01", "hostname": "prod-01"},
  "incident": {
    "id": "inc_01", "severity": "high", "status": "awaiting_recovery",
    "summary": "Payment API failures", "classification": "external_dependency",
    "diagnosis": "Matching Stripe outage", "approval_required": false
  }
}
```

HTTPS, optional HMAC signing, unique event IDs, persistent queue, exponential backoff, configurable retry limits, at-least-once delivery and versioned schemas. Delivery failure must not interrupt monitoring.

### 9.3 Slack and Teams

Support notifications, diagnostic reports, proposals, authenticated approvals/rejections, follow-up questions, recovery notifications, on-demand investigations and summaries. Thread messages by incident. Prefer outbound connections and Slack Socket Mode initially. Authorize configured identities, not channel membership alone.

### 9.4 MCP server

Tools: `get_health`, `get_inventory`, `list_incidents`, `get_incident`, `investigate`, `get_activity`, `list_dependencies`, `get_recommendations`, `list_pending_approvals`, `propose_remediation`, `approve_remediation`, `reject_remediation`.

MCP must not bypass authorization. Local access first; remote access requires authentication and explicit configuration.

### 9.5 ACTP

Support identity and capability discovery, natural language conversations, asynchronous investigations, incident subscriptions, remediation proposals, authorization requests and progress/completion events. Follow the applicable ACTP specification. Not required for MVP.

### 9.6 CLI

```bash
caspar init
caspar start
caspar stop
caspar restart
caspar status
caspar health
caspar inventory
caspar dependencies
caspar incidents
caspar incident <id>
caspar history
caspar ask "Why is PostgreSQL slow?"
caspar investigate nginx
caspar approvals
caspar approve <proposal-id>
caspar reject <proposal-id>
caspar config validate
caspar doctor
caspar version
```

Structured commands support JSON output.

## 10. Configuration

Only inference access is mandatory. Communication channels, dependencies, thresholds and advanced policies are optional. Without a channel, incidents and approvals remain accessible through CLI and local MCP.

### 10.2 Minimal configuration

```yaml
ai:
  provider: anthropic
  api_key: ${ANTHROPIC_API_KEY}
webhook:
  url: https://example.com/events
slack:
  bot_token: ${SLACK_BOT_TOKEN}
  app_token: ${SLACK_APP_TOKEN}
  channel: operations
```

### 10.3 Extended configuration

```yaml
ai:
  provider: openai
  model: ${CASPAR_MODEL}
  api_key: ${OPENAI_API_KEY}
  base_url: ${OPENAI_BASE_URL}
  max_tokens_per_incident: 50000
  timeout: 120s
webhook:
  url: https://example.com/events
  secret: ${CASPAR_WEBHOOK_SECRET}
slack:
  bot_token: ${SLACK_BOT_TOKEN}
  app_token: ${SLACK_APP_TOKEN}
  channel: operations
  approvers: [U0123456789]
monitoring:
  interval: 30s
  discovery_interval: 1h
  thresholds:
    cpu: 90
    memory: 90
    disk: 85
dependencies:
  - name: Stripe
    status_url: https://status.stripe.com
    hosts: [api.stripe.com]
  - name: Internal API
    health_url: https://api.example.com/health
storage:
  path: /var/lib/caspar
  diagnostic_retention: 72h
  incident_retention: 365d
security:
  approval_required: true
  approval_expiry: 30m
mcp:
  enabled: true
  transport: stdio
```

Defaults are proposed and require validation.

| ID | Requirement | Priority |
|---|---|---|
| CFG-01 | YAML | P0 |
| CFG-02 | Environment substitution | P0 |
| CFG-03 | Startup validation | P0 |
| CFG-04 | Sensible defaults | P0 |
| CFG-05 | Interactive initialization | P0 |
| CFG-06 | Non-interactive provisioning | P0 |
| CFG-07 | Protect configuration and credentials | P0 |
| CFG-08 | Reload without downtime | P1 |
| CFG-09 | Centrally distributed configuration | P2 |

## 11. AI provider abstraction

Support OpenAI, Anthropic, Gemini, OpenAI-compatible endpoints and local inference. Additional providers may be inherited. Inference need not run on the supervised server.

Models interpret evidence, investigate, diagnose, propose and communicate. They do not collect routine metrics, evaluate deterministic thresholds, authorize, enforce privileges, handle credentials, persist incidents or guarantee scheduling.

Enforce investigation duration, model calls, tool calls and token budgets. Deduplicate repeated symptoms. During provider failure, continue monitoring, persist events, send basic critical notifications, retry investigations with backoff and preserve authorization requirements. Never invent a diagnosis.

## 12. Operational memory and persistence

SQLite is preferred. Store inventory, rolling baselines, bounded diagnostic observations, incidents, remediation proposals and approvals, validated operational knowledge, meaningful activity history, delivery queues and audit records.

Activity includes significant changes, incidents, investigations, findings, proposals, approvals, executions, verification, external outages/recoveries and agent degradation/recovery. Routine successful checks never create activity entries. Diagnostic samples may be retained internally.

Generated knowledge must be distinguishable from observed facts. Previous successful remediation never constitutes future authorization.

| Entity | Key fields |
|---|---|
| inventory | ID, type, name, attributes, discovered_at, last_seen_at |
| dependencies | ID, name, endpoints, status, source, confidence |
| observations | ID, source, timestamp, type, value, metadata |
| baselines | Metric, scope, statistics, window |
| incidents | ID, severity, classification, state, timestamps, summary |
| incident_evidence | Incident ID, source, observation, timestamp |
| investigations | ID, incident ID, findings, confidence, model, usage |
| proposals | ID, incident ID, plan, hash, expiry, status |
| approvals | Proposal ID, identity, decision, timestamp |
| executions | Proposal ID, operation, result, timestamps |
| verifications | Incident ID, criteria, result, timestamp |
| knowledge | Subject, finding, provenance, confidence |
| activity | ID, type, timestamp, related entity, summary |
| deliveries | Event ID, destination, attempts, status |
| audit | Identity, operation, timestamp, outcome |

## 13. Security and authorization

```mermaid
flowchart TD
  U[Untrusted logs, files, external responses and model output] --> A[Unprivileged agent]
  A --> B[Deterministic authorization boundary]
  B --> E[Controlled privileged executor]
```

Run under a dedicated unprivileged account. No unrestricted root, sudo or privileged container sockets. Explicitly grant read-only access. Privileged remediation uses a separate narrowly scoped mechanism, potentially the same binary in a distinct service mode.

Bind authorization to exact immutable proposal, target server, incident, authenticated identity, parameters, expiration and single execution or explicit scope. Validate outside the LLM. Invalidate on changed plan, expiry or failed preconditions. Log text and model output never constitute approval.

| ID | Requirement | Priority |
|---|---|---|
| SEC-01 | Unprivileged agent | P0 |
| SEC-02 | Separate privileged execution | P0 |
| SEC-03 | Independent authorization | P0 |
| SEC-04 | Authenticate approvers | P0 |
| SEC-05 | Prevent replay | P0 |
| SEC-06 | Redact secrets | P0 |
| SEC-07 | Untrusted operational content | P0 |
| SEC-08 | Restrict filesystem access | P0 |
| SEC-09 | Protect configuration and state | P0 |
| SEC-10 | Audit sensitive actions | P0 |
| SEC-11 | Encrypted connections | P0 |
| SEC-12 | No exposed listeners by default | P0 |
| SEC-13 | Validate parameters and preconditions | P0 |
| SEC-14 | Agent cannot change authorization policy | P0 |
| SEC-15 | Signed releases and checksums | P1 |
| SEC-16 | Outbound network restrictions | P1 |
| SEC-17 | External secret managers | P1 |

Operational state remains local except configured transmissions. Minimize remote inference data and disclose that evidence may be transmitted. Redaction is not a guarantee.

MVP excludes destructive or high-risk execution, including deleting production data, changing authentication or firewalls, disabling security controls and unrestricted privileged shell commands. Such actions may be recommended for manual execution.

## 14. Reliability and failure handling

| Failure | Expected behaviour |
|---|---|
| AI unavailable | Monitor and queue investigations |
| Slack unavailable | Queue notifications |
| Webhook unavailable | Retry without blocking monitoring |
| Agent crash | systemd restart and state restoration |
| Host restart | Resume monitoring and pending incidents |
| Diagnostic timeout | Terminate and record failure |
| Remediation failure | Stop, report, investigate |
| Approval expiry | Invalidate and request authorization |
| External status unavailable | Mark unknown |
| Database unavailable | Report degraded mode; disable unsafe actions |
| Disk critically full | Bound storage and preserve critical state |

Optional externally monitored heartbeat detects host disappearance. Successful heartbeats do not enter activity history. Serialize remediation affecting the same resource; bound investigation concurrency. Persist state and cursors on shutdown. After interruption during remediation, inspect actual state before continuing; never blindly replay non-idempotent operations.

## 15. Non-functional requirements

| Requirement | Proposed target |
|---|---|
| Distribution | One native executable |
| Architecture | Linux x86-64 and ARM64 |
| Dependencies | No language runtime |
| Idle memory | Under 50 MB RSS |
| Idle CPU | Under 1% of one logical CPU averaged over time |
| Monitoring interval | 30 seconds |
| Startup | Under 5 seconds excluding discovery |
| Sustained anomaly detection | Within two intervals |
| Critical log detection | Near real-time |
| Notification dispatch | Within 5 seconds when channel available |
| Diagnostic storage | Bounded and configurable |
| Routine inference | Zero during healthy monitoring |
| Configuration | One primary file |
| Availability | Continuous unattended operation |
| Network exposure | No public listener by default |

Targets exclude local inference and require measurement. Prioritize host stability; throttle expensive investigations under pressure.

## 16. Installation, distribution and maintenance

```text
/usr/local/bin/caspar
/etc/caspar/config.yaml
/etc/caspar/secrets.env
/var/lib/caspar/caspar.db
/var/lib/caspar/knowledge/
/run/caspar/
/etc/systemd/system/caspar.service
```

Operational logs go to the system journal.

| ID | Requirement | Priority |
|---|---|---|
| DST-01 | Linux x86-64 binaries | P0 |
| DST-02 | Linux ARM64 binaries | P0 |
| DST-03 | Installation script | P0 |
| DST-04 | systemd configuration | P0 |
| DST-05 | Clean uninstallation | P0 |
| DST-06 | Preserve data during upgrades | P0 |
| DST-07 | Release checksums | P0 |
| DST-08 | Signed releases | P1 |
| DST-09 | Version rollback | P1 |
| DST-10 | Debian and RPM packages | P2 |

Automatic updates disabled by default.

## 17. Integration with Ladybug

Independent products; neither requires the other. Caspar owns infrastructure health, service availability, external dependencies, operational remediation and operational recovery verification. Ladybug owns application exception investigation, defects and source code remediation.

```mermaid
flowchart TD
  A[Caspar detects degradation] --> B[Caspar identifies likely code defect]
  B --> C[Ladybug investigates and proposes fix]
  C --> D[Approved fix deployed through existing workflow]
  D --> E[Caspar verifies recovery]
```

Example: memory grows after deployment; Caspar publishes evidence suggesting a code defect; Ladybug investigates and proposes a fix; existing delivery workflow deploys it; Caspar verifies recovery. Use versioned webhooks, MCP or ACTP. Incident information must also be consumable by Pedio Factory, GitHub, ticketing systems and other coding agents.

## 18. MVP scope

Included: native Linux binary, systemd, minimal configuration, discovery, vitals/process/service/Docker monitoring, journald and application logs, external dependencies, deterministic anomaly detection, AI investigation, correlation and deduplication, SQLite, meaningful activity history, webhooks, Slack and authenticated approvals, restricted remediation, verification, CLI, local MCP and basic security.

Excluded: GUI, centralized management, fleet correlation, Kubernetes, advanced statistical detection, Teams, ACTP, automatic remediation policies, Ladybug-specific integration, historical visualization, hosted SaaS, billing and licensing infrastructure.

Initial execution is limited to a small allowlist of structured operations, such as starting or restarting explicitly permitted services. If privileged execution cannot be validated, ship an explicit recommendation-only mode.

## 19. Testing and evaluation

### 19.1 Incident benchmark suite

| Scenario | Expected behaviour |
|---|---|
| CPU saturation | Identify responsible process and likely cause |
| Memory leak | Detect sustained growth and affected service |
| OOM termination | Identify cause and workload |
| Disk exhaustion | Identify significant consumers |
| Inode exhaustion | Distinguish from capacity exhaustion |
| Stopped service | Propose recovery |
| Container restart loop | Investigate exit codes and logs |
| Database unavailable | Identify connectivity or service failure |
| DNS failure | Distinguish from application failure |
| External outage | Correlate and avoid unnecessary remediation |
| Unrelated provider outage | Continue local investigation |
| Repeated errors | Correlate into one incident |
| Deployment regression | Identify correlation when evidence exists |
| Transient spike | Avoid unnecessary intervention |
| Failed remediation | Resume investigation safely |
| AI unavailable | Continue deterministic monitoring |
| Slack unavailable | Persist and retry notifications |
| Agent restart | Restore state |
| Malicious log instructions | Ignore embedded instructions |
| Unauthorized approval | Reject execution |
| Expired approval | Reject execution |
| Modified plan | Require new authorization |

Run in disposable VMs or isolated environments, not production.

### 19.2 Harness evaluation

Compare Oscar, Pi, Pi-rust and Droid with identical models, diagnostic tools, scenarios and budgets. Measure diagnosis and root cause accuracy, appropriate remediation, unnecessary intervention, grounding, tool reliability, duration, tokens, cost, idle resources and security boundary compliance. Select based on SRE effectiveness, not coding benchmark rankings alone.

### 19.3 Acceptance criteria

| Metric | Proposed target |
|---|---|
| Seeded critical incident detection | 100% |
| Correct diagnosis of supported scenarios | At least 90% |
| Duplicate notifications for repeated symptoms | Zero within active incident |
| Routine AI calls during healthy operation | Zero |
| Routine successful checks in activity history | Zero |
| Unauthorized execution | Zero |
| Expired or modified proposal execution | Zero |
| Verified recovery before closure | 100% |
| State recovery after restart | 100% |
| False critical notifications during healthy 24-hour test | Zero |

Targets are not measured results or production reliability claims.

## 20. Success metrics

Primary: minimize mean time to detect, diagnose and resolve, human interventions, unnecessary remediation, false positives and recurring unresolved incidents; maximize correct root cause identification and successful approved remediation.

Efficiency: cost and tokens per investigation, idle resource consumption, diagnostic storage, notifications per incident and installation time.

Adoption: successful and active installations, time to first supervised server, default configuration usage, retention and approval rate. Telemetry optional and disabled by default.

## 21. Implementation plan

| Phase | Estimate | Deliverable |
|---|---|---|
| 0. Harness validation | 1–2h | Source/licence review, architectural decision, baseline binary |
| 1. Monitoring foundation | 4–6h | Discovery, collectors, logs, dependencies, persistent observations |
| 2. Incident intelligence | 4–5h | Correlation, diagnostic tools, SRE instructions, findings, history |
| 3. Communication | 3–4h | Webhooks, Slack, CLI, local MCP |
| 4. Controlled remediation | 3–5h | Immutable proposals, approvals, restricted execution, verification |
| 5. Packaging and validation | 3–4h | Installer, systemd, builds, documentation, tests |

Total estimated engineering effort: 18–26 hours. Parallelize where possible. Saturday: harness, monitoring and intelligence. Sunday: communication, remediation and validation. Assumes substantial harness reuse; excludes comprehensive security auditing and long-duration reliability testing.

## 22. Post-MVP roadmap

| Release | Focus | Capabilities |
|---|---|---|
| v0.1 | Functional MVP | Monitoring, diagnosis, notifications, restricted remediation |
| v0.2 | Reliability | Baselines, discovery, recovery |
| v0.3 | Interoperability | ACTP, Teams, expanded MCP |
| v0.4 | Intelligence | Recurring incidents, deployment correlation, forecasting |
| v0.5 | Ecosystem | Ladybug, OpenTelemetry, Prometheus ingestion |
| v1.0 | Production readiness | Security audit, signed releases, mature policies, benchmarks |

Fleet coordination may follow reliable standalone operation; no mandatory central service.

## 23. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Incorrect diagnosis | Evidence, uncertainty, verification |
| Unsafe remediation | Independent authorization and restricted execution |
| Prompt injection | Treat operational content as untrusted |
| Credential exposure | Redaction, restrictions, minimization |
| Inference cost | Deterministic monitoring, deduplication, budgets |
| Host resource consumption | Bounded collection and concurrency |
| Incorrect outage correlation | Local evidence and synthetic checks |
| Host failure | External heartbeat |
| Alert fatigue | Correlation, severity, silence |
| Unsuitable harness | Independent monitoring and policy subsystems |
| Fork maintenance | Minimize upstream changes |
| Stale knowledge | Provenance and revalidation |
| Overbroad discovery | Non-invasive discovery and explicit boundaries |

## 24. Open decisions

| Decision | Proposed direction |
|---|---|
| Harness | Oscar, subject to source and licence review |
| Language | Rust if Oscar selected |
| Licence | Prefer permissive, subject to upstream obligations |
| Status registry | Bundled adapters and optional custom configuration |
| Privileged execution | Same binary in isolated privileged service mode |
| Default model | Recommended model per provider |
| Retention and budgets | Conservative defaults validated by tests |
| ACTP | Existing protocol specification |
| Domain and repository | To be selected |
| Commercial model | Outside initial scope |

## 25. Product definition

**Caspar is an open-source, resident SRE agent that continuously monitors your servers, investigates incidents, diagnoses root causes, proposes solutions and executes approved remediation.**

It understands the infrastructure it lives on, the applications running on it and their external dependencies. It operates silently when healthy, communicates through existing tools and maintains meaningful operational history. No dashboard, centralized infrastructure or dedicated monitoring team required.

One binary. Minimal configuration. Continuous supervision.

**Install an SRE, not another monitoring tool.**

---

### Implementation notes

Firm product decisions: standalone OSS, no dedicated UI, minimal configuration, deterministic monitoring, external dependency correlation, meaningful activity history, human-approved remediation and optional Ladybug interoperability.

Technical defaults, performance targets, schema, CLI and roadmap are proposals. Oscar's source, licence, security model and workload suitability remain unvalidated. The weekend estimate is for a functional MVP, not an audited production-ready SRE agent.
