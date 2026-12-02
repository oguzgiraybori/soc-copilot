# SOC Copilot — architecture and module contract

This file is the contract between the parts of the system. Requirement IDs (R1.1 …)
refer to the project brief v1.1. Shared types live in `src/soc_copilot/models.py`.

## 1. Where things run

| Place | What runs there |
|---|---|
| VPS (Google Cloud e2-standard-4: 4 vCPU, 16 GB, 100 GB, Ubuntu 24.04, europe-west1) | Docker: range hosts, Wazuh manager, Caldera, SOC Copilot backend + dashboard (live). Only SSH is reachable from the internet. |
| Laptop (Windows 10, Python 3.14) | The git repo, development and tests on saved runs, evaluation harness, offline replay, the browser. |
| Anthropic API | Layer 2 model: `claude-haiku-5-5` (evaluated, default and demo model, D23); `claude-sonnet-5-5` was compared on five runs (F9). |

Code moves laptop → VPS with `git push vps dev` (bare repo on the VPS, a post-receive hook
checks it out into `~/soc-copilot`). Saved runs move VPS → laptop with `scripts/pull_runs.sh`
(tar over SSH). The dashboard is reached through an SSH tunnel:
`ssh -N -L 8000:127.0.0.1:8000 -L 8888:127.0.0.1:8888 soc@<vps>`.

## 2. The range (lab/)

Docker networks (all `internal: true` except `ops`, so range hosts have no internet, R1.2):

| Network | Members | Purpose |
|---|---|---|
| `range` 10.10.0.0/24 | web-01 .11, db-01 .12, ws-01 .13, sink-01 .99, caldera .200 | company LAN + attacker C2 path. Containment = disconnect a host from this network. |
| `mgmt-<host>` (one per host) | that host + wazuh-manager | Wazuh agent → manager. One per host, so isolation keeps the analyst's visibility without giving the attacker a side path between hosts. |
| `ops` (bridge, not internal) | caldera, copilot | Only for ports published on **127.0.0.1** (8888 Caldera UI/API, 8000 dashboard), R11.3. |

Host roles (R1.1): `web-01` internet-facing web server (nginx + small app; the assumed-breach
foothold), `db-01` internal database server (holds the "customer data"), `ws-01` employee
workstation (user alice), `sink-01` exfiltration sink (stands for an attacker-controlled
external server, but lives inside the range so nothing leaves the VPS).

Every range host runs: Wazuh agent 4.14.10, rsyslog, sshd, cron, snoopy (logs every
`execve` of dynamically linked programs to syslog, so Wazuh sees command lines), and a
benign-activity generator (R1.4) that logs its own actions to `/var/log/benign/actions.jsonl`
(not monitored by Wazuh; collected as benign ground truth).

## 3. Pipeline (one process, `soc_copilot`)

```
AlertSource ──► Triage (Layer 1) ──► Correlator (rules) ──► Reasoner (Layer 2) ──► ApprovalGate ──► Executor
 live tail /         classifier          incidents, edges,      LLM narrative,        pending → approved   docker network
 saved run           keeps / sets aside  host states (no LLM)   report, proposal      by analyst only      disconnect/connect
        └─────────────── every step publishes StreamEvents on the EventBus ──► SSE ──► dashboard
                                                                  └──────────────► recorder (copilot/events.jsonl)
```

Design rules (brief §7): the LLM never decides whether something is an attack (triage +
correlation do), never builds the incident structure (the correlator does), never executes
anything (only `ApprovalGate.approve()` calls the executor), and every claim it makes cites
alert ids that the verifier checks.

## 4. Module contract

Modules take explicit constructor arguments (no global config). `cli.py` + `config.py`
build them from `config/default.toml` (+ git-ignored `config/local.toml`).

### 4.1 `soc_copilot.ingest.wazuh`
- `normalize_wazuh_alert(raw: dict) -> Alert` — maps Wazuh JSON (`id`, `timestamp`,
  `agent.name`, `rule.{id,level,description,groups,mitre.id,mitre.tactic}`, `decoder.name`,
  `location`, `data.srcip/dstip/srcuser/dstuser/url/...`, `syscheck.path`, `full_log`, and the
  custom snoopy fields `data.command`, `data.cwd`, `data.uid`, `data.sid`) to `Alert`. Never raises
  on missing fields.
- `iter_alerts_file(path) -> Iterator[Alert]` — reads a JSON-lines file of raw Wazuh alerts
  *or* normalized alerts.
- `async follow_alerts(path, from_start=False, poll_s=0.25) -> AsyncIterator[Alert]` — tails
  `alerts.json` like `tail -F` (handles truncation/rotation).

### 4.2 `soc_copilot.runs` — saved-run dataset (R2.5)
```
runs/<run_id>/
  meta.json              RunMeta
  alerts.jsonl           Alert (normalized, with raw)
  ground_truth.jsonl     GroundTruthStep
  benign.jsonl           BenignAction
  labels.jsonl           AlertLabel            (written by the labeler)
  copilot/events.jsonl   StreamEvent           (recorded live, or produced offline)
  copilot/llm_calls.jsonl LLMCall
  copilot/audit.jsonl    AuditEvent
```
`RunDir.create(root, meta)`, `RunDir.open(path)`, `read_*/write_*` per file, `list_runs(root)`.

### 4.3 `soc_copilot.synth`
`make_synthetic_run(seed, scenario="synthetic-lateral", noise=1.0, inject=False)` returns
`(RunMeta, alerts, ground_truth, benign)` shaped like a real run (web-01 → db-01 lateral
movement, discovery, collection, exfil to sink-01, plus benign noise). Used by tests and for
dashboard development before real runs exist. With `inject=True`, some attacker-controlled
fields carry prompt-injection text (R9.2).

### 4.4 `soc_copilot.labeling` (R4.2)
`label_alerts(alerts, steps, benign, hosts) -> list[AlertLabel]`. Matching rules, in order:
1. **Command match**: alert has `command` and the host matches a step's host, the time is
   within `[step.ts_start - 2s, step.ts_end + 10s]`, and the command text overlaps the step's
   command → `attack`.
2. **Window match**: alert host ∈ {step.host} ∪ step.target_hosts and time within
   `[ts_start - 1s, ts_end + 15s]` → `attack`, unless a benign action on that host lies within
   ±5 s → `ambiguous`.
3. Otherwise → `benign`.
Ambiguous alerts are excluded from training and counted in the report.

### 4.5 `soc_copilot.triage` (R4)
- `TriageModel` (scikit-learn pipeline; default logistic regression, class-balanced) with
  `version`, `threshold`, `score(alert) -> float`, `triage(alert) -> TriagedAlert` (keeps a
  small per-host recent-alert context for burst/novelty features), `save(path)`, `load(path)`.
- `RuleBaselineTriage(min_level=7)` — used before a model exists.
- `train(datasets, kind="logreg"|"rf") -> TriageModel` where a dataset is
  `(scenario, alerts, labels)`.
- `leave_one_scenario_out(datasets, kind) -> dict` — per-fold and pooled precision/recall/F1
  (R4.3: never a random alert-level split).
- Features: rule id, rule level, rule groups, decoder, host, MITRE ids present, hashed tokens
  of command/full_log, burst (alerts on host in last 60 s), novelty (first time this rule fired
  on this host in the run).

### 4.6 `soc_copilot.correlate` (R5, no LLM)
`Correlator(hosts: dict[name, ip], gap_s=900, close_after_s=1800)`:
- `add(alert) -> list[Incident]` (changed incidents, as snapshots), `tick(now) -> list[Incident]`,
  `set_isolated(host, bool) -> list[Incident]`, `incidents`, `alerts_for(incident_id)`.
- Rules (each recorded in `Incident.rule_trace`):
  - `same-host-window`: joins the open incident that has the same host with a gap ≤ `gap_s`.
  - `lateral-src-ip`: alert on B with `src_ip` = IP of a host A in an open incident → join,
    edge A→B.
  - `shared-artifact`: same file name/hash or same command seen on a host of an open incident
    → join, edge from the earlier host.
  - `merge`: an alert that links two open incidents merges the newer into the older.
  - `idle-close`: no new alert for `close_after_s` → closed.
- Host state: `compromised` if the host has a kept alert with level ≥ 10, or command
  execution evidence, or is the destination of an edge followed by activity; `suspicious` if
  it has other kept alerts; `isolated` overrides after containment; otherwise `clean`.

### 4.7 `soc_copilot.reasoning` (R6, R9)
- `providers.py`: `LLMProvider.complete(system, user, schema, purpose) -> (dict, LLMCall)`.
  Implementations: `AnthropicProvider` (official `anthropic` SDK, structured output,
  API key read from a git-ignored file and passed explicitly — never exported to the shell),
  `OllamaProvider` (local model over HTTP, optional), `MockProvider` (deterministic, for tests),
  `RecordedProvider` (returns outputs recorded in a run).
- `budget.py`: `SpendLedger(path, cap_usd=30.0)`: price table (Haiku 5.5: $0.10/$0.50 per
  MTok in/out up to 100K-token prompts; Sonnet 5.5: $2/$10), cost per call, refuses calls once
  the cap would be exceeded (R6.4).
- `prompt.py`: builds the request from an `Incident` + its alerts. Alerts get short per-incident
  aliases (`A1`, `A2`, …). Untrusted fields are passed only inside a JSON data block, escaped,
  and the system prompt says they are data. The incident structure (hosts, ordered events, edges)
  comes from the correlator and is passed as-is.
- `verify.py`: maps aliases back to alert ids; a claim fails if it cites nothing, cites an alias
  not in the incident, or names a technique id that is not a valid ATT&CK id
  (`data/attack_techniques.json`) or not supported by its cited alerts' rules (flag only). Failing
  claims go to `dropped_claims` (R6.2). Also scans untrusted fields for instruction-like text
  and returns `injection_flags`.
- `engine.py`: `LLMReasoner(provider, ledger, allowlist)` and `TemplateReasoner()` (no-LLM
  ablation: the chain is read straight from the correlator), both with
  `analyze(incident, alerts) -> IncidentAnalysis`; `LLMOnlyAnalyzer` (ablation: the LLM gets
  untriaged alerts). If the LLM fails, refuses or is over budget, `LLMReasoner` falls back to the
  template output and says so in `engine`.
- The proposal target must be a host of the incident and on the allowlist; otherwise no
  proposal is produced.

### 4.8 `soc_copilot.response` (R8)
- `AuditLog(path)` append-only JSONL of `AuditEvent`.
- `Executor` protocol: `isolate(host) -> str`, `reconnect(host) -> str`.
  `DockerExecutor(network="range", containers={host: container}, ips={host: ip})` runs
  `docker network disconnect/connect`; `SimulatedExecutor` (replay and tests).
- `ApprovalGate(allowlist, executor, audit)`: `submit(proposal)` → `pending` (or `refused` when
  the target is not on the allowlist); `approve(id, analyst)` is the **only** code path that calls
  the executor; `reject(id, analyst, reason)`; `revert(id, analyst)` reconnects. Every transition
  is audited with a timestamp (R8.4).

### 4.9 `soc_copilot.server` + `soc_copilot.dashboard` (R7)
FastAPI app serving the static dashboard (no build step and no third-party scripts, so offline
replay needs no internet; the attack graph is drawn as HTML host cards), `GET /api/state` (snapshot), `GET /api/stream` (SSE of
`StreamEvent`), `GET /api/alerts/{id}`, `POST /api/proposals/{id}/approve|reject|revert`,
replay controls. Live mode = pipeline fed by `follow_alerts`; replay mode = recorded
`copilot/events.jsonl` re-emitted with the original timing (speed factor), while the analyst's
approve/reject decisions are made live against a `SimulatedExecutor`.

### 4.10 `soc_copilot.eval` (R10, §9)
One command (`soc-copilot eval --runs runs/ --out results/`) regenerates every table and
figure: detection coverage, triage P/R/F1 (leave-one-scenario-out), chain reconstruction,
time to detect, report-quality rubric, ablation (LLM-only / no-LLM / full), injection
robustness, cost and memory.
