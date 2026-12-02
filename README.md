# SOC Copilot

**An AI assistant for the SOC analyst, on a self-built cyber range.**

Two things, measured against each other:

1. **A small, isolated cyber range** on one cloud VM: four Linux hosts in Docker
   (`web-01` web server, `db-01` database, `ws-01` workstation, `sink-01` exfiltration sink)
   with realistic benign activity. MITRE **Caldera** runs multi-stage attack scenarios built
   only from its stock abilities and records exactly what ran (ground truth). **Wazuh**
   watches every host and raises the alert stream.
2. **SOC Copilot**, which turns that alert stream into a live attack graph, an explained and
   cited attack chain, an incident report, and a containment proposal that runs **only after
   the analyst approves it**.

![The SOC Copilot dashboard during a replayed attack](docs/figures/dashboard.png)

*The dashboard during a replay of the live demo rehearsal: the isolation decision waiting for
the analyst (top right), the attack graph with the attacker's move from web-01 to db-01 (left),
the cited attack chain, and the alerts triage kept and set aside (bottom).*

![Architecture](docs/figures/architecture.png)

```
Wazuh alerts ─► Layer 1 triage ─► deterministic ─► Layer 2 LLM ─► approval ─► isolate host
 (live / saved)   (trained ML,      correlation       (explains,      gate        (docker network
                  keeps or sets     (incidents,       cites alert     (analyst    disconnect;
                  aside)            graph, no LLM)    ids, verified)  decides)    reversible)
            └──────────── every step is an event ──► dashboard (SSE) + recording (replay)
```

Design rules: the LLM never decides *whether* something is an attack (triage + correlation
do), never builds the incident structure, never executes anything; every claim it makes
must cite alert ids, which the code verifies; text an attacker controls (User-Agent, file
names, commands) is data, never instructions.

More: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (components and module contract),
[docs/DECISIONS.md](docs/DECISIONS.md) (decision and problem log), [docs/PLAN.md](docs/PLAN.md).

---

## Repository layout

| Path | What |
|---|---|
| `src/soc_copilot/` | the Copilot: `ingest/` (Wazuh), `triage/` (Layer 1), `correlate.py`, `reasoning/` (Layer 2: prompt, providers, citation verifier, spend cap), `response.py` (approval gate + executor), `pipeline.py`, `server/` + `dashboard/` (FastAPI + SSE + static UI), `replay.py`, `eval/` (all measurements), `cli.py` |
| `lab/` | everything that runs on the VM: `docker-compose.yml`, `up.sh` / `down.sh`, range host images (`hosts/`), Wazuh config and detection rules (`wazuh/`), Caldera config, scenarios and facts (`caldera/`), `run_scenario.py` (one attack run → saved dataset), `vps/provision.sh` |
| `config/default.toml` | every setting with a comment; machine-specific overrides go into the git-ignored `config/local.toml` |
| `scripts/` | `pull_runs.sh` (VM → laptop), `check_exposure.py` (port check from outside), `claude_check.py` (API key check) |
| `runs/` | saved runs (git-ignored): `meta.json`, `alerts(.raw).jsonl`, `ground_truth.jsonl`, `benign.jsonl`, `labels.jsonl`, `copilot/` |
| `results/` | evaluation outputs (git-ignored): `results.json`, `tables/`, `figures/` |
| `tests/` | pytest suite (no network, no API key) |

---

## 1. Laptop setup (development, offline replay, evaluation)

Python 3.12+. On Linux/macOS use `.venv/bin/python` instead of `.venv/Scripts/python`.

```sh
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest -q          # ~350 tests; no network, no API key
```

The command line is `soc-copilot` (or `python -m soc_copilot`):

| Command | What it does |
|---|---|
| `soc-copilot synth --out runs --seed 1 --count 3 [--inject]` | synthetic runs (for development without the lab) |
| `soc-copilot label runs/<run>...` | automatic training labels from ground truth (R4.2) |
| `soc-copilot train --runs runs [--kind logreg\|rf] [--loso]` | train the triage model → `models/triage.joblib`; `--loso` prints leave-one-scenario-out metrics |
| `soc-copilot process runs/<run> [--reasoner template\|mock\|anthropic]` | the whole pipeline offline over a saved run → `<run>/copilot/` |
| `soc-copilot serve --mode replay --run runs/<run> [--speed 20]` | **offline replay** in the dashboard (no lab, no internet) |
| `soc-copilot serve --mode live` | live mode (on the VM, see below) |
| `soc-copilot eval [--ablation] [--injection] [--reasoner ...]` | **regenerate every measurement, table and figure** from the saved runs |

Open <http://127.0.0.1:8000/> for the dashboard. In replay, the analyst's approve/reject
decisions are made live against a simulated executor; nothing real is touched.

## 2. The lab VM

One Linux VM with Docker: x86-64, ~16 GB RAM, 4+ vCPU, 100 GB disk, Ubuntu 24.04. Only SSH may
be reachable from the internet.

```sh
# once, from the laptop (key-based SSH already set up for user soc):
scp lab/vps/provision.sh soc@<vm>:/tmp/ && ssh soc@<vm> 'bash /tmp/provision.sh'
#   key-only SSH, root login off, ufw (inbound SSH only), Docker (MTU 1460 on Google Cloud),
#   4 GB swap, and a bare git repo so the laptop can deploy with `git push`
git remote add vps soc@<vm>:soc-copilot.git
git push vps dev                            # checks the code out into ~/soc-copilot on the VM
```

Caldera is built from source once on the VM (its Docker Hub image is from 2021):

```sh
git clone --recursive --shallow-submodules --depth 1 --branch 5.3.0 https://github.com/mitre/caldera.git
cd caldera && sed -i 's/^FROM node:23 AS ui-build/FROM node:22 AS ui-build/' Dockerfile
docker build --build-arg VARIANT=slim -t soc/caldera:5.3.0 .
```

Then, on the VM:

```sh
cd ~/soc-copilot/lab
./up.sh          # ONE command: build + start everything from a clean state, wait for the
                 # Wazuh agents, then check isolation (no internet from the range, ports on
                 # 127.0.0.1 only). Fresh random credentials replace every default (R11.4).
./down.sh        # ONE command: stop and remove containers, networks and volumes
```

From the laptop, check that only SSH answers from outside, and open the tunnel:

```sh
python scripts/check_exposure.py <vm-ip>
ssh -N -L 8000:127.0.0.1:8000 -L 8888:127.0.0.1:8888 soc@<vm>
#   dashboard: http://127.0.0.1:8000   Caldera: http://127.0.0.1:8888 (red / lab/secrets/lab.env)
```

### LLM key (Layer 2)

Claude through the Anthropic API (Haiku 5.5: the evaluated, default and demo model; Sonnet 5.5 was
compared on five runs, see docs/DECISIONS.md F9 and D23). The key lives
only in a git-ignored file that the app reads; it is never exported to the shell environment.

```sh
ssh -t soc@<vm> 'mkdir -p ~/soc-copilot/secrets && nano ~/soc-copilot/secrets/anthropic_api_key && chmod 600 ~/soc-copilot/secrets/anthropic_api_key'
ssh soc@<vm> '~/venv/bin/python ~/soc-copilot/scripts/claude_check.py'      # one tiny call
```

The app keeps its own spend cap (US $30, `llm.spend_cap_usd`) and logs every call
(`state/spend.jsonl`). Without a key the Copilot falls back to the template (no-LLM) analysis
and says so on screen.

### Attack runs → datasets

```sh
~/venv/bin/python lab/run_scenario.py --scenario s2-data-theft-ftp --seed 7
~/venv/bin/python lab/run_scenario.py --scenario all --repeat 3          # batch
```

Each run re-creates the range hosts, lets benign activity run, places the first Caldera agent
on web-01 (assumed breach), runs the scenario, and saves `runs/<run_id>/` (alerts, ground truth,
benign actions, metadata incl. peak memory). Scenarios (stock Caldera abilities only):

| Scenario | Story |
|---|---|
| `s1-recon-lateral` | discovery on web-01, credential discovery, SSH to db-01, discovery there |
| `s2-data-theft-ftp` | SSH to db-01, find/stage/compress customer data, exfiltrate to sink-01 over FTP |
| `s3-c2-exfil-persist` | credential hunting, SSH to db-01, exfiltration over C2, cron persistence |
| `s4-ws-pivot-impact` | network discovery, SSH pivot to ws-01 with alice's key, exfil, defacement note |
| `s5-ws-credential-hunt` | history + known_hosts, pivot to ws-01, account discovery, key search |

Copy the runs to the laptop regularly (and before deleting the VM): `scripts/pull_runs.sh soc@<vm>`.

### Live Copilot on the VM

The live Copilot runs as a container (`lab/copilot`, compose profile `copilot`, started by
`up.sh`): it reads Wazuh's alert stream read-only and isolates a host only after an analyst
approves it in the dashboard (`docker network disconnect`; "Reconnect" reverses it).
`COPILOT_ARGS=--simulated` makes approvals touch nothing (rehearsals). Place a trained triage
model at `~/soc-copilot/models/triage.joblib` first, otherwise the rule baseline is used.

## 3. Evaluation (brief §9, R10)

```sh
soc-copilot eval                                   # measures 1-5, 8 (template: no LLM spend)
soc-copilot eval --ablation --injection            # + measure 6 (ablation) and 7 (injection)
soc-copilot eval --reasoner anthropic --ablation --injection    # with the real LLM (costs money,
soc-copilot eval --reasoner recorded --ablation --injection     #  answers recorded; replay them)
```

Writes `results/results.json`, `results/tables/*.md|csv` and `results/figures/*.png`:
detection coverage per technique, triage precision/recall/F1 on held-out scenarios
(leave-one-scenario-out, never a random split), chain reconstruction, time to detect,
report rubric (with reference reports drafted from ground truth in
`results/reference_reports/`, to be completed by hand), ablation, injection robustness,
cost and memory.

Model comparison on a few runs, with the same triage folds (decisions log F9):

```sh
soc-copilot eval --reasoner anthropic --model claude-sonnet-5-5 --main-runs-per-scenario 1 --out results/claude-sonnet-5-5
soc-copilot compare results/claude-haiku-5-5 results/claude-sonnet-5-5 --out results/model-comparison
```

## 4. Demo, report and decision log

- Demo runbook (checklist, live storyline, offline fallback): [`docs/DEMO.md`](docs/DEMO.md).
  `lab/scripts/plant_injection.sh` plants the prompt-injection test case; `lab/scripts/kill_agents.sh`
  stops Caldera agents left over from an earlier demo (from the host side, so no alert shows).
- Final report: [`docs/reports/final_report.html`](docs/reports/final_report.html), rendered to
  [`SOC_Copilot_Final_Report.pdf`](docs/reports/SOC_Copilot_Final_Report.pdf)
  (Chrome: `--headless=new --no-pdf-header-footer --print-to-pdf`).
- Decisions, problems and findings, the "lessons learned": [`docs/DECISIONS.md`](docs/DECISIONS.md).

## Safety

All attack activity stays inside the isolated range on the VM, against hosts we control; only
Caldera's stock abilities are used, no attack code is written. Range hosts have no internet
route. Caldera, Wazuh and the dashboard are never exposed: published ports are bound to
127.0.0.1 (Docker bypasses host firewalls) and reached only through SSH. Containment can only
target range hosts (allowlist) and only after explicit approval; every proposal and decision
is logged. Secrets (API key, lab credentials, keys) live in git-ignored files.
