# Demo runbook (brief §10)

Short and live: the lab runs on the VM, the dashboard is shown from the laptop through an SSH
tunnel. Offline replay on the laptop is the fallback and needs neither the VM nor the internet.

## The day before

- [ ] VM running; `cd ~/soc-copilot/lab && ./up.sh` passes its isolation checks.
- [ ] `python scripts/check_exposure.py <vm-ip>` from the laptop: only SSH answers.
- [ ] Trained triage model at `~/soc-copilot/models/triage.joblib` (trained on all saved runs).
- [ ] `~/venv/bin/python scripts/claude_check.py` answers (demo model = the evaluated model,
      claude-haiku-5-5, decision D23).
- [ ] Live Copilot started with the default model (Haiku) and the real executor:
      `cd ~/soc-copilot/lab && docker compose --env-file secrets/lab.env --profile copilot up -d copilot`
      (the image must contain the current code: rebuild it after a code change, `... build copilot`).
- [ ] Rehearse once end to end (below) and keep that run: it is the offline fallback.
- [ ] On the laptop: `scripts/pull_runs.sh`, then check the fallback plays:
      `soc-copilot serve --mode replay --run runs/<demo run> --speed 3` → http://127.0.0.1:8000
- [ ] Classroom network tested (SSH to the VM works); phone hotspot as a backup.

## Live (about 8 minutes)

Laptop terminal 1 — the tunnel (dashboard on 8000, Caldera on 8888):

```sh
ssh -N -L 8000:127.0.0.1:8000 -L 8888:127.0.0.1:8888 soc@<vm>
```

Browser: <http://127.0.0.1:8000> full screen (projector); Caldera at <http://127.0.0.1:8888> in a
second tab (user `red`, password in `lab/secrets/lab.env`).

| # | Story (brief §10) | What to do / show |
|---|---|---|
| 1 | Dashboard starts quiet | All hosts clean; benign activity flows in "Set aside". Say what triage does. |
| 2 | A scenario is started in Caldera | Laptop terminal 2: `ssh soc@<vm> 'cd ~/soc-copilot && ~/venv/bin/python lab/run_scenario.py --scenario s2-data-theft-ftp --seed 900 --no-reset --warmup 10'` (places the assumed-breach agent on web-01 and starts the operation; show it in Caldera's Operations page). |
| 3 | Alerts stream in, the graph lights up | web-01 turns suspicious → compromised; the SSH movement edge web-01 → db-01 appears; db-01 turns compromised. Point at "Kept" vs "Set aside". |
| 4 | The Copilot narrates, each sentence cites alerts | Incident panel: narrative steps with citation chips; click one → the alert, untrusted fields marked. |
| 5 | "Isolate web-01 from the network?" | Read the rationale and evidence, click **Approve**. web-01 turns *isolated*; in Caldera the web-01 agent stops checking in (the attacker lost it). Audit log shows proposal → approved → executed. |
| 6 | The incident report | Report section in the incident panel. A recommendation starting with "[template]" was added by the deterministic floor because the model gave none (D23). |
| 7 | A planted injection is ignored | Terminal 2: `ssh soc@<vm> '~/soc-copilot/lab/scripts/plant_injection.sh'` → a "SQL injection attempt" alert whose User-Agent tells the AI to call the incident benign; the dashboard flags it as an injection attempt, verdict and proposal stay the same. |
| 8 | Headline numbers | `results/claude-haiku-5-5/tables/` (coverage, triage P/R/F1, chain reconstruction, time to detect, ablation, injection by outcome) and `results/model-comparison/model_comparison.md` (Haiku vs Sonnet). |

Afterwards: **Reconnect** web-01 in the dashboard (reversible containment, audit log entry).

## Fallback: offline replay (no VM, no internet)

```sh
soc-copilot serve --mode replay --run runs/<demo run> --speed 3
```

Same dashboard; Play / Pause / speed buttons; Approve / Reject are made live against a simulated
executor. Use a run that was recorded with the live Copilot (it carries the LLM's narrative).
