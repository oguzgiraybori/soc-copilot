# Implementation plan (v1.1, 22 Nov 2026)

Milestones map to the dates in brief §2. Musts (brief §12) come first; Shoulds after.

| Date | Milestone | Requirements |
|---|---|---|
| Sun 22 Nov | VPS provisioned and hardened; Docker; Wazuh + Caldera images. Repo skeleton, architecture, decision log. Copilot core modules (ingest, correlation, approval gate, reasoning engine, dashboard skeleton) against synthetic data. **Interim report.** | R11.1–R11.2, R3, R5, R8 |
| Mon 23 Nov | Range up with one command: 3 hosts + sink, internal networks, Wazuh agents reporting, benign activity, no internet (verified). Caldera reachable through the SSH tunnel with changed credentials. | R1, R11.3–R11.4 |
| Tue 24 Nov | First end-to-end path: one Caldera scenario on web-01 → Wazuh alerts → Copilot live → dashboard. Ground-truth export + saved-run format. | R2.3, R2.5, R3.2, R7 |
| Wed 25 Nov | 3 scenarios across ≥2 hosts (lateral movement over SSH, collection, exfil to sink). Automated, varied runs (timing, noise level). Detection-coverage check. | R2.1–R2.4, §9 m1 |
| Thu 26 Nov | Labeling + triage classifier, leave-one-scenario-out. Correlation tuned on real runs. | R4, R5, §9 m2 |
| Fri 27 Nov | Reasoning engine on real incidents with verified citations; approval-gated containment live; injection test set. | R6, R8, R9 |
| Sat 28 Nov | Offline replay on the laptop; evaluation harness (measures 1–3 Must, 4–8 Should); ablation. | R7.5, R10, §9 |
| Sun 29 Nov | Scenarios 4–6 if time allows; model comparison (Haiku vs Sonnet); peak memory; outside port check. | §12 Should/Could |
| Mon 30 Nov | Demo rehearsal (live + offline fallback), classroom connection test, all runs copied to the laptop. | §10, R11.6 |
| Tue 1 / Thu 3 Dec | **Final demo.** | §10 |
| Sat 5 Dec | **Written report** (8–10 pages) from `soc-copilot eval` outputs; VPS deleted after all data is on the laptop. | §15, R11.6 |
