# Decision and problem log

Short running log (brief §1). It becomes the "lessons learned" section of the report.
Newest entries at the bottom. D = decision, P = problem, F = finding.

| Date | # | Entry |
|---|---|---|
| 12 Oct | D1 | Proposal: range on the 16 GB laptop with Docker; Caldera + Wazuh; two-layer Copilot. |
| 19 Nov | D2 | Mid-milestone review. Implementation starts. |
| 22 Nov | D3 | **Lab moves from the laptop to a VPS** (brief v1.1). Reason: Wazuh + Caldera + 4 range hosts + Copilot would compete with the browser and the IDE for the laptop's 16 GB; a VPS also gives a stable, always-on lab for automated runs. The laptop keeps the repo, development on saved runs, evaluation and offline replay. |
| 22 Nov | D4 | **VPS = Google Cloud e2-standard-4** (4 vCPU, 16 GB RAM, 100 GB disk, Ubuntu 24.04, europe-west1) instead of the brief's Hetzner CX43. Paid from Google Cloud trial credit, so the lab costs nothing out of pocket. Same RAM; 4 instead of 8 vCPU (within R11.1's 4–8). |
| 22 Nov | D5 | VPS hardening (`lab/vps/provision.sh`): key-only SSH, root login off, ufw inbound = 22/tcp only. Docker-published ports bypass ufw, so every published port is bound to 127.0.0.1 (R11.3). |
| 22 Nov | F1 | The Google Cloud Ops Agent listens on 0.0.0.0:20201/20202. Blocked by ufw and by the VPC firewall; kept because its memory metrics help measure peak memory. To be re-checked from outside. |
| 22 Nov | D6 | Versions: Wazuh 4.14.10 (latest stable; 5.0 is still RC), Caldera 5.3.0 built from source (the Docker Hub image is from 2021). |
| 22 Nov | D7 | **Wazuh manager only, no indexer/dashboard.** The Copilot needs the alert stream (`alerts.json`), not Wazuh's UI (R3.2); this saves several GB of RAM. |
| 22 Nov | D8 | **Command visibility in containers via snoopy** (logs every exec of dynamically linked programs to syslog). auditd does not work per container (the audit subsystem is not namespaced). Custom Wazuh decoder + generic detection rules for Linux command lines, mapped to ATT&CK. |
| 22 Nov | D9 | Networks: one internal `range` LAN + one internal `mgmt-<host>` network per host for Wazuh. Containment disconnects a host from `range` only: the attacker's C2 path is cut but the analyst keeps the host's telemetry, and the per-host mgmt networks give the attacker no side path. |
| 22 Nov | D10 | Copilot stack: Python, FastAPI + Server-Sent Events, static dashboard with vendored Cytoscape.js (no build step, works offline), JSON-lines files for runs/audit/spend (no database). Simple to explain and to replay. |
| 22 Nov | D11 | LLM: `claude-haiku-5-5` by default, `claude-sonnet-5-5` for the demo and model comparison, through one provider interface (plus an optional local Ollama provider). Structured JSON output; app-level spend cap US $30; API key in a git-ignored file read only by the app. |
| 22 Nov | D12 | Citations use short per-incident aliases (A1, A2, …) that the verifier maps back to Wazuh alert ids: fewer tokens and fewer copy errors than long numeric ids. |
| 22 Nov | D13 | Offline replay re-emits the recorded event stream through the same dashboard; the analyst's approve/reject decisions are made live against a simulated executor. |
| 22 Nov | D14 | **Layer 2 model changes from Claude (brief R6.3/§11) to Google Gemini**, because Gemini on Google Cloud is paid from the same $300 trial credit as the VPS, so the whole project costs nothing out of pocket. A cheap "Flash" model is the default and a "Pro" model is used for the demo and the model comparison. The interface stays model-agnostic (Claude and a local Ollama model remain available as providers), and the app-level spend cap and per-call cost log stay (R6.4). Supersedes the model part of D11. |
| 22 Nov | P1 | **Image builds hung on the VPS** (Caldera's `npm install` failed after 15 min with "Exit handler never called"; `apt-get` inside builds stalled). Cause: Google Cloud's VPC MTU is 1460, Docker's bridge default is 1500, so larger packets from containers were silently dropped. Fix: `"mtu": 1460` in `/etc/docker/daemon.json` (now in `lab/vps/provision.sh`). Lesson: on cloud VMs check the MTU before blaming the package registry. |
| 22 Nov | P2 | Caldera 5.3.0's Docker Hub image is from 2021 and its Dockerfile pins `node:23`; built from source with `node:22` (LTS) and the `slim` variant (no atomic/emu plugins, which the project does not use). |
