# soc-copilot

SOC Copilot: an AI assistant for the SOC analyst, on a self-built cyber range.
Architecture and module contract: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md);
decisions and problems: [docs/DECISIONS.md](docs/DECISIONS.md).

## Development quickstart

Python 3.12+ (laptop: Windows, VPS: Ubuntu 24.04). On Linux use `.venv/bin/python` instead of
`.venv/Scripts/python`.

```sh
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest                  # all tests; no network, no API key needed
```

The command line is `soc-copilot` (or `python -m soc_copilot`). A first offline round trip:

```sh
soc-copilot synth --out runs --seed 1 --count 3        # synthetic runs (add --inject for R9 tests)
soc-copilot label runs/<run>                            # labels from ground truth (lab runs)
soc-copilot train --runs runs --loso                    # triage model -> models/triage.joblib
soc-copilot process runs/synthetic-lateral-0001         # whole pipeline offline -> <run>/copilot/
soc-copilot serve --mode replay --run runs/synthetic-lateral-0001 --speed 20
```

Then open http://127.0.0.1:8000/. In replay the analyst approves or rejects proposals live,
against a simulated executor; nothing real is touched.

- `process --reasoner template` (default) uses no LLM; `--reasoner mock` runs the LLM path with a
  canned answer; `--reasoner anthropic` calls the API and costs money (spend cap in the config).
  `process` refuses to overwrite a run's existing `copilot/` outputs unless given `--force`.
- Configuration: `config/default.toml`. Put machine-specific changes in the git-ignored
  `config/local.toml` (only the keys that differ). The Anthropic API key goes into the
  git-ignored file `secrets/anthropic_api_key`, never into the config or the environment.
- Live mode on the VPS: `soc-copilot serve --mode live` follows Wazuh's `alerts.json`,
  isolates hosts with Docker after approval and records into `runs/live-<time>/`. The
  dashboard is reached through an SSH tunnel (`ssh -N -L 8000:127.0.0.1:8000 soc@<vps>`).
