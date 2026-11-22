"""Configuration: config/default.toml + the optional, git-ignored config/local.toml."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

from soc_copilot.config import load_config, merge

REPO = Path(__file__).resolve().parents[1]
CONFIG = REPO / "config"


@pytest.fixture
def config_dir(tmp_path):
    """A copy of the real default.toml in a project folder of its own."""
    directory = tmp_path / "project" / "config"
    directory.mkdir(parents=True)
    shutil.copy(CONFIG / "default.toml", directory / "default.toml")
    return directory


def test_defaults_describe_the_range():
    config = load_config(CONFIG, use_local=False)
    assert config.range.hosts == {"web-01": "10.10.0.11", "db-01": "10.10.0.12",
                                  "ws-01": "10.10.0.13", "sink-01": "10.10.0.99"}
    assert sorted(config.range.allowlist) == sorted(config.range.hosts)  # R8.3
    assert set(config.range.containers) == set(config.range.hosts)
    assert config.range.network == "soc-lab_range"  # compose project "soc-lab", network "range"
    assert (config.llm.provider, config.llm.model, config.llm.spend_cap_usd) == ("anthropic", "claude-haiku-5-5", 30.0)
    assert (config.server.host, config.server.port) == ("127.0.0.1", 8000)  # localhost only (R11.3)
    assert (config.analysis.min_events, config.analysis.quiet_s, config.analysis.max_interval_s) == (2, 8, 45)
    # Relative paths are resolved against the project root; a POSIX absolute path stays as it is.
    assert config.root == REPO
    assert config.paths.triage_model == REPO / "models" / "triage.joblib"
    assert config.llm.api_key_file == REPO / "secrets" / "anthropic_api_key"
    assert config.paths.alerts_file.as_posix() == "/var/ossec/logs/alerts/alerts.json"


def test_no_secrets_in_the_repository_config():
    text = (CONFIG / "default.toml").read_text(encoding="utf-8")
    assert "sk-ant" not in text
    ignored = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "config/local.toml" in ignored and "secrets/" in ignored


def test_local_toml_overrides_key_by_key(config_dir):
    (config_dir / "local.toml").write_text('[llm]\nprovider = "template"\n\n[paths]\nruns_dir = "data/runs"\n',
                                           encoding="utf-8")
    config = load_config(config_dir)
    assert config.llm.provider == "template"
    assert config.llm.model == "claude-haiku-5-5"  # untouched keys keep their default
    assert config.paths.runs_dir == config_dir.parent / "data" / "runs"
    assert load_config(config_dir, use_local=False).llm.provider == "anthropic"


@pytest.mark.parametrize("local, message", [
    ('[llm]\nprovidr = "template"\n', "unknown key(s) in [llm]: providr"),
    ('[lmm]\nprovider = "template"\n', "unknown configuration section(s): lmm"),
])
def test_typos_in_local_toml_are_errors(config_dir, local, message):
    (config_dir / "local.toml").write_text(local, encoding="utf-8")
    with pytest.raises(ValueError, match=re.escape(message)):
        load_config(config_dir)


def test_merge_is_recursive_and_replaces_lists():
    base = {"range": {"hosts": {"a": "1", "b": "2"}, "allowlist": ["a", "b"]}, "server": {"port": 8000}}
    merged = merge(base, {"range": {"hosts": {"b": "3"}, "allowlist": ["a"]}})
    assert merged == {"range": {"hosts": {"a": "1", "b": "3"}, "allowlist": ["a"]}, "server": {"port": 8000}}
    assert base["range"]["hosts"]["b"] == "2"  # the inputs are not changed
