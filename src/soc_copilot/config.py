"""Configuration: config/default.toml, with the optional, git-ignored config/local.toml on top.

Why: modules take explicit constructor arguments and never read configuration themselves
(ARCHITECTURE 4); only cli.py turns this configuration into objects. One TOML file in git
holds every default, so the values can be read and defended in one place; machine-specific
changes (a VPS path, the template reasoner on the laptop) go into local.toml, which is
merged on top key by key. Secrets are never in either file: the API key stays in its own
git-ignored file, read only by its provider; Gemini on Vertex AI needs no key at all.

An unknown key raises an error, so a typo in local.toml cannot be silently ignored.
Relative paths are resolved against the project root (the folder that holds config/).
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

DEFAULT_FILE = "default.toml"
LOCAL_FILE = "local.toml"


@dataclass(frozen=True)
class RangeConfig:
    hosts: dict[str, str]  # range host name -> IP (R1.1)
    roles: dict[str, str]  # host name -> role label for the dashboard
    network: str  # Docker network that containment disconnects hosts from
    containers: dict[str, str]  # host name -> Docker container name
    allowlist: list[str]  # hosts the approval gate may isolate (R8.3)


@dataclass(frozen=True)
class PathsConfig:
    alerts_file: Path  # Wazuh alerts.json (live mode)
    runs_dir: Path  # saved runs (R2.5)
    triage_model: Path  # trained triage model; rule baseline if missing
    spend_ledger: Path  # JSONL of every hosted LLM call (spend cap, R6.4)


@dataclass(frozen=True)
class TriageConfig:
    baseline_min_level: int


@dataclass(frozen=True)
class CorrelationConfig:
    gap_s: float
    close_after_s: float
    compromise_level: int


@dataclass(frozen=True)
class AnalysisConfig:
    min_events: int
    quiet_s: float
    max_interval_s: float
    max_analyses: int  # per incident; then no automatic re-analysis (P6)


@dataclass(frozen=True)
class LLMConfig:
    provider: str  # gemini | anthropic | ollama | mock | template
    model: str
    api_key_file: Path  # Anthropic key file (provider "anthropic" only)
    effort: str  # thinking depth: Gemini thinking level/budget, Claude effort
    max_tokens: int
    spend_cap_usd: float
    ollama_url: str
    vertex_project: str  # "" = the project of the VM's service account (ADC)
    vertex_location: str
    gemini_api_key_file: str  # "" = Vertex AI with the service account, no key at all


@dataclass(frozen=True)
class ServerConfig:
    host: str
    port: int
    title: str


@dataclass(frozen=True)
class Config:
    root: Path  # project root; relative paths in the files are resolved against it
    range: RangeConfig
    paths: PathsConfig
    triage: TriageConfig
    correlation: CorrelationConfig
    analysis: AnalysisConfig
    llm: LLMConfig
    server: ServerConfig


def default_config_dir() -> Path:
    """``config/`` in the current directory if it has a default.toml, else the repository's."""
    here = Path.cwd() / "config"
    if (here / DEFAULT_FILE).is_file():
        return here
    return Path(__file__).resolve().parents[2] / "config"  # src/soc_copilot/config.py -> repo root


def merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """``base`` with ``override`` on top: tables are merged key by key, other values replaced."""
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(config_dir: str | Path | None = None, *, use_local: bool = True) -> Config:
    """Read ``<config_dir>/default.toml`` (+ ``local.toml`` if present and ``use_local``)."""
    directory = Path(config_dir) if config_dir is not None else default_config_dir()
    data = _read_toml(directory / DEFAULT_FILE)
    local = directory / LOCAL_FILE
    if use_local and local.is_file():
        data = merge(data, _read_toml(local))
    return build_config(data, root=directory.resolve().parent)


def build_config(data: dict[str, Any], root: Path) -> Config:
    """Turn merged TOML data into a ``Config``; every section and key must be present."""
    sections = {"range", "paths", "triage", "correlation", "analysis", "llm", "server"}
    unknown = sorted(set(data) - sections)
    if unknown:
        raise ValueError(f"unknown configuration section(s): {', '.join(unknown)}")

    def path(value: str) -> Path:
        p = Path(value).expanduser()
        # anchor, not is_absolute(): "/var/ossec/..." has no drive letter, so on Windows it is
        # not "absolute", but it is still not relative to the project.
        return p if p.anchor else root / p

    paths = _section(data, "paths", PathsConfig)
    llm = _section(data, "llm", LLMConfig)
    return Config(
        root=root,
        range=_section(data, "range", RangeConfig),
        paths=replace(paths, **{f.name: path(getattr(paths, f.name)) for f in fields(PathsConfig)}),
        triage=_section(data, "triage", TriageConfig),
        correlation=_section(data, "correlation", CorrelationConfig),
        analysis=_section(data, "analysis", AnalysisConfig),
        llm=replace(llm, api_key_file=path(llm.api_key_file)),
        server=_section(data, "server", ServerConfig),
    )


def _read_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:  # tomllib wants a binary file
        return tomllib.load(fh)


def _section(data: dict[str, Any], name: str, cls: type) -> Any:
    """Build one section's dataclass, refusing unknown and missing keys."""
    table = data.get(name, {})
    names = [f.name for f in fields(cls)]
    unknown = sorted(set(table) - set(names))
    missing = [n for n in names if n not in table]
    if unknown:
        raise ValueError(f"unknown key(s) in [{name}]: {', '.join(unknown)}")
    if missing:
        raise ValueError(f"missing key(s) in [{name}]: {', '.join(missing)}")
    return cls(**{n: table[n] for n in names})
