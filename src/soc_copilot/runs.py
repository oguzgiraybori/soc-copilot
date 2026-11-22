"""Saved runs on disk (ARCHITECTURE 4.2; R2.5).

One run = one directory of plain JSON-lines files. Runs can then be copied from
the VPS with tar, inspected with a text editor, and replayed offline without a
database (D10):

    runs/<run_id>/
      meta.json                RunMeta
      alerts.jsonl             Alert (normalized, with raw)
      alerts.raw.jsonl         raw Wazuh alerts, as saved by lab/run_scenario.py
                               (read when alerts.jsonl is missing)
      ground_truth.jsonl       GroundTruthStep
      benign.jsonl             BenignAction
      labels.jsonl             AlertLabel      (written by the labeler)
      copilot/events.jsonl     StreamEvent     (recorded live, or produced offline)
      copilot/llm_calls.jsonl  LLMCall
      copilot/audit.jsonl      AuditEvent

Every file is written as UTF-8 with LF line endings, also on Windows: pydantic
writes non-ASCII characters as they are, and Windows' default code page would
otherwise garble them. Readers skip blank and malformed lines with a warning
(for example a half-written last line after a crash), so one bad line does not
break a whole replay. A missing file reads as an empty list.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from soc_copilot.ingest.wazuh import iter_alerts_file
from soc_copilot.models import (
    Alert,
    AlertLabel,
    AuditEvent,
    BenignAction,
    GroundTruthStep,
    LLMCall,
    RunMeta,
    StreamEvent,
)

log = logging.getLogger(__name__)

META_FILE = "meta.json"
ALERTS_FILE = "alerts.jsonl"
RAW_ALERTS_FILE = "alerts.raw.jsonl"  # lab/run_scenario.py always writes this one
GROUND_TRUTH_FILE = "ground_truth.jsonl"
BENIGN_FILE = "benign.jsonl"
LABELS_FILE = "labels.jsonl"
EVENTS_FILE = "copilot/events.jsonl"
LLM_CALLS_FILE = "copilot/llm_calls.jsonl"
AUDIT_FILE = "copilot/audit.jsonl"

# A run id becomes a directory name: no path separators, no "." or "..".
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")

M = TypeVar("M", bound=BaseModel)


# ------------------------------------------------------------ JSON-lines helpers


def _write_jsonl(path: Path, items: Iterable[BaseModel]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for item in items:
            fh.write(item.model_dump_json() + "\n")


def _append_jsonl(path: Path, item: BaseModel) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(item.model_dump_json() + "\n")


def _read_jsonl(path: Path, model: type[M]) -> list[M]:
    if not path.is_file():
        return []
    items: list[M] = []
    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                items.append(model.model_validate_json(line))
            except ValidationError as err:
                log.warning("%s:%d: skipping malformed %s line (%s)", path, lineno, model.__name__, err)
    return items


def _utc(ts: datetime) -> datetime:
    """Aware UTC datetime (a naive one is taken as UTC), so runs always compare."""
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


# ---------------------------------------------------------------------- RunDir


class RunDir:
    """One saved run directory. Make it with ``RunDir.create`` or ``RunDir.open``."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @classmethod
    def create(cls, root: str | Path, meta: RunMeta, exist_ok: bool = False) -> RunDir:
        """Create ``<root>/<meta.run_id>/`` with its meta.json (and copilot/).

        Refuses to touch an existing run unless ``exist_ok`` is true, so a
        recorded run is never lost by accident. With ``exist_ok`` only meta.json
        is rewritten; the other files stay until their ``write_*`` is called.
        """
        if not _RUN_ID.fullmatch(meta.run_id):
            raise ValueError(f"invalid run id {meta.run_id!r}: use letters, digits, '.', '_' and '-'")
        run = cls(Path(root) / meta.run_id)
        if (run.path / META_FILE).exists() and not exist_ok:
            raise FileExistsError(f"run already exists: {run.path}")
        (run.path / "copilot").mkdir(parents=True, exist_ok=True)
        run.write_meta(meta)
        return run

    @classmethod
    def open(cls, path: str | Path) -> RunDir:
        """Open an existing run directory (it must contain meta.json)."""
        run = cls(path)
        if not (run.path / META_FILE).is_file():
            raise FileNotFoundError(f"not a saved run (no {META_FILE}): {run.path}")
        return run

    def __repr__(self) -> str:
        return f"RunDir({str(self.path)!r})"

    @property
    def run_id(self) -> str:
        return self.path.name

    # --- meta (read from disk every time, so it is never stale)
    @property
    def meta(self) -> RunMeta:
        return RunMeta.model_validate_json((self.path / META_FILE).read_text(encoding="utf-8-sig"))

    def write_meta(self, meta: RunMeta) -> None:
        self.path.mkdir(parents=True, exist_ok=True)
        (self.path / META_FILE).write_text(meta.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n")

    # --- alerts (the reader also accepts raw Wazuh alert lines)
    def read_alerts(self) -> list[Alert]:
        """alerts.jsonl; if it is missing, the raw Wazuh alerts in alerts.raw.jsonl.

        The lab runner writes alerts.jsonl only when it can import the ingest module,
        but it always writes alerts.raw.jsonl, so a run from the range is never unreadable.
        """
        for name in (ALERTS_FILE, RAW_ALERTS_FILE):
            path = self.path / name
            if path.is_file():
                return list(iter_alerts_file(path))
        return []

    def write_alerts(self, alerts: Iterable[Alert]) -> None:
        _write_jsonl(self.path / ALERTS_FILE, alerts)

    def append_alert(self, alert: Alert) -> None:
        _append_jsonl(self.path / ALERTS_FILE, alert)

    # --- ground truth and benign actions
    def read_ground_truth(self) -> list[GroundTruthStep]:
        return _read_jsonl(self.path / GROUND_TRUTH_FILE, GroundTruthStep)

    def write_ground_truth(self, steps: Iterable[GroundTruthStep]) -> None:
        _write_jsonl(self.path / GROUND_TRUTH_FILE, steps)

    def read_benign(self) -> list[BenignAction]:
        return _read_jsonl(self.path / BENIGN_FILE, BenignAction)

    def write_benign(self, actions: Iterable[BenignAction]) -> None:
        _write_jsonl(self.path / BENIGN_FILE, actions)

    # --- labels
    def read_labels(self) -> list[AlertLabel]:
        return _read_jsonl(self.path / LABELS_FILE, AlertLabel)

    def write_labels(self, labels: Iterable[AlertLabel]) -> None:
        _write_jsonl(self.path / LABELS_FILE, labels)

    # --- copilot output (append_* are used while recording live)
    def read_events(self) -> list[StreamEvent]:
        return _read_jsonl(self.path / EVENTS_FILE, StreamEvent)

    def write_events(self, events: Iterable[StreamEvent]) -> None:
        _write_jsonl(self.path / EVENTS_FILE, events)

    def append_event(self, event: StreamEvent) -> None:
        _append_jsonl(self.path / EVENTS_FILE, event)

    def read_llm_calls(self) -> list[LLMCall]:
        return _read_jsonl(self.path / LLM_CALLS_FILE, LLMCall)

    def write_llm_calls(self, calls: Iterable[LLMCall]) -> None:
        _write_jsonl(self.path / LLM_CALLS_FILE, calls)

    def append_llm_call(self, call: LLMCall) -> None:
        _append_jsonl(self.path / LLM_CALLS_FILE, call)

    def read_audit(self) -> list[AuditEvent]:
        return _read_jsonl(self.path / AUDIT_FILE, AuditEvent)

    def write_audit(self, events: Iterable[AuditEvent]) -> None:
        _write_jsonl(self.path / AUDIT_FILE, events)

    def append_audit(self, event: AuditEvent) -> None:
        _append_jsonl(self.path / AUDIT_FILE, event)


def list_runs(root: str | Path) -> list[RunDir]:
    """All runs under ``root``, oldest first (by ``meta.started_at``, then run id).

    Directories without a readable meta.json are skipped with a warning.
    """
    root = Path(root)
    if not root.is_dir():
        return []
    found: list[tuple[datetime, str, RunDir]] = []
    for child in root.iterdir():
        if not (child / META_FILE).is_file():
            continue
        run = RunDir(child)
        try:
            meta = run.meta
        except (ValidationError, OSError, ValueError) as err:
            log.warning("skipping %s: unreadable %s (%s)", child, META_FILE, err)
            continue
        found.append((_utc(meta.started_at), meta.run_id, run))
    found.sort(key=lambda item: (item[0], item[1]))
    return [run for _, _, run in found]
