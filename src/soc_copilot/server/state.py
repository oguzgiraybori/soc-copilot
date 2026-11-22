"""In-memory picture of everything the dashboard shows, rebuilt from StreamEvents (R7).

Why: ``GET /api/state`` returns ``snapshot()``, so a page reload (or a browser that
missed events) gets the whole picture back at once and then follows /api/stream.
The same ``apply()`` runs live and in offline replay (R7.5).

Host colours in the attack graph (R7.1) follow one rule, implemented the same way in
dashboard/static/app.js:

* clean / suspicious / compromised come from the correlator: a host gets the most
  severe state that any incident gives it (an incident's "isolated" value is ignored);
* "isolated" comes only from ``host_state`` events, which the server publishes when
  the approval gate executes or reverts an isolation (R8). It overrides the colour.
"""

from __future__ import annotations

import threading
from collections import deque
from typing import Any

from soc_copilot.models import UNTRUSTED_ALERT_FIELDS, StreamEvent

#: Order used to pick the "worst" state of a host across incidents.
SEVERITY = {"clean": 0, "suspicious": 1, "compromised": 2}

#: The range (R1.1). The CLI normally passes these from the configuration.
DEFAULT_HOSTS = {"web-01": "10.10.0.11", "db-01": "10.10.0.12", "ws-01": "10.10.0.13", "sink-01": "10.10.0.99"}
DEFAULT_ROLES = {
    "web-01": "web server",
    "db-01": "database server",
    "ws-01": "workstation (alice)",
    "sink-01": "exfil sink",
}


class DashboardState:
    """Applies StreamEvents to a snapshot: recent alerts, incidents, analyses, proposals,
    host states, audit trail, LLM spend, mode and status. Thread-safe."""

    def __init__(
        self,
        hosts: dict[str, str] | None = None,
        roles: dict[str, str] | None = None,
        mode: str = "live",
        title: str = "SOC Copilot",
        max_alerts: int = 2000,
    ) -> None:
        self.hosts = dict(DEFAULT_HOSTS if hosts is None else hosts)  # name -> range IP
        self.roles = dict(DEFAULT_ROLES if roles is None else roles)  # name -> role label
        self.mode = mode  # "live" or "replay" (create_app sets it)
        self.title = title
        self.max_alerts = max_alerts
        self._lock = threading.RLock()
        self._last_seq = 0
        self._alerts: deque[dict[str, Any]] = deque()  # recent TriagedAlert dicts, oldest first
        self._alert_by_id: dict[str, dict[str, Any]] = {}
        self._pinned: dict[str, dict[str, Any]] = {}  # alerts cited by incidents: never evicted
        self._counters = {"received": 0, "kept": 0, "set_aside": 0}
        self._incidents: dict[str, dict[str, Any]] = {}
        self._analyses: dict[str, dict[str, Any]] = {}  # incident id -> latest analysis
        self._proposals: dict[str, dict[str, Any]] = {}
        self._audit: list[dict[str, Any]] = []
        self._isolated: set[str] = set()
        self._extra_hosts: list[str] = []  # hosts seen in events but not configured
        self._spend: dict[str, Any] = {}
        self._status: dict[str, Any] = {}

    # ------------------------------------------------------------- applying

    def apply(self, event: StreamEvent) -> None:
        """Update the snapshot with one event (registered as an EventBus listener)."""
        with self._lock:
            if event.seq <= self._last_seq:
                return  # already applied (e.g. the listener was registered twice)
            self._last_seq = event.seq
            d = event.data
            if event.type == "alert":
                self._add_alert(d)
            elif event.type == "incident":
                self._set_incident(d)
            elif event.type == "analysis":
                self._set_analysis(d)
            elif event.type == "proposal":
                self._proposals[d["id"]] = d
            elif event.type == "audit":
                self._audit.append(d)
            elif event.type == "host_state":
                self._set_host_state(d)
            elif event.type == "spend":
                self._spend = dict(d)
            elif event.type == "status":
                self._status.update(d)  # partial updates accumulate

    def _add_alert(self, d: dict[str, Any]) -> None:
        alert_id = d.get("alert", {}).get("id")
        if alert_id is None or alert_id in self._alert_by_id:
            return  # malformed or duplicate
        self._counters["received"] += 1
        self._counters["kept" if d.get("kept") else "set_aside"] += 1
        self._alerts.append(d)
        self._alert_by_id[alert_id] = d
        while len(self._alerts) > self.max_alerts:
            old = self._alerts.popleft()
            self._alert_by_id.pop(old["alert"]["id"], None)

    def _set_incident(self, d: dict[str, Any]) -> None:
        old = self._incidents.get(d["id"])
        if old is not None and old.get("version", 0) > d.get("version", 0):
            return  # an older version arrived late
        self._incidents[d["id"]] = d
        for event in d.get("events", []):  # keep cited alerts available for the detail view
            alert = self._alert_by_id.get(event.get("alert_id"))
            if alert is not None:
                self._pinned[alert["alert"]["id"]] = alert
        for host in d.get("hosts", []):
            self._ensure_host(host)
        for edge in d.get("edges", []):
            self._ensure_host(edge.get("src"))
            self._ensure_host(edge.get("dst"))

    def _set_analysis(self, d: dict[str, Any]) -> None:
        old = self._analyses.get(d["incident_id"])
        if old is not None and old.get("incident_version", 0) > d.get("incident_version", 0):
            return
        self._analyses[d["incident_id"]] = d

    def _set_host_state(self, d: dict[str, Any]) -> None:
        host = d["host"]
        self._ensure_host(host)
        if d.get("state") == "isolated":
            self._isolated.add(host)
        else:
            self._isolated.discard(host)

    def _ensure_host(self, host: str | None) -> None:
        if host and host not in self.hosts and host not in self._extra_hosts:
            self._extra_hosts.append(host)

    # --------------------------------------------------------------- reading

    @property
    def last_seq(self) -> int:
        return self._last_seq

    def base_host_state(self, host: str) -> str:
        """The most severe state any incident gives ``host`` (isolation not considered)."""
        with self._lock:
            best = "clean"
            for incident in self._incidents.values():
                state = incident.get("host_states", {}).get(host)
                if state in SEVERITY and SEVERITY[state] > SEVERITY[best]:
                    best = state
            return best

    def host_state(self, host: str) -> str:
        """What the graph shows: "isolated" if the gate isolated the host, else its base state."""
        with self._lock:
            return "isolated" if host in self._isolated else self.base_host_state(host)

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        """Full TriagedAlert (including the raw Wazuh JSON) for the alert detail view."""
        with self._lock:
            return self._alert_by_id.get(alert_id) or self._pinned.get(alert_id)

    def snapshot(self) -> dict[str, Any]:
        """Everything the dashboard needs, as plain JSON types.

        Alerts in the list leave out ``raw`` to keep the snapshot small; the detail
        view fetches the full alert from /api/alerts/{id}.
        """
        with self._lock:
            names = list(self.hosts) + self._extra_hosts
            return {
                "title": self.title,
                "mode": self.mode,
                "last_seq": self._last_seq,
                "untrusted_fields": list(UNTRUSTED_ALERT_FIELDS),
                "counters": dict(self._counters),
                "spend": dict(self._spend),
                "status": dict(self._status),
                "hosts": [
                    {
                        "name": name,
                        "ip": self.hosts.get(name),
                        "role": self.roles.get(name, ""),
                        "state": self.host_state(name),
                        "isolated": name in self._isolated,
                    }
                    for name in names
                ],
                "alerts": [_without_raw(a) for a in self._alerts],
                # Stored dicts are replaced, never changed in place, so shallow copies are safe.
                "incidents": dict(self._incidents),
                "analyses": dict(self._analyses),
                "proposals": dict(self._proposals),
                "audit": list(self._audit),
            }


def _without_raw(triaged: dict[str, Any]) -> dict[str, Any]:
    alert = {k: v for k, v in triaged.get("alert", {}).items() if k != "raw"}
    return {**triaged, "alert": alert}
