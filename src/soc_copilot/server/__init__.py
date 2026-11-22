"""Web server for the dashboard (R7): event bus, dashboard state and the FastAPI app.

* ``bus.EventBus``           every pipeline step publishes StreamEvents here
* ``state.DashboardState``   in-memory snapshot rebuilt from those events (GET /api/state)
* ``app.create_app``         FastAPI app: static dashboard, SSE stream, approval routes
"""

from soc_copilot.server.app import create_app, publish_gate_change, sse_frames
from soc_copilot.server.bus import EventBus, JsonlRecorder
from soc_copilot.server.state import DashboardState

__all__ = ["DashboardState", "EventBus", "JsonlRecorder", "create_app", "publish_gate_change", "sse_frames"]
