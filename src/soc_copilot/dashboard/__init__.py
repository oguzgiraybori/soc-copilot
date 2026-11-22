"""The analyst dashboard (R7): static files served by soc_copilot.server.app.

``static/`` holds index.html, app.js (vanilla JS, no framework, no build step),
style.css (dark, projector-legible theme, R7.4) and ``vendor/cytoscape.min.js``
(Cytoscape.js 3.30.2, MIT, vendored so offline replay needs no internet, R7.5).
"""

from pathlib import Path

#: Folder with index.html, app.js, style.css and vendor/.
STATIC_DIR = Path(__file__).resolve().parent / "static"
