"""The analyst dashboard (R7): static files served by soc_copilot.server.app.

``static/`` holds index.html, app.js (vanilla JS, no framework, no build step) and
style.css (dark, high-contrast theme, R7.4). No third-party scripts and no web fonts, so
offline replay needs no internet (R7.5).
"""

from pathlib import Path

#: Folder with index.html, app.js and style.css.
STATIC_DIR = Path(__file__).resolve().parent / "static"
