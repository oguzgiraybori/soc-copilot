"""``python -m soc_copilot ...`` is the same as the ``soc-copilot`` command (soc_copilot.cli)."""

from soc_copilot.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
