"""Oh Its Vuln - offensive security automation framework."""

from pathlib import Path

__version__ = (Path(__file__).resolve().parents[2] / "VERSION").read_text().strip()
