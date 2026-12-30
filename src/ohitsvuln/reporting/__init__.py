"""Reporting: serialize findings."""

from ohitsvuln.reporting.json_report import to_json
from ohitsvuln.reporting.markdown_report import to_markdown

__all__ = ["to_json", "to_markdown"]
