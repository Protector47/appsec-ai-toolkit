"""Turn a structured findings file into a VAPT report (Markdown and HTML)."""

from .cvss import base_score
from .model import FindingsError, ReportData, load, parse
from .render import executive_summary, to_html, to_markdown

__all__ = ["FindingsError", "ReportData", "base_score", "executive_summary", "load", "parse", "to_html", "to_markdown"]
