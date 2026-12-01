"""Triage existing scanner output. Reads JSON files you already have; scans nothing."""

from .engine import Cluster, TriageResult, triage
from .parsers import RawFinding, load

__all__ = ["Cluster", "RawFinding", "TriageResult", "load", "triage"]
