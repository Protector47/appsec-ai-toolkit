"""Shared severity scale used by every tool in the kit."""

from __future__ import annotations

from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: object, default: Severity | None = None) -> Severity:
        """Map the many spellings scanners use onto one scale."""
        if isinstance(value, Severity):
            return value
        text = str(value or "").strip().upper()
        aliases = {
            "INFORMATIONAL": "INFO",
            "INFORMATION": "INFO",
            "NOTE": "INFO",
            "NONE": "INFO",
            "UNKNOWN": "INFO",
            "WARNING": "MEDIUM",
            "WARN": "MEDIUM",
            "MODERATE": "MEDIUM",
            "ERROR": "HIGH",
            "IMPORTANT": "HIGH",
            "SEVERE": "CRITICAL",
        }
        text = aliases.get(text, text)
        try:
            return cls[text]
        except KeyError:
            if default is not None:
                return default
            raise ValueError(f"unknown severity: {value!r}") from None

    @classmethod
    def from_cvss(cls, score: float) -> Severity:
        """CVSS v3.x qualitative rating."""
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @property
    def label(self) -> str:
        return self.name.capitalize()
