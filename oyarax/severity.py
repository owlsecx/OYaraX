from __future__ import annotations

from typing import Any, Dict, List

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

def norm_sev(sev: Any) -> str:
    s = str(sev or "medium").strip().lower()
    aliases = {"crit": "critical", "hi": "high", "med": "medium", "moderate": "medium",
               "warn": "medium", "warning": "medium", "lo": "low", "informational": "info"}
    s = aliases.get(s, s)
    return s if s in _SEV_RANK else "medium"

def sev_label(sev: str) -> str:
    sev = norm_sev(sev)
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, threshold: str) -> bool:
    return _SEV_RANK.get(norm_sev(sev), 0) >= _SEV_RANK.get(norm_sev(threshold), 0)
