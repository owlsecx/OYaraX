from __future__ import annotations

import math
from typing import List, Optional, Tuple

from .colours import C, color

_BLOCK = 64 * 1024

def byte_histogram(data: bytes) -> List[int]:
    """Fast 256-bin histogram using C-level bytes.count()."""
    return [data.count(i.to_bytes(1, "little")) for i in range(256)] if data else [0] * 256

def shannon_from_hist(hist: List[int]) -> float:
    total = sum(hist)
    if total <= 0:
        return 0.0
    ent = 0.0
    for c in hist:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 4)

def shannon(data: bytes) -> float:
    return shannon_from_hist(byte_histogram(data))

def entropy_verdict(ent: Optional[float]) -> Tuple[str, str]:
    """Return (label, colour) describing an entropy value."""
    if ent is None:
        return "n/a", C.DIM
    if ent >= 7.9:
        return "encrypted / random", C.RED + C.BOLD
    if ent >= 7.2:
        return "packed / compressed", C.RED
    if ent >= 6.0:
        return "binary / mixed", C.ORANGE
    if ent >= 4.0:
        return "text / code", C.GREEN
    return "low / sparse", C.BLUE

def entropy_bar(ent: Optional[float], width: int = 24) -> str:
    if ent is None:
        return color("·" * width, C.DIM)
    filled = int(round(width * ent / 8.0))
    return color("█" * filled, entropy_verdict(ent)[1]) + color("░" * (width - filled), C.DIM)
