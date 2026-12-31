from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .severity import norm_sev

class RuleError(Exception):
    """Raised for rule syntax / compile problems (with location)."""

    def __init__(self, msg: str, rule: str = "", line: int = 0, source: str = "") -> None:
        self.msg, self.rule, self.line, self.source = msg, rule, line, source
        where = []
        if source:
            where.append(source)
        if line:
            where.append(f"line {line}")
        if rule:
            where.append(f"rule {rule}")
        super().__init__(f"{msg}" + (f"  ({', '.join(where)})" if where else ""))

class RuleString:
    """One compiled `$id = ...` definition — always a bytes regex internally."""

    __slots__ = ("ident", "kind", "raw", "modifiers", "pattern", "regex", "max_len", "private")

    def __init__(self, ident: str, kind: str, raw: str, modifiers: List[str]) -> None:
        self.ident     = ident          # "$a" (anonymous "$" gets renamed $_1, ...)
        self.kind      = kind           # text | hex | regex
        self.raw       = raw            # literal as written
        self.modifiers = modifiers
        self.pattern: bytes = b""
        self.regex: Optional[re.Pattern] = None
        self.max_len   = 0              # used to size the chunk overlap window
        self.private   = "private" in modifiers

    def describe(self) -> str:
        mods = (" " + " ".join(self.modifiers)) if self.modifiers else ""
        return f"{self.ident} = {self.raw}{mods}"

class Rule:
    """A parsed and compiled rule."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.tags: List[str] = []
        self.meta: Dict[str, Any] = {}
        self.strings: List[RuleString] = []
        self.condition_src: str = ""
        self.condition: Any = None       # AST node
        self.source: str = ""            # file the rule came from
        self.line: int = 0
        self.builtin: bool = False
        self.private: bool = False

    @property
    def severity(self) -> str:
        return norm_sev(self.meta.get("severity", "medium"))

    @property
    def description(self) -> str:
        return str(self.meta.get("description", ""))

    @property
    def max_len(self) -> int:
        return max([s.max_len for s in self.strings] or [0])

    def string_map(self) -> Dict[str, RuleString]:
        return {s.ident: s for s in self.strings}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name, "tags": self.tags, "meta": self.meta,
            "severity": self.severity, "source": self.source, "builtin": self.builtin,
            "strings": [s.describe() for s in self.strings],
            "condition": self.condition_src,
        }
