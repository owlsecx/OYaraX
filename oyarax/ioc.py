from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .compiler import compile_string
from .condition import parse_condition
from .rulemodel import Rule, RuleString

_HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}

class IOCSet:
    """Hash IOCs (md5/sha1/sha256 → label) and string IOCs (compiled to a rule)."""

    def __init__(self) -> None:
        self.hashes: Dict[str, str] = {}
        self.strings: List[str] = []
        self.sources: List[str] = []
        self.skipped: int = 0

    def __bool__(self) -> bool:
        return bool(self.hashes or self.strings)

    def load_hashes(self, path: str) -> int:
        """Accept 'hash', 'hash label', 'hash,label', CSV with a hash column, or sha256sum output."""
        p = Path(path).expanduser()
        text = p.read_text(encoding="utf-8", errors="replace")
        added = 0
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", "//", ";")):
                continue
            m = re.search(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])", line)
            if not m:
                self.skipped += 1
                continue
            h = m.group(1).lower()
            rest = (line[:m.start()] + " " + line[m.end():]).strip(" ,;\t*")
            label = re.sub(r"\s+", " ", rest)[:120] or f"{_HASH_LEN[len(h)]} IOC"
            if h not in self.hashes:
                added += 1
            self.hashes[h] = label
        self.sources.append(str(p))
        return added

    def load_strings(self, path: str) -> int:
        p = Path(path).expanduser()
        text = p.read_text(encoding="utf-8", errors="replace")
        added = 0
        for raw in text.splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if len(s) < 4:
                self.skipped += 1
                continue
            if s not in self.strings:
                self.strings.append(s[:512]); added += 1
        self.sources.append(str(p))
        return added

    def check_hashes(self, hashes: Dict[str, str]) -> List[Tuple[str, str, str]]:
        hits = []
        for algo, val in hashes.items():
            if val and val.lower() in self.hashes:
                hits.append((algo, val.lower(), self.hashes[val.lower()]))
        return hits

    def string_rule(self) -> Optional[Rule]:
        """Synthesise a rule matching any string IOC (case-insensitive, ascii+wide)."""
        if not self.strings:
            return None
        r = Rule("IOC_String_List")
        r.meta = {"severity": "high", "description": f"String IOC match ({len(self.strings)} indicators)"}
        r.tags = ["ioc"]
        r.source = ",".join(self.sources) or "<ioc>"
        for i, s in enumerate(self.strings, 1):
            lit = '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
            rs = RuleString(f"$ioc{i}", "text", lit, ["nocase", "ascii", "wide"])
            compile_string(rs, r.name)
            r.strings.append(rs)
        r.condition_src = "any of them"
        r.condition = parse_condition(r.condition_src, r)
        return r

def hash_file(path: str, chunk: int = 1024 * 1024) -> Dict[str, str]:
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            for x in h.values():
                x.update(b)
    return {k: v.hexdigest() for k, v in h.items()}
