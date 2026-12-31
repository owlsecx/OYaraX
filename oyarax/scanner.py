from __future__ import annotations

import hashlib
import io
import os
import stat
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .condition import _walk
from .config_store import CONFIG
from .entropy import _BLOCK, byte_histogram, shannon_from_hist
from .evaluator import EvalCtx, Ruleset, _truthy, evaluate
from .ioc import IOCSet
from .magic import identify_magic
from .rulemodel import RuleError
from .severity import _SEV_RANK
from .ui import human_size

class ScanOptions:
    def __init__(self, **kw: Any) -> None:
        self.max_size: int        = int(kw.get("max_size", CONFIG["max_filesize_mb"] * 1024 * 1024))
        self.chunk: int           = max(64 * 1024, int(kw.get("chunk", CONFIG["chunk_kb"] * 1024)))
        self.entropy: bool        = bool(kw.get("entropy", CONFIG["entropy"]))
        self.min_entropy: float   = float(kw.get("min_entropy", CONFIG["min_entropy"]))
        self.hashes: bool         = bool(kw.get("hashes", CONFIG["hashes"]))
        self.follow: bool         = bool(kw.get("follow", CONFIG["follow_symlinks"]))
        self.include: List[str]   = list(kw.get("include", _split_globs(CONFIG["include"])))
        self.exclude: List[str]   = list(kw.get("exclude", _split_globs(CONFIG["exclude"])))
        self.workers: int         = max(1, min(64, int(kw.get("workers", CONFIG["workers"]))))
        self.max_hits: int        = max(1, int(kw.get("max_hits", CONFIG["max_hits_per_str"])))
        self.max_depth: int       = int(kw.get("max_depth", 64))
        self.show_strings: bool   = bool(kw.get("show_strings", True))

def _split_globs(s: str) -> List[str]:
    return [g.strip() for g in str(s or "").split(",") if g.strip()]

class _FileReader:
    """Random-access helper used by uintN() and magic lookups (cached header)."""

    def __init__(self, path: str, head: bytes) -> None:
        self.path, self.head = path, head
        self._fh: Optional[io.BufferedReader] = None

    def __call__(self, off: int, n: int) -> Optional[bytes]:
        if off < 0 or n <= 0:
            return None
        if off + n <= len(self.head):
            return self.head[off:off + n]
        try:
            if self._fh is None:
                self._fh = open(self.path, "rb")
            self._fh.seek(off)
            return self._fh.read(n)
        except OSError:
            return None

    def close(self) -> None:
        if self._fh:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None

def _new_result(path: str) -> Dict[str, Any]:
    return {
        "path": path, "size": 0, "status": "ok", "error": "",
        "type": "", "category": "", "type_detail": "",
        "md5": "", "sha1": "", "sha256": "",
        "entropy": None, "entropy_max_block": None, "entropy_flag": False,
        "matches": [], "ioc_hashes": [], "elapsed_ms": 0,
    }

def scan_file(path: str, ruleset: Ruleset, opts: ScanOptions,
              iocs: Optional[IOCSet] = None) -> Dict[str, Any]:
    """Scan one regular file. Never raises: errors are returned in the result."""
    t0 = time.perf_counter()
    res = _new_result(path)
    reader: Optional[_FileReader] = None
    try:
        st = os.stat(path) if opts.follow else os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            res.update(status="skipped", error="not a regular file")
            return res
        res["size"] = size = st.st_size
        if size > opts.max_size:
            res.update(status="skipped", error=f"larger than max size ({human_size(opts.max_size)})")
            return res
        overlap = ruleset.overlap
        hashers = ({"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
                   if opts.hashes or (iocs and iocs.hashes) else {})
        hist = [0] * 256
        block_max = 0.0
        hits: Dict[str, Dict[str, List[Tuple[int, int]]]] = {r.name: {} for r in ruleset.rules}
        seen: Dict[Tuple[str, str], Set[int]] = {}
        head = b""
        tail = b""
        pos = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(opts.chunk)
                if not chunk:
                    break
                if not head:
                    head = chunk[:max(65536, 32774)]
                for hsh in hashers.values():
                    hsh.update(chunk)
                if opts.entropy:
                    for bo in range(0, len(chunk), _BLOCK):
                        bh = byte_histogram(chunk[bo:bo + _BLOCK])
                        if len(chunk) - bo >= 4096 or size < _BLOCK:
                            block_max = max(block_max, shannon_from_hist(bh))
                        for i in range(256):
                            hist[i] += bh[i]
                buf = tail + chunk
                base = pos - len(tail)
                for rule in ruleset.rules:
                    rh = hits[rule.name]
                    for s in rule.strings:
                        lst = rh.setdefault(s.ident, [])
                        if len(lst) >= opts.max_hits or s.regex is None:
                            continue
                        key = (rule.name, s.ident)
                        sset = seen.setdefault(key, set())
                        for m in s.regex.finditer(buf):
                            off = base + m.start()
                            if off in sset:
                                continue
                            sset.add(off)
                            lst.append((off, max(1, m.end() - m.start())))
                            if len(lst) >= opts.max_hits:
                                break
                pos += len(chunk)
                tail = buf[-overlap:] if overlap else b""
        for k, hsh in hashers.items():
            res[k] = hsh.hexdigest()
        if opts.entropy:
            res["entropy"] = shannon_from_hist(hist) if size else 0.0
            res["entropy_max_block"] = round(block_max, 4)
            res["entropy_flag"] = bool(size >= 256 and res["entropy"] >= opts.min_entropy)
        reader = _FileReader(path, head)
        mg = identify_magic(head, reader)
        res.update(type=mg["type"], category=mg["category"], type_detail=mg["detail"])
        if mg["category"] in ("archive", "image", "audio", "video"):
            res["entropy_flag"] = False            # compressed by nature, says nothing about the content
        # ── evaluate rules (with memoised rule references) ──
        verdict: Dict[str, Optional[bool]] = {}

        def rule_eval(name: str) -> bool:
            if name in verdict:
                return bool(verdict[name])
            r = ruleset.by_name.get(name)
            if r is None:
                return False
            verdict[name] = None                       # recursion guard
            ctx = EvalCtx(hits.get(name, {}), size, res["entropy"], mg["type"], path,
                          reader, rule_eval)
            try:
                verdict[name] = _truthy(evaluate(r.condition, ctx))
            except (RuleError, RecursionError):
                verdict[name] = False
            return bool(verdict[name])

        if res["entropy"] is None:
            # entropy referenced by a rule but disabled globally → compute lazily
            if any(n[0] == "var" and n[1] == "entropy" for r in ruleset.rules for n in _walk(r.condition)):
                res["entropy"] = _quick_entropy(path)
        for rule in ruleset.rules:
            if rule_eval(rule.name) and not rule.private:
                strs = []
                for s in rule.strings:
                    lst = hits[rule.name].get(s.ident, [])
                    if not lst:
                        continue
                    first_off, first_len = lst[0]
                    sample = reader(first_off, min(first_len, 48)) or b""
                    strs.append({"id": s.ident, "count": len(lst),
                                 "offsets": [o for o, _ in lst[:8]],
                                 "sample": _printable(sample)})
                res["matches"].append({
                    "rule": rule.name, "severity": rule.severity, "tags": rule.tags,
                    "description": rule.description, "builtin": rule.builtin,
                    "source": rule.source, "strings": strs,
                })
        if iocs and iocs.hashes:
            for algo, val, label in iocs.check_hashes({k: res[k] for k in ("md5", "sha1", "sha256")}):
                res["ioc_hashes"].append({"algo": algo, "hash": val, "label": label})
        res["matches"].sort(key=lambda m: -_SEV_RANK.get(m["severity"], 0))
    except PermissionError:
        res.update(status="error", error="permission denied")
    except FileNotFoundError:
        res.update(status="error", error="file vanished during scan")
    except IsADirectoryError:
        res.update(status="skipped", error="is a directory")
    except OSError as e:
        res.update(status="error", error=f"OS error: {e.strerror or e}")
    except MemoryError:
        res.update(status="error", error="out of memory")
    except Exception as e:                     # never crash a whole scan for one file
        res.update(status="error", error=f"internal: {type(e).__name__}: {e}")
    finally:
        if reader:
            reader.close()
        res["elapsed_ms"] = int((time.perf_counter() - t0) * 1000)
    return res

def _quick_entropy(path: str) -> Optional[float]:
    try:
        hist = [0] * 256
        with open(path, "rb") as f:
            while True:
                b = f.read(1024 * 1024)
                if not b:
                    break
                for i, c in enumerate(byte_histogram(b)):
                    hist[i] += c
        return shannon_from_hist(hist)
    except OSError:
        return None

def _printable(b: bytes) -> str:
    out = []
    for c in b:
        if 32 <= c < 127:
            out.append(chr(c))
        elif c == 0:
            out.append("·")
        else:
            out.append(f"\\x{c:02x}")
    return "".join(out)

def match_score(res: Dict[str, Any]) -> int:
    """Simple per-file risk score 0-100 used for sorting and summaries."""
    pts = {"critical": 60, "high": 35, "medium": 15, "low": 5, "info": 0}
    s = sum(pts.get(m["severity"], 0) for m in res.get("matches", []))
    s += 70 * len(res.get("ioc_hashes", []))
    if res.get("entropy_flag") and res.get("category") == "executable":
        s += 10
    return min(100, s)

def worst_severity(res: Dict[str, Any]) -> Optional[str]:
    sevs = [m["severity"] for m in res.get("matches", [])]
    if res.get("ioc_hashes"):
        sevs.append("critical")
    if not sevs:
        return None
    return max(sevs, key=lambda s: _SEV_RANK.get(s, 0))
