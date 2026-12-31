from __future__ import annotations

from .accepted import accept_results
import concurrent.futures as cf
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .builtins import builtin_rules
from .config_store import CONFIG, _USER_RULES_DIR
from .evaluator import Ruleset
from .identity import __version__
from .ioc import IOCSet
from .rulemodel import RuleError
from .ruleparser import load_rule_file
from .scanner import ScanOptions, _new_result, match_score, scan_file, worst_severity
from .severity import SEVERITIES, _SEV_RANK, sev_at_least
from .ui import progress_bar, stamp, terminal_width, warn

_PSEUDO_FS = ("/proc", "/sys", "/dev", "/run")

def _glob_hit(path: str, name: str, globs: List[str]) -> bool:
    for g in globs:
        if fnmatch.fnmatch(name, g) or fnmatch.fnmatch(path, g) or \
                ("/" in g and fnmatch.fnmatch(path, "*" + g.lstrip("*"))):
            return True
    return False

def iter_files(root: str, opts: ScanOptions, stats: Dict[str, int]) -> Iterable[str]:
    """Yield files under root honouring include/exclude globs and the symlink guard."""
    rp = Path(root).expanduser()
    try:
        st = os.stat(rp) if opts.follow or not rp.is_symlink() else os.lstat(rp)
    except OSError as e:
        stats["errors"] = stats.get("errors", 0) + 1
        stats.setdefault("error_list", []).append(f"{rp}: {e.strerror or e}")  # type: ignore
        return
    if stat.S_ISREG(st.st_mode):
        yield str(rp)
        return
    if rp.is_symlink() and not opts.follow:
        stats["symlinks_skipped"] = stats.get("symlinks_skipped", 0) + 1
        return
    visited: Set[Tuple[int, int]] = set()
    stack: List[Tuple[str, int]] = [(str(rp), 0)]
    while stack:
        d, depth = stack.pop()
        try:
            dst = os.stat(d)
        except OSError:
            stats["errors"] = stats.get("errors", 0) + 1
            continue
        key = (dst.st_dev, dst.st_ino)
        if key in visited:
            stats["loops_avoided"] = stats.get("loops_avoided", 0) + 1
            continue
        visited.add(key)
        if any(d == p or d.startswith(p + "/") for p in _PSEUDO_FS) and not str(rp).startswith(d):
            continue
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except PermissionError:
            stats["denied"] = stats.get("denied", 0) + 1
            continue
        except OSError:
            stats["errors"] = stats.get("errors", 0) + 1
            continue
        subdirs: List[str] = []
        for e in entries:
            full = e.path
            if _glob_hit(full, e.name, opts.exclude):
                stats["excluded"] = stats.get("excluded", 0) + 1
                continue
            try:
                is_link = e.is_symlink()
                if is_link and not opts.follow:
                    stats["symlinks_skipped"] = stats.get("symlinks_skipped", 0) + 1
                    continue
                if e.is_dir(follow_symlinks=opts.follow):
                    if depth < opts.max_depth:
                        subdirs.append(full)
                    continue
                if not e.is_file(follow_symlinks=opts.follow):
                    stats["special"] = stats.get("special", 0) + 1
                    continue
            except OSError:
                stats["errors"] = stats.get("errors", 0) + 1
                continue
            if opts.include and not _glob_hit(full, e.name, opts.include):
                stats["not_included"] = stats.get("not_included", 0) + 1
                continue
            yield full
        for sd in reversed(subdirs):
            stack.append((sd, depth + 1))

class ScanSession:
    """Holds the inputs and outputs of one scan run."""

    def __init__(self, targets: List[str], ruleset: Ruleset, opts: ScanOptions,
                 iocs: Optional[IOCSet] = None) -> None:
        self.targets = targets
        self.ruleset = ruleset
        self.opts = opts
        self.iocs = iocs or IOCSet()
        self.results: List[Dict[str, Any]] = []
        self.stats: Dict[str, Any] = {}
        self.started = stamp()
        self.duration = 0.0
        self.cancelled = False
        self.accept_file = ""
        self.accepted: List[Any] = []      # (hit, entry) taken out by the accepted list
        self.notes: List[str] = []

    @property
    def flagged(self) -> List[Dict[str, Any]]:
        return [r for r in self.results
                if r["matches"] or r["ioc_hashes"] or r.get("entropy_flag")]

    @property
    def matched(self) -> List[Dict[str, Any]]:
        return [r for r in self.results if r["matches"] or r["ioc_hashes"]]

    def run(self, live: bool = True) -> "ScanSession":
        t0 = time.perf_counter()
        stats: Dict[str, Any] = {"files": 0, "bytes": 0, "errors": 0, "skipped": 0}
        files: List[str] = []
        for t in self.targets:
            files.extend(iter_files(t, self.opts, stats))
        # de-duplicate (same file reachable via two targets)
        seen: Set[str] = set()
        uniq = []
        for f in files:
            k = os.path.abspath(f)
            if k not in seen:
                seen.add(k); uniq.append(f)
        total = len(uniq)
        done = 0
        lock = threading.Lock()
        out: List[Dict[str, Any]] = []
        try:
            with cf.ThreadPoolExecutor(max_workers=self.opts.workers) as ex:
                futs = {ex.submit(scan_file, f, self.ruleset, self.opts, self.iocs): f for f in uniq}
                for fut in cf.as_completed(futs):
                    try:
                        r = fut.result()
                    except Exception as e:      # defensive — scan_file already traps
                        r = _new_result(futs[fut]); r.update(status="error", error=str(e))
                    with lock:
                        out.append(r)
                        done += 1
                    if live and total:
                        sys.stderr.write("\r" + progress_bar(done, total, 30,
                                         f"{done}/{total}  {os.path.basename(r['path'])[:28]:<28}"))
                        sys.stderr.flush()
        except KeyboardInterrupt:
            self.cancelled = True
            warn("Scan interrupted — partial results kept.")
        if live and total:
            sys.stderr.write("\r" + " " * min(terminal_width() - 1, 100) + "\r")
            sys.stderr.flush()
        if self.accept_file:
            self.accepted, self.notes = accept_results(out, self.accept_file)
        out.sort(key=lambda r: (-match_score(r), r["path"]))
        self.results = out
        for r in out:
            if r["status"] == "ok":
                stats["files"] += 1
                stats["bytes"] += r["size"]
            elif r["status"] == "skipped":
                stats["skipped"] += 1
            else:
                stats["errors"] += 1
        stats["matched_files"] = len(self.matched)
        stats["rule_hits"] = sum(len(r["matches"]) for r in out)
        stats["ioc_hits"] = sum(len(r["ioc_hashes"]) for r in out)
        stats["entropy_flags"] = sum(1 for r in out if r.get("entropy_flag"))
        sev: Dict[str, int] = {s: 0 for s in SEVERITIES}
        for r in out:
            for m in r["matches"]:
                sev[m["severity"]] = sev.get(m["severity"], 0) + 1
        stats["by_severity"] = sev
        self.duration = round(time.perf_counter() - t0, 3)
        stats["duration_s"] = self.duration
        self.stats = stats
        return self

    def worst(self) -> Optional[str]:
        sevs = [worst_severity(r) for r in self.results]
        sevs = [s for s in sevs if s]
        return max(sevs, key=lambda s: _SEV_RANK[s]) if sevs else None

def build_ruleset(rule_paths: Optional[List[str]] = None, use_builtin: Optional[bool] = None,
                  load_user: Optional[bool] = None, iocs: Optional[IOCSet] = None,
                  quiet: bool = False) -> Ruleset:
    """Assemble built-in + user + extra rule files into one Ruleset."""
    rs = Ruleset()
    if use_builtin if use_builtin is not None else CONFIG["use_builtin"]:
        rs.extend(builtin_rules())
    if load_user if load_user is not None else CONFIG["load_user_rules"]:
        if _USER_RULES_DIR.is_dir():
            try:
                rs.extend(load_rule_file(str(_USER_RULES_DIR)))
            except RuleError as e:
                rs.errors.append(f"user rules: {e}")
    for p in rule_paths or []:
        rs.extend(load_rule_file(p))          # caller handles RuleError for explicit files
    if iocs:
        r = iocs.string_rule()
        if r:
            rs.add(r)
    rs.validate_refs()
    if not quiet:
        for e in rs.errors:
            warn(e)
    return rs

# ═══════════════════════════════════════════════════════════════
# MODULE — QUARANTINE (copy only, never move / delete)
# ═══════════════════════════════════════════════════════════════

def copy_matches(session: ScanSession, dest: str, min_sev: str = "info",
                 include_entropy: bool = False) -> Dict[str, Any]:
    """
    Copy matched files into dest/<sha256-prefix>_<name>.oyx-quarantine and write a
    manifest. Copies are made read-only. ORIGINALS ARE NEVER MODIFIED OR REMOVED.
    """
    d = Path(dest).expanduser()
    out: Dict[str, Any] = {"dest": str(d), "copied": [], "failed": [], "manifest": ""}
    d.mkdir(parents=True, exist_ok=True)
    for r in session.results:
        sev = worst_severity(r)
        wanted = (sev and sev_at_least(sev, min_sev)) or (include_entropy and r.get("entropy_flag"))
        if not wanted or r["status"] != "ok":
            continue
        src = r["path"]
        tag = (r.get("sha256") or hashlib.sha256(src.encode()).hexdigest())[:16]
        name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(src))[:80]
        target = d / f"{tag}_{name}.oyx-quarantine"
        try:
            if os.path.realpath(src) == os.path.realpath(str(target)):
                continue
            if not target.exists():
                shutil.copyfile(src, target)          # data only, no metadata/exec bits
                os.chmod(target, 0o400)
            out["copied"].append({"src": src, "copy": str(target), "sha256": r.get("sha256", ""),
                                  "rules": [m["rule"] for m in r["matches"]],
                                  "severity": sev or "entropy"})
        except OSError as e:
            out["failed"].append({"src": src, "error": str(e)})
    man = d / f"manifest-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    try:
        man.write_text(json.dumps({"tool": f"OYaraX {__version__}", "created": stamp(),
                                   "note": "copies only — originals untouched",
                                   "items": out["copied"], "failed": out["failed"]},
                                  indent=2), encoding="utf-8")
        out["manifest"] = str(man)
    except OSError as e:
        out["failed"].append({"src": "<manifest>", "error": str(e)})
    return out
