from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .builtins import SAMPLE_RULE_TEMPLATE
from .colours import C, color
from .config_store import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _QUAR_DIR, _USER_RULES_DIR, save_config
from .entropy import entropy_bar, entropy_verdict
from .evaluator import Ruleset
from .identity import __author__, __version__, __website__
from .ioc import IOCSet, hash_file
from .magic import identify_magic
from .output import _write_file, offer_clipboard, offer_export
from .render import render_file_result, render_rule, render_session, render_summary, summary_text
from .rulemodel import Rule, RuleError
from .ruleparser import load_rule_file, parse_rules
from .scanner import ScanOptions, _FileReader, _split_globs, worst_severity
from .session import ScanSession, build_ruleset, copy_matches, iter_files
from .severity import norm_sev, sev_label
from .ui import ask, confirm, err, hint, human_size, info, menu_choice, ok, parse_size, print_header, section, table, warn

_STATE: Dict[str, Any] = {"session": None, "extra_rules": [], "iocs": IOCSet()}

def _ask_path(prompt: str = "Path to scan (file or directory)", must_exist: bool = True) -> Optional[str]:
    p = ask(prompt).strip("'\"")
    if not p:
        err("No path entered."); return None
    pp = Path(p).expanduser()
    if must_exist and not (pp.exists() or pp.is_symlink()):
        err(f"Not found: {pp}"); return None
    return str(pp)

def _current_ruleset(quiet: bool = False) -> Optional[Ruleset]:
    try:
        return build_ruleset(_STATE["extra_rules"], iocs=_STATE["iocs"], quiet=quiet)
    except RuleError as e:
        err(f"Rule error: {e}")
        return None

def _post_scan(sess: ScanSession, label: str) -> None:
    _STATE["session"] = sess
    render_session(sess)
    offer_export(sess, label)
    offer_clipboard(summary_text(sess))

def module_scan() -> None:
    print_header("Scan Path")
    target = _ask_path()
    if not target:
        return
    rs = _current_ruleset()
    if rs is None:
        return
    opts = ScanOptions()
    inc = ask("Include globs (comma, blank = all)", ",".join(opts.include))
    exc = ask("Exclude globs (comma)", ",".join(opts.exclude))
    opts.include, opts.exclude = _split_globs(inc), _split_globs(exc)
    try:
        opts.max_size = parse_size(ask("Max file size", f"{CONFIG['max_filesize_mb']}MB"))
    except ValueError as e:
        warn(f"{e} — using default.")
    if opts.follow:
        warn("Following symlinks (loop guard active).")
    info(f"Rules: {len(rs)}  │  workers: {opts.workers}  │  max size: {human_size(opts.max_size)}")
    sess = ScanSession([target], rs, opts, _STATE["iocs"])
    sess.accept_file = CONFIG["accept_file"]
    try:
        sess.run(live=True)
    except (OSError, ValueError) as e:
        err(f"Accepted list: {e}"); return
    _post_scan(sess, Path(target).name or "root")

def module_quick() -> None:
    print_header("Quick File Scan")
    target = _ask_path("File to scan")
    if not target:
        return
    if Path(target).is_dir():
        err("That is a directory — use 'Scan Path'."); return
    rs = _current_ruleset()
    if rs is None:
        return
    sess = ScanSession([target], rs, ScanOptions(max_size=1 << 40), _STATE["iocs"]).run(live=False)
    print()
    for r in sess.results:
        render_file_result(r, verbose=True)
    _STATE["session"] = sess
    offer_export(sess, Path(target).name)

def module_rules() -> None:
    print_header("Rule Manager")
    rs = _current_ruleset()
    if rs is None:
        return
    while True:
        print()
        info(f"Loaded rules: {len(rs)} ({sum(1 for r in rs.rules if r.builtin)} built-in demo, "
             f"{sum(1 for r in rs.rules if not r.builtin)} user/extra)")
        ch = menu_choice({"1": "List all rules", "2": "Show rule detail",
                          "3": "Filter by tag", "4": "Load an extra rule file/dir (session)",
                          "5": "Create sample rule file in ~/OYaraX/rules",
                          "6": "Clear extra rule files", "B": "Back"})
        if ch in (None, "B"):
            return
        if ch == "1":
            rows = [[r.name, sev_label(r.severity), ",".join(r.tags)[:24],
                     str(len(r.strings)), "demo" if r.builtin else Path(r.source).name]
                    for r in rs.rules]
            table(["Rule", "Severity", "Tags", "#Str", "Source"], rows, max_col=40)
        elif ch == "2":
            name = ask("Rule name")
            r = rs.by_name.get(name) or next((x for x in rs.rules if x.name.lower() == name.lower()), None)
            if r:
                print(); render_rule(r)
            else:
                err("No such rule.")
        elif ch == "3":
            tag = ask("Tag").lower()
            for r in rs.rules:
                if tag in (t.lower() for t in r.tags):
                    render_rule(r, show_strings=False)
        elif ch == "4":
            p = _ask_path("Rule file or directory")
            if p:
                try:
                    n = len(load_rule_file(p))
                    _STATE["extra_rules"].append(p)
                    ok(f"Loaded {n} rule(s) from {p}")
                    rs = _current_ruleset() or rs
                except RuleError as e:
                    err(str(e))
        elif ch == "5":
            target = _USER_RULES_DIR / "example.oyx"
            if target.exists() and not confirm(f"{target} exists. Overwrite?"):
                continue
            if _write_file(target, SAMPLE_RULE_TEMPLATE):
                hint("Edit it, then it is auto-loaded on every scan (setting load_user_rules).")
                rs = _current_ruleset() or rs
        elif ch == "6":
            _STATE["extra_rules"] = []
            ok("Extra rule files cleared.")
            rs = _current_ruleset() or rs

def _read_multiline(prompt: str) -> str:
    info(prompt + "  (finish with a line containing only END)")
    lines: List[str] = []
    while True:
        try:
            ln = input("  │ ")
        except EOFError:
            break
        if ln.strip() == "END":
            break
        lines.append(ln)
    return "\n".join(lines)

def test_rule_text(rule_text: str, target: Optional[str] = None,
                   sample: Optional[bytes] = None) -> Tuple[List[Rule], Optional[ScanSession]]:
    """Compile rule text; optionally run it (plus builtin helpers) against a file or bytes."""
    rules = parse_rules(rule_text, "<test>")
    if target is None and sample is None:
        return rules, None
    tmp_path = None
    try:
        if sample is not None:
            import tempfile
            fd, tmp_path = tempfile.mkstemp(prefix="oyarax-test-")
            with os.fdopen(fd, "wb") as f:
                f.write(sample)
            target = tmp_path
        rs = Ruleset(rules)
        rs.validate_refs()
        sess = ScanSession([str(target)], rs, ScanOptions(max_size=1 << 40, entropy=True),
                           None).run(live=False)
        return rules, sess
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

def module_tester() -> None:
    print_header("Rule Tester")
    src = ask("Rule file path (blank = paste rule text)")
    try:
        text = Path(src).expanduser().read_text(encoding="utf-8", errors="replace") if src \
            else _read_multiline("Paste rule text")
    except OSError as e:
        err(f"Cannot read: {e}"); return
    try:
        rules, _ = test_rule_text(text)
    except RuleError as e:
        err(f"Compile failed: {e}"); return
    ok(f"Compiled {len(rules)} rule(s).")
    for r in rules:
        render_rule(r)
    mode = ask("Test against [F]ile, [T]ext sample, or [N]othing", "N").upper()
    try:
        if mode == "F":
            p = _ask_path("Target file")
            if not p:
                return
            _, sess = test_rule_text(text, target=p)
        elif mode == "T":
            sample = _read_multiline("Type sample content").encode("utf-8")
            _, sess = test_rule_text(text, sample=sample)
        else:
            return
    except RuleError as e:
        err(str(e)); return
    if sess:
        for r in sess.results:
            r_show = dict(r)
            if mode == "T":
                r_show["path"] = "<text sample>"
            render_file_result(r_show)
        if not sess.matched:
            warn("No rule matched the sample.")

def module_ioc() -> None:
    print_header("Hash & IOC Lists")
    iocs: IOCSet = _STATE["iocs"]
    info(f"Loaded: {len(iocs.hashes)} hash IOC(s), {len(iocs.strings)} string IOC(s)")
    ch = menu_choice({"1": "Load hash IOC file (md5/sha1/sha256)", "2": "Load string IOC file",
                      "3": "Hash a single file and check IOCs", "4": "Clear IOCs", "B": "Back"})
    if ch in (None, "B"):
        return
    try:
        if ch == "1":
            p = _ask_path("Hash list file")
            if p:
                n = iocs.load_hashes(p)
                ok(f"Added {n} hash IOC(s)" + (f" — {iocs.skipped} line(s) skipped" if iocs.skipped else ""))
        elif ch == "2":
            p = _ask_path("String list file")
            if p:
                ok(f"Added {iocs.load_strings(p)} string IOC(s)")
        elif ch == "3":
            p = _ask_path("File to hash")
            if p and Path(p).is_file():
                h = hash_file(p)
                section("Hashes")
                for k, v in h.items():
                    print(f"  │ {k:<7}: {color(v, C.CYAN)}")
                hits = iocs.check_hashes(h)
                if hits:
                    for algo, val, label in hits:
                        err(f"IOC MATCH {algo}: {label}")
                elif iocs.hashes:
                    ok("No hash IOC match.")
                offer_clipboard("\n".join(f"{k}  {v}" for k, v in h.items()))
        elif ch == "4":
            _STATE["iocs"] = IOCSet(); ok("IOCs cleared.")
    except OSError as e:
        err(f"Cannot read file: {e}")

def module_entropy() -> None:
    print_header("Entropy Analyzer")
    p = _ask_path("File or directory")
    if not p:
        return
    try:
        thr = float(ask("Flag threshold (bits/byte)", str(CONFIG["min_entropy"])))
    except ValueError:
        thr = CONFIG["min_entropy"]
    opts = ScanOptions(min_entropy=thr, entropy=True, hashes=False)
    sess = ScanSession([p], Ruleset(), opts).run(live=True)
    rows = []
    for r in sorted(sess.results, key=lambda x: -(x["entropy"] or 0))[:60]:
        if r["status"] != "ok":
            continue
        lbl, clr = entropy_verdict(r["entropy"])
        rows.append([Path(r["path"]).name[:34], human_size(r["size"]),
                     f"{r['entropy']:.3f}", entropy_bar(r["entropy"], 16),
                     color(lbl, clr) + (color(" ⚑", C.RED) if r["entropy_flag"] else "")])
    print()
    table(["File", "Size", "H", "Bar", "Verdict"], rows, max_col=60)
    info(f"{sess.stats.get('entropy_flags', 0)} file(s) ≥ {thr} bits/byte")
    _STATE["session"] = sess

def module_magic() -> None:
    print_header("File Type Identifier (magic bytes)")
    p = _ask_path("File or directory")
    if not p:
        return
    stats: Dict[str, Any] = {}
    opts = ScanOptions()
    rows = []
    counts: Dict[str, int] = {}
    for i, f in enumerate(iter_files(p, opts, stats)):
        if i >= 500:
            warn("Showing first 500 files."); break
        try:
            with open(f, "rb") as fh:
                head = fh.read(65536)
            rd = _FileReader(f, head)
            mg = identify_magic(head, rd)
            rd.close()
        except OSError as e:
            mg = {"type": "ERROR", "category": "", "detail": str(e)}
        ext = Path(f).suffix.lower().lstrip(".")
        mismatch = _extension_mismatch(ext, mg["type"])
        counts[mg["type"]] = counts.get(mg["type"], 0) + 1
        rows.append([Path(f).name[:34], color(mg["type"], C.CYAN), mg["category"],
                     mg["detail"][:34], color("⚠ ext mismatch", C.ORANGE) if mismatch else ""])
    print()
    table(["File", "Type", "Category", "Detail", "Note"], rows, max_col=40)
    section("Type distribution")
    for t, n in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  │ {t:<16} {color('■' * min(n, 40), C.CYAN)} {n}")

_EXT_EXPECT = {
    "exe": {"PE", "MZ"}, "dll": {"PE", "MZ"}, "sys": {"PE"}, "pdf": {"PDF"},
    "zip": {"ZIP", "JAR", "APK"}, "jar": {"JAR", "ZIP"}, "apk": {"APK", "ZIP"},
    "docx": {"ZIP"}, "xlsx": {"ZIP"}, "pptx": {"ZIP"}, "png": {"PNG"},
    "jpg": {"JPEG"}, "jpeg": {"JPEG"}, "gif": {"GIF"}, "gz": {"GZIP"}, "tgz": {"GZIP"},
    "7z": {"7Z"}, "rar": {"RAR"}, "txt": {"TEXT", "JSON", "EMPTY"}, "so": {"ELF"},
}

def _extension_mismatch(ext: str, typ: str) -> bool:
    exp = _EXT_EXPECT.get(ext)
    return bool(exp) and typ not in exp

def module_quarantine() -> None:
    print_header("Quarantine Report / Copy")
    sess: Optional[ScanSession] = _STATE["session"]
    if not sess or not sess.results:
        warn("Run a scan first."); return
    matched = sess.matched
    if not matched:
        ok("Last scan has no rule/IOC matches — nothing to quarantine."); return
    section(f"Matched files ({len(matched)})")
    for r in matched:
        sev = worst_severity(r) or "info"
        print(f"  │ {sev_label(sev)} {r['path']}  {color(', '.join(m['rule'] for m in r['matches']), C.DIM)}")
    print()
    hint("Copy mode NEVER moves or deletes originals; copies are read-only and renamed.")
    if not confirm("Copy matched files into a quarantine folder?"):
        return
    dest = ask("Destination folder", str(_QUAR_DIR / datetime.now().strftime("%Y%m%d-%H%M%S")))
    min_sev = ask("Minimum severity to copy", "low")
    try:
        res = copy_matches(sess, dest, norm_sev(min_sev))
    except OSError as e:
        err(f"Cannot create destination: {e}"); return
    ok(f"Copied {len(res['copied'])} file(s) → {res['dest']}")
    if res["manifest"]:
        info(f"Manifest: {res['manifest']}")
    for f in res["failed"]:
        err(f"{f['src']}: {f['error']}")

def module_export() -> None:
    print_header("Export Last Results")
    sess = _STATE["session"]
    if not sess:
        warn("No scan results yet."); return
    render_summary(sess)
    offer_export(sess, "last")
    offer_clipboard(summary_text(sess))

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<17} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "follow_symlinks" and CONFIG[k]:
                warn("Following symlinks — loop guard stays active, but scans may leave the target tree.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0 <= nv <= 8:
                        raise ValueError("entropy must be 0–8")
                elif isinstance(cur, int):
                    nv = int(v)
                    limits = {"workers": (1, 64), "max_filesize_mb": (1, 16384),
                              "chunk_kb": (64, 65536), "max_hits_per_str": (1, 100000)}
                    lo, hi = limits.get(k, (0, 1 << 30))
                    if not lo <= nv <= hi:
                        raise ValueError(f"value must be {lo}–{hi}")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OYaraX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {_USER_RULES_DIR}/*.oyx (auto-loaded)")
    print()
    section("Rule format cheat-sheet")
    for ln in SAMPLE_RULE_TEMPLATE.splitlines()[4:17]:
        print(f"  │ {color(ln, C.DIM)}")
    print()
    hint("Pure-Python engine — no libyara, no python-magic. Built-in rules are DEMO quality.")
    hint("Scanning never modifies files; quarantine only ever COPIES.")
    hint("Scan only systems you own or are authorized to examine.")
