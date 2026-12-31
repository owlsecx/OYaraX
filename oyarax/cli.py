from __future__ import annotations

from .render import render_accepted
from .accepted import load_accepted
from .html_report import session_to_html
import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config_store import CONFIG
from .evaluator import Ruleset
from .identity import __version__
from .ioc import IOCSet, hash_file
from .magic import identify_magic
from .render import render_file_result, render_rule, render_session, render_summary
from .report import session_to_csv, session_to_json, session_to_txt
from .rulemodel import RuleError
from .ruleparser import parse_rules
from .scanner import ScanOptions, _FileReader, _quick_entropy, _split_globs
from .session import ScanSession, build_ruleset, copy_matches
from .severity import SEVERITIES, sev_at_least
from .ui import info, ok, parse_size, print_header, warn

_EPILOG = """examples:
  OYaraX --path /var/www                          scan with built-in demo rules
  OYaraX --path ./samples --rules my.oyx --no-builtin
  OYaraX --path /srv --ioc-hashes bad.txt --ioc-strings iocs.txt
  OYaraX --path ~/Downloads --entropy --min-entropy 7.5
  OYaraX --path /opt --json -o report.json --fail-on high
  OYaraX --path /tmp --copy-matches ~/OYaraX/quarantine/case1
  OYaraX --list-rules --tag webshell
  OYaraX --test-rule rule.oyx                     compile / lint only
  OYaraX --test-rule rule.oyx --path sample.bin   test one rule file on a target

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt(sess: ScanSession, fmt: str) -> str:
    return {"json": session_to_json, "csv": session_to_csv, "html": session_to_html}.get(fmt, session_to_txt)(sess)

def _fail_hit(sess: ScanSession, level: str) -> bool:
    level = level.lower()
    if level == "any":
        return bool(sess.matched) or any(r.get("entropy_flag") for r in sess.results)
    if level == "entropy":
        return any(r.get("entropy_flag") for r in sess.results)
    w = sess.worst()
    return bool(w) and sev_at_least(w, level)

def _cli_list_rules(rs: Ruleset, args: argparse.Namespace, fmt: str) -> int:
    rules = [r for r in rs.rules if args.all_rules or not r.private]
    if fmt == "json":
        return _emit(json.dumps([r.to_dict() for r in rules], indent=2), args.output)
    print_header(f"Rules ({len(rules)})")
    for r in rules:
        render_rule(r, show_strings=args.verbose)
    if rs.errors:
        for e in rs.errors:
            warn(e)
    return 0

def _cli_test_rule(args: argparse.Namespace, fmt: str) -> int:
    try:
        p = Path(args.test_rule).expanduser()
        text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else args.test_rule
        src = str(p) if p.exists() else "<arg>"
        rules = parse_rules(text, src)
    except RuleError as e:
        print(f"[ERROR] rule compile failed: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"[ERROR] cannot read rule file: {e}", file=sys.stderr)
        return 1
    rs = Ruleset(rules)
    rs.validate_refs()
    for e in rs.errors:
        print(f"[WARN] {e}", file=sys.stderr)
    if not args.path:
        if fmt == "json":
            return _emit(json.dumps({"ok": True, "rules": [r.to_dict() for r in rules]},
                                    indent=2), args.output)
        ok(f"{len(rules)} rule(s) compiled OK")
        for r in rules:
            render_rule(r)
        return 0
    opts = ScanOptions(max_size=1 << 40)
    sess = ScanSession(args.path, rs, opts).run(live=False)
    if fmt != "txt" or args.output:
        return _emit(_fmt(sess, fmt), args.output)
    for r in sess.results:
        render_file_result(r)
    print()
    (ok if sess.matched else warn)(f"{len(sess.matched)} of {len(sess.results)} file(s) matched")
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OYaraX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OYaraX — pure-Python signature / IOC malware scanner (own .oyx rule format)")
    parser.add_argument("-p", "--path", action="append", metavar="PATH",
                        help="file or directory to scan (repeatable)")
    parser.add_argument("-r", "--rules", action="append", metavar="FILE",
                        help="rule file or directory of *.oyx (repeatable)")
    parser.add_argument("--no-builtin", action="store_true", help="do not load the built-in demo rules")
    parser.add_argument("--no-user-rules", action="store_true", help="do not auto-load ~/OYaraX/rules")
    parser.add_argument("--ioc-hashes", action="append", metavar="FILE",
                        help="hash IOC list (md5/sha1/sha256 per line, optional label)")
    parser.add_argument("--ioc-strings", action="append", metavar="FILE",
                        help="string IOC list (one indicator per line)")
    parser.add_argument("--entropy", action="store_true", help="enable entropy flagging (default from config)")
    parser.add_argument("--no-entropy", action="store_true", help="disable entropy computation")
    parser.add_argument("--min-entropy", type=float, metavar="H", help="entropy flag threshold (0-8)")
    parser.add_argument("--no-hash", action="store_true", help="skip md5/sha1/sha256 (faster)")
    parser.add_argument("-i", "--include", action="append", metavar="GLOB", help="only scan matching files")
    parser.add_argument("-x", "--exclude", action="append", metavar="GLOB", help="skip matching files/dirs")
    parser.add_argument("--max-size", metavar="SIZE", help="skip files larger than SIZE (e.g. 64MB)")
    parser.add_argument("--follow-symlinks", action="store_true", help="follow symlinks (loop-guarded)")
    parser.add_argument("-w", "--workers", type=int, help="scanner threads (1-64)")
    parser.add_argument("--tag", action="append", help="only use rules with this tag")
    parser.add_argument("--rule-name", action="append", metavar="GLOB", help="only use rules matching name glob")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="only use rules at/above severity")
    parser.add_argument("--json", action="store_true", help="output JSON (same as --format json)")
    parser.add_argument("--format", choices=["txt", "html", "csv", "json"], help="report format for -o")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted hits (see the README)")
    parser.add_argument("--fail-on", metavar="LEVEL",
                        choices=SEVERITIES + ["any", "entropy"],
                        help="exit 2 if any match at/above LEVEL (critical|high|medium|low|info|any|entropy)")
    parser.add_argument("--copy-matches", metavar="DIR",
                        help="COPY matched files to DIR (read-only copies; originals untouched)")
    parser.add_argument("--list-rules", action="store_true", help="list loaded rules and exit")
    parser.add_argument("--all-rules", action="store_true", help="include private helper rules in --list-rules")
    parser.add_argument("--test-rule", metavar="FILE|TEXT", help="compile a rule file (and test with --path)")
    parser.add_argument("--magic", metavar="FILE", help="identify a file type by magic bytes and exit")
    parser.add_argument("--hash", metavar="FILE", dest="hash_file", help="print md5/sha1/sha256 and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="more detail (strings, clean files)")
    parser.add_argument("-q", "--quiet", action="store_true", help="only summary")
    parser.add_argument("--version", action="version", version=f"OYaraX {__version__}")
    args = parser.parse_args(argv)

    fmt = "json" if args.json else (args.format or "txt")
    if args.min_entropy is not None and not 0 <= args.min_entropy <= 8:
        parser.error("--min-entropy must be between 0 and 8")
    if args.workers is not None and not 1 <= args.workers <= 64:
        parser.error("--workers must be 1-64")

    # ── standalone helpers ──
    if args.hash_file:
        try:
            h = hash_file(args.hash_file)
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        if fmt == "json":
            return _emit(json.dumps({"path": args.hash_file, **h}, indent=2), args.output)
        return _emit("\n".join(f"{k:<7} {v}" for k, v in h.items()), args.output)
    if args.magic:
        try:
            with open(args.magic, "rb") as fh:
                head = fh.read(65536)
            rd = _FileReader(args.magic, head)
            mg = identify_magic(head, rd)
            rd.close()
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        mg["entropy"] = _quick_entropy(args.magic)
        if fmt == "json":
            return _emit(json.dumps({"path": args.magic, **mg}, indent=2), args.output)
        return _emit(f"{args.magic}: {mg['type']} ({mg['category']}) {mg['detail']}  "
                     f"H={mg['entropy']}", args.output)
    if args.test_rule:
        return _cli_test_rule(args, fmt)

    # ── IOCs ──
    iocs = IOCSet()
    try:
        for f in args.ioc_hashes or []:
            n = iocs.load_hashes(f)
            if not args.quiet and fmt == "txt":
                info(f"hash IOCs: +{n} from {f}")
        for f in args.ioc_strings or []:
            iocs.load_strings(f)
    except OSError as e:
        print(f"[ERROR] cannot read IOC file: {e}", file=sys.stderr); return 1

    # ── rules ──
    try:
        rs = build_ruleset(args.rules, use_builtin=not args.no_builtin,
                           load_user=False if args.no_user_rules else None, iocs=iocs,
                           quiet=fmt != "txt")
    except RuleError as e:
        print(f"[ERROR] rule compile failed: {e}", file=sys.stderr); return 1
    if args.tag or args.rule_name or args.min_severity:
        rs = rs.filter(args.rule_name, args.tag, args.min_severity)
    if args.list_rules:
        return _cli_list_rules(rs, args, fmt)
    if not args.path:
        parser.print_help()
        return 0

    # ── options ──
    kw: Dict[str, Any] = {}
    if args.entropy:
        kw["entropy"] = True
    if args.no_entropy:
        kw["entropy"] = False
    if args.min_entropy is not None:
        kw["min_entropy"] = args.min_entropy
        kw.setdefault("entropy", True)
    if args.no_hash and not iocs.hashes:
        kw["hashes"] = False
    if args.include:
        kw["include"] = [g for x in args.include for g in _split_globs(x)]
    if args.exclude:
        kw["exclude"] = _split_globs(CONFIG["exclude"]) + [g for x in args.exclude for g in _split_globs(x)]
    if args.max_size:
        try:
            kw["max_size"] = parse_size(args.max_size)
        except ValueError as e:
            parser.error(str(e))
    if args.follow_symlinks:
        kw["follow"] = True
    if args.workers:
        kw["workers"] = args.workers
    opts = ScanOptions(**kw)
    if len(rs) == 0 and not iocs.hashes and not opts.entropy:
        print("[ERROR] nothing to do: no rules, no hash IOCs and entropy disabled", file=sys.stderr)
        return 1
    for p in args.path:
        if not os.path.lexists(os.path.expanduser(p)):
            print(f"[ERROR] path not found: {p}", file=sys.stderr); return 1

    if args.accept:
        try:
            load_accepted(args.accept)
        except (OSError, ValueError) as e:
            print(f"[ERROR] accepted list: {e}", file=sys.stderr); return 1

    live = sys.stderr.isatty() and fmt == "txt" and not args.output
    sess = ScanSession([os.path.expanduser(p) for p in args.path], rs, opts, iocs)
    sess.accept_file = args.accept or ""
    sess.run(live=live)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(_fmt(sess, fmt), args.output)
    elif args.quiet:
        render_accepted(sess)
        render_summary(sess)
    else:
        render_session(sess, show_clean=args.verbose, verbose=True)

    if args.copy_matches:
        try:
            q = copy_matches(sess, args.copy_matches)
            print(f"[+] copied {len(q['copied'])} matched file(s) → {q['dest']} "
                  f"(manifest {q['manifest'] or 'n/a'}); originals untouched", file=sys.stderr)
            for f in q["failed"]:
                print(f"[WARN] copy failed {f['src']}: {f['error']}", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] quarantine copy failed: {e}", file=sys.stderr); rc = rc or 1
    if not sess.stats.get("files"):
        print("[ERROR] nothing was scanned: no readable file in the given path", file=sys.stderr)
        rc = rc or 1
    if args.fail_on and _fail_hit(sess, args.fail_on):
        print(f"[FAIL] findings at/above '{args.fail_on}'", file=sys.stderr)
        rc = 2
    return rc
