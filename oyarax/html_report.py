from __future__ import annotations

from typing import Any, List

from .entropy import entropy_verdict
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__
from .scanner import worst_severity
from .session import ScanSession
from .severity import SEVERITIES
from .ui import human_size, stamp

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════


def session_to_html(sess: ScanSession) -> str:
    """Self-contained report page; names and bytes of the scanned files are escaped."""
    st = sess.stats
    sev = st.get("by_severity", {})
    body = html_tiles([("Files scanned", st.get("files", 0), human_size(st.get("bytes", 0))),
                       ("Matched files", st.get("matched_files", 0), "rules or IOC"),
                       ("Rule hits", st.get("rule_hits", 0), "matches"),
                       ("Hash IOC hits", st.get("ioc_hits", 0), "matches"),
                       ("High entropy", st.get("entropy_flags", 0), "files"),
                       ("Not read", st.get("skipped", 0) + st.get("errors", 0), "files")])
    if any(sev.values()):
        body += html_bars("Rule hits by severity", [(s, sev.get(s, 0)) for s in SEVERITIES])
    rows: List[List[Any]] = []
    for r in sess.flagged:
        what = r["type"] + (f" — {r['type_detail']}" if r["type_detail"] else "")
        for h in r["ioc_hashes"]:
            rows.append([(html_chip("critical", "critical"), "n"), "hash IOC", r["path"],
                         f"{h['algo']} {h['hash']} — {h['label']}", what])
        for m in r["matches"]:
            found = "; ".join(f"{s['id']} ×{s['count']} at 0x{s['offsets'][0]:x} {s['sample'][:48]}" for s in m["strings"][:6])
            rows.append([(html_chip(m["severity"], m["severity"]), "n"), m["rule"], r["path"],
                         m["description"] + (f" — {found}" if found else ""), what])
        if r.get("entropy_flag"):
            rows.append([(html_chip("entropy", "medium"), "n"), "entropy", r["path"],
                         f"{r['entropy']:.3f} bits per byte, {entropy_verdict(r['entropy'])[0]}", what])
    if rows:
        body += "<h2>Findings</h2>" + html_search("Filter by rule, file, text…") + html_table(
            ["Severity", "Rule", "File", "Finding", "Type"], rows, find=True)
        hashed = [[r["path"], (f"{r['size']:,}", "n"), r["sha256"]] for r in sess.flagged if r.get("sha256")]
        if hashed:
            body += "<h2>Files</h2>" + html_table(["File", "Bytes", "SHA-256"], hashed)
    else:
        body += "<h2>" + ("No matches" if st.get("files") else "Nothing was scanned") + "</h2>"
    if sess.accepted:
        body += "<h2>Accepted, not counted</h2>" + html_table(
            ["Rule", "File", "Reason", "Until"],
            [[h["rule"], h["path"], e["reason"], e.get("expires") or "–"] for h, e in sess.accepted])
    failed = [r for r in sess.results if r["status"] != "ok"]
    if failed:
        body += "<h2>Not read</h2>" + html_table(["File", "Reason"], [[r["path"], r["error"]] for r in failed[:200]])
    meta = [("Generated", stamp()), ("Targets", ", ".join(sess.targets)),
            ("Rules", f"{len(sess.ruleset)} ({sess.ruleset.string_count} strings)"),
            ("Duration", f"{sess.duration:.2f} s")]
    return html_page("OYaraX", __version__, f"{__author__} · {__website__}", "signature scan", meta, body,
                     "; ".join(sess.notes + (["scan interrupted, partial results"] if sess.cancelled else [])))
