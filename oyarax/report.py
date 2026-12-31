from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict

from .entropy import entropy_verdict
from .identity import __author__, __version__, __website__
from .scanner import worst_severity
from .session import ScanSession
from .ui import human_size, stamp

def session_to_txt(sess: ScanSession) -> str:
    st = sess.stats
    L = ["=" * 70, f" OYaraX {__version__} — Scan Report", f" Generated : {stamp()}",
         f" Author    : {__author__} │ {__website__}", "=" * 70,
         f"Targets        : {', '.join(sess.targets)}",
         f"Rules          : {len(sess.ruleset)} ({sess.ruleset.string_count} strings)",
         f"Files scanned  : {st.get('files', 0)} ({human_size(st.get('bytes', 0))})",
         f"Skipped/Errors : {st.get('skipped', 0)}/{st.get('errors', 0)}",
         f"Matched files  : {st.get('matched_files', 0)}",
         f"Entropy flags  : {st.get('entropy_flags', 0)}",
         f"Duration       : {sess.duration:.2f}s", ""]
    for r in sess.flagged:
        sev = worst_severity(r) or "entropy"
        L.append(f"[{sev.upper()}] {r['path']}")
        L.append(f"    size={r['size']}  type={r['type']} {r['type_detail']}".rstrip())
        if r.get("sha256"):
            L.append(f"    md5={r['md5']}  sha256={r['sha256']}")
        if r["entropy"] is not None:
            L.append(f"    entropy={r['entropy']:.4f} max_block={r['entropy_max_block']}"
                     f"{'  FLAG: ' + entropy_verdict(r['entropy'])[0] if r['entropy_flag'] else ''}")
        for h in r["ioc_hashes"]:
            L.append(f"    IOC {h['algo']} {h['hash']} — {h['label']}")
        for m in r["matches"]:
            L.append(f"    RULE {m['rule']} [{m['severity']}] {m['description']}")
            for s in m["strings"]:
                L.append(f"       {s['id']} x{s['count']} @ "
                         + ",".join(f"0x{o:x}" for o in s["offsets"]) + f"  '{s['sample'][:60]}'")
        L.append("")
    if not sess.flagged:
        L.append("No matches." if st.get("files") else "Nothing was scanned.")
    if sess.accepted:
        L.append(f"Accepted, not counted ({len(sess.accepted)})")
        L += [f"    {h['rule']}  {h['path']} — {e['reason']}" for h, e in sess.accepted]
    L += [f"NOTE: {n}" for n in sess.notes]
    return "\n".join(L) + "\n"

_CSV_FIELDS = ["path", "status", "severity", "rule", "tags", "description", "strings",
               "size", "type", "entropy", "entropy_flag", "md5", "sha1", "sha256", "ioc", "error"]

def session_to_csv(sess: ScanSession, all_files: bool = False) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(_CSV_FIELDS)
    rows = sess.results if all_files else sess.flagged
    for r in rows:
        base = [r["path"], r["status"]]
        tail = [r["size"], r["type"], r["entropy"] if r["entropy"] is not None else "",
                r.get("entropy_flag", False), r["md5"], r["sha1"], r["sha256"],
                ";".join(f"{h['algo']}:{h['label']}" for h in r["ioc_hashes"]), r["error"]]
        if r["matches"]:
            for m in r["matches"]:
                strs = ";".join(f"{s['id']}x{s['count']}" for s in m["strings"])
                w.writerow(base + [m["severity"], m["rule"], " ".join(m["tags"]),
                                   m["description"], strs] + tail)
        else:
            sev = "critical" if r["ioc_hashes"] else ""
            w.writerow(base + [sev, "", "", "", ""] + tail)
    return buf.getvalue()

def session_to_dict(sess: ScanSession) -> Dict[str, Any]:
    return {
        "tool": "OYaraX", "version": __version__, "generated": stamp(),
        "targets": sess.targets, "duration_s": sess.duration,
        "rules": len(sess.ruleset), "hash_iocs": len(sess.iocs.hashes),
        "stats": {k: v for k, v in sess.stats.items() if k != "error_list"},
        "results": sess.flagged,
        "accepted": [{"rule": h["rule"], "path": h["path"], "reason": e["reason"], "expires": e.get("expires", "")}
                     for h, e in sess.accepted],
        "notes": sess.notes,
        "errors": [{"path": r["path"], "error": r["error"]} for r in sess.results
                   if r["status"] == "error"],
    }

def session_to_json(sess: ScanSession) -> str:
    return json.dumps(session_to_dict(sess), indent=2, default=str)
