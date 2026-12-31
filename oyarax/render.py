from __future__ import annotations

from .ui import warn
from typing import Any, Dict

from .colours import C, color, no_color
from .entropy import entropy_verdict
from .identity import __version__
from .rulemodel import Rule
from .scanner import worst_severity
from .session import ScanSession
from .severity import SEVERITIES, _SEV_COLOR, sev_label
from .ui import human_size, ok, section

def render_file_result(r: Dict[str, Any], verbose: bool = True) -> None:
    sev = worst_severity(r)
    icon = sev_label(sev) if sev else (color("[⚑] ENTROPY ", C.ORANGE) if r.get("entropy_flag")
                                       else color("[✔] CLEAN   ", C.GREEN))
    if r["status"] != "ok":
        icon = color("[-] SKIPPED ", C.DIM) if r["status"] == "skipped" else color("[✘] ERROR   ", C.RED)
    print(f"  {icon} {color(r['path'], C.WHITE + C.BOLD)}")
    if r["status"] != "ok":
        print(f"  │   {color(r['error'], C.DIM)}")
        return
    typ = r["type"] + (f" — {r['type_detail']}" if r["type_detail"] else "")
    meta = f"{human_size(r['size'])} │ {typ}"
    if r["entropy"] is not None:
        lbl, clr = entropy_verdict(r["entropy"])
        meta += " │ H=" + color(f"{r['entropy']:.3f}", clr)
        if r.get("entropy_flag"):
            meta += color(f" ⚑ {lbl}", clr)
    print(f"  │   {color(meta, C.DIM) if no_color() else meta}")
    if verbose and r.get("sha256"):
        print(f"  │   {color('sha256 ' + r['sha256'], C.DIM)}")
    for h in r.get("ioc_hashes", []):
        print(f"  │   {color('[IOC]', C.RED + C.BOLD)} {h['algo']} {h['hash']}  {color(h['label'], C.ORANGE)}")
    for m in r.get("matches", []):
        tags = color(" [" + ",".join(m["tags"]) + "]", C.DIM) if m["tags"] else ""
        print(f"  │   {sev_label(m['severity'])} {color(m['rule'], C.CYAN)}{tags}")
        if verbose and m.get("description"):
            print(f"  │        {color(m['description'], C.DIM)}")
        if verbose:
            for s in m.get("strings", [])[:6]:
                offs = ",".join(f"0x{o:x}" for o in s["offsets"][:4])
                more = "…" if s["count"] > 4 else ""
                print(f"  │        {color(s['id'], C.YELLOW)} ×{s['count']} @ {offs}{more}  "
                      f"{color(s['sample'][:60], C.DIM)}")

def render_summary(sess: ScanSession) -> None:
    st = sess.stats
    section("Scan Summary")
    print(f"  │ Targets       : {', '.join(sess.targets)[:60]}")
    print(f"  │ Rules         : {len(sess.ruleset)} ({sess.ruleset.string_count} strings)")
    if sess.iocs.hashes:
        print(f"  │ Hash IOCs     : {len(sess.iocs.hashes)}")
    print(f"  │ Files scanned : {st.get('files', 0)}  ({human_size(st.get('bytes', 0))})")
    print(f"  │ Skipped       : {st.get('skipped', 0)}   Errors: {st.get('errors', 0)}"
          f"   Excluded: {st.get('excluded', 0)}   Symlinks skipped: {st.get('symlinks_skipped', 0)}")
    print(f"  │ Duration      : {sess.duration:.2f}s")
    mf = st.get("matched_files", 0)
    print(f"  │ Matched files : {color(str(mf), C.RED + C.BOLD if mf else C.GREEN)}"
          f"   Rule hits: {st.get('rule_hits', 0)}   IOC hash hits: {st.get('ioc_hits', 0)}"
          f"   Entropy flags: {st.get('entropy_flags', 0)}")
    bs = st.get("by_severity", {})
    parts = [color(f"{s}:{bs.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES if bs.get(s)]
    if parts:
        print(f"  │ By severity   : {'  '.join(parts)}")
    print("  └" + "─" * 40)

def render_accepted(sess: ScanSession) -> None:
    if sess.accepted:
        section(f"Accepted, not counted ({len(sess.accepted)})")
        for h, e in sess.accepted[:30]:
            print(f"  │ {h['rule']}  {h['path']}  {color('— ' + e['reason'], C.DIM)}")
    for n in sess.notes:
        warn(n)

def render_session(sess: ScanSession, show_clean: bool = False, verbose: bool = True) -> None:
    flagged = sess.flagged
    if flagged:
        section(f"Findings ({len(flagged)} file(s))")
        for r in flagged:
            render_file_result(r, verbose)
            print("  │")
    elif sess.stats.get("files"):
        print()
        ok("No rule, IOC or entropy hits.")
    else:
        print()
        warn("Nothing was scanned: no readable file in the given path.")
    errs = [r for r in sess.results if r["status"] == "error"]
    if errs and verbose:
        section(f"Errors ({len(errs)})")
        for r in errs[:15]:
            print(f"  │ {color(r['path'], C.WHITE)} — {color(r['error'], C.DIM)}")
        if len(errs) > 15:
            print(f"  │ … and {len(errs) - 15} more")
    if show_clean:
        clean = [r for r in sess.results if r not in flagged and r["status"] == "ok"]
        if clean:
            section(f"Clean files ({len(clean)})")
            for r in clean[:50]:
                print(f"  │ {color('[✔]', C.GREEN)} {r['path']}")
    render_accepted(sess)
    render_summary(sess)

def render_rule(rule: Rule, show_strings: bool = True) -> None:
    flag = color(" (builtin demo)", C.DIM) if rule.builtin else ""
    priv = color(" private", C.DIM) if rule.private else ""
    print(f"  {sev_label(rule.severity)} {color(rule.name, C.CYAN + C.BOLD)}{priv}{flag}")
    if rule.tags:
        print(f"  │   tags      : {', '.join(rule.tags)}")
    if rule.description:
        print(f"  │   desc      : {color(rule.description, C.DIM)}")
    if show_strings:
        for s in rule.strings:
            print(f"  │   {color(s.kind[:3], C.MAGENTA)}       : {s.describe()[:90]}")
    print(f"  │   condition : {color(rule.condition_src, C.YELLOW)}")

def summary_text(sess: ScanSession) -> str:
    st = sess.stats
    lines = [f"OYaraX {__version__} scan — {sess.started}",
             f"Targets: {', '.join(sess.targets)}",
             f"Files: {st.get('files', 0)}  matched: {st.get('matched_files', 0)}  "
             f"rule hits: {st.get('rule_hits', 0)}  IOC: {st.get('ioc_hits', 0)}  "
             f"entropy flags: {st.get('entropy_flags', 0)}"]
    for r in sess.flagged[:40]:
        rules = ", ".join(f"{m['rule']}({m['severity']})" for m in r["matches"])
        extra = " IOC-HASH" if r["ioc_hashes"] else ""
        ent = f" H={r['entropy']:.2f}" if r.get("entropy_flag") else ""
        lines.append(f"- {r['path']}: {rules}{extra}{ent}")
    return "\n".join(lines)
