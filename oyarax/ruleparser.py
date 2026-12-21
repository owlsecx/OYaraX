from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .compiler import compile_string
from .condition import _check_rule_refs, parse_condition
from .rulemodel import Rule, RuleError, RuleString
from .ruletext import unescape_text

_RULE_HEAD  = re.compile(
    r"(?P<mods>(?:(?:private|global)\s+)*)rule\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"\s*(?::\s*(?P<tags>[A-Za-z0-9_\s]*?))?\s*\{")
_TEXT_MODS  = {"nocase", "wide", "ascii", "fullword", "private"}
_HEX_MODS   = {"private"}
_RE_MODS    = {"nocase", "ascii", "fullword", "private"}

def strip_comments(text: str) -> str:
    """Remove // and /* */ comments while preserving strings, regexes and line count."""
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    in_re = False
    prev_sig = ""        # last significant char outside literals (to spot regex starts)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and nxt:
                out.append(nxt); i += 2; continue
            if ch == '"' or ch == "\n":
                in_str = False
            i += 1; continue
        if in_re:
            out.append(ch)
            if ch == "\\" and nxt:
                out.append(nxt); i += 2; continue
            if ch == "/" or ch == "\n":
                in_re = False
            i += 1; continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * text.count("\n", i, j))
            i = j; continue
        if ch == '"':
            in_str = True
        elif ch == "/" and prev_sig == "=":
            in_re = True
        if not ch.isspace():
            prev_sig = ch
        out.append(ch)
        i += 1
    return "".join(out)

def _find_body_end(text: str, start: int) -> int:
    """Return index of the '}' closing the rule body opened just before `start`."""
    depth, i, n = 1, start, len(text)
    prev_sig = "{"
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif ch == "/" and prev_sig == "=":
            i += 1
            while i < n and text[i] != "/" and text[i] != "\n":
                i += 2 if text[i] == "\\" else 1
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        if i < n and not text[i].isspace():
            prev_sig = text[i]
        i += 1
    return -1

def _split_sections(body: str) -> Dict[str, Tuple[str, int]]:
    """Split a rule body into meta/strings/condition with their starting line offset."""
    secs: Dict[str, Tuple[str, int]] = {}
    pat = re.compile(r"(?m)^\s*(meta|strings|condition)\s*:")
    hits = list(pat.finditer(body))
    if not hits:   # single-line form: rule X { condition: ... }
        hits = list(re.finditer(r"\b(meta|strings|condition)\s*:", body))
    for idx, h in enumerate(hits):
        end = hits[idx + 1].start() if idx + 1 < len(hits) else len(body)
        name = h.group(1)
        if name in secs:
            raise RuleError(f"duplicate '{name}:' section")
        secs[name] = (body[h.end():end], body.count("\n", 0, h.end()))
    return secs

def _parse_meta(text: str) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    pat = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*"|-?\d+|true|false)')
    for m in pat.finditer(text):
        key, val = m.group(1), m.group(2)
        if val.startswith('"'):
            meta[key] = unescape_text(val[1:-1]).decode("utf-8", "replace")
        elif val in ("true", "false"):
            meta[key] = val == "true"
        else:
            meta[key] = int(val)
    leftover = pat.sub("", text).strip()
    if leftover:
        raise RuleError(f"bad meta entry near: {leftover.splitlines()[0][:40]!r}")
    return meta

_STRING_DEF = re.compile(
    r'\$(?P<id>[A-Za-z0-9_]*)\s*=\s*(?P<lit>"(?:[^"\\\n]|\\.)*"|\{[^}]*\}|/(?:[^/\\\n]|\\.)+/[is]*)'
    r'(?P<mods>(?:[ \t]+(?:nocase|wide|ascii|fullword|private))*)')

def _parse_strings(text: str, rule: str) -> List[RuleString]:
    out: List[RuleString] = []
    seen: Set[str] = set()
    pos, anon = 0, 0
    for m in _STRING_DEF.finditer(text):
        gap = text[pos:m.start()].strip()
        if gap:
            raise RuleError(f"cannot parse string definition near {gap.splitlines()[0][:40]!r}", rule)
        pos = m.end()
        ident = m.group("id")
        if not ident:
            anon += 1
            ident = f"_{anon}"
        ident = "$" + ident
        if ident in seen:
            raise RuleError(f"duplicate string identifier {ident}", rule)
        seen.add(ident)
        lit = m.group("lit")
        mods = m.group("mods").split()
        kind = "text" if lit.startswith('"') else "hex" if lit.startswith("{") else "regex"
        allowed = {"text": _TEXT_MODS, "hex": _HEX_MODS, "regex": _RE_MODS}[kind]
        for md in mods:
            if md not in allowed:
                raise RuleError(f"modifier '{md}' not allowed on {kind} string {ident}", rule)
        rs = RuleString(ident, kind, lit, mods)
        compile_string(rs, rule)
        out.append(rs)
    tail = text[pos:].strip()
    if tail:
        raise RuleError(f"cannot parse string definition near {tail.splitlines()[0][:40]!r}", rule)
    return out

def parse_rules(text: str, source: str = "<inline>", builtin: bool = False,
                _depth: int = 0) -> List[Rule]:
    """Parse rule text into compiled Rule objects. Raises RuleError on problems."""
    clean = strip_comments(text)
    rules: List[Rule] = []
    pos = 0
    # includes:  include "other.oyx"
    for inc in re.finditer(r'(?m)^\s*include\s+"([^"]+)"', clean):
        if _depth > 4:
            raise RuleError("include nesting too deep", source=source)
        base = Path(source).parent if source and not source.startswith("<") else Path.cwd()
        p = (base / inc.group(1)).expanduser()
        try:
            rules.extend(parse_rules(p.read_text(encoding="utf-8", errors="replace"),
                                     str(p), builtin, _depth + 1))
        except OSError as e:
            raise RuleError(f"cannot include {p}: {e}", source=source,
                            line=clean.count("\n", 0, inc.start()) + 1)
    clean_noinc = re.sub(r'(?m)^\s*include\s+"[^"]+"', lambda m: " " * len(m.group(0)), clean)
    names: Set[str] = {r.name for r in rules}
    while True:
        m = _RULE_HEAD.search(clean_noinc, pos)
        if not m:
            stray = clean_noinc[pos:].strip()
            if stray:
                ln = clean_noinc.count("\n", 0, pos + clean_noinc[pos:].find(stray[0])) + 1
                raise RuleError(f"unexpected text {stray.split()[0][:30]!r}", source=source, line=ln)
            break
        between = clean_noinc[pos:m.start()].strip()
        line = clean_noinc.count("\n", 0, m.start()) + 1
        if between:
            raise RuleError(f"unexpected text {between.split()[0][:30]!r}", source=source, line=line)
        name = m.group("name")
        end = _find_body_end(clean_noinc, m.end())
        if end < 0:
            raise RuleError("unterminated rule body (missing '}')", name, line, source)
        body = clean_noinc[m.end():end]
        rule = Rule(name)
        rule.source, rule.line, rule.builtin = source, line, builtin
        rule.private = "private" in (m.group("mods") or "")
        rule.tags = (m.group("tags") or "").split()
        if name in names:
            raise RuleError("duplicate rule name", name, line, source)
        names.add(name)
        try:
            secs = _split_sections(body)
            if "condition" not in secs:
                raise RuleError("missing 'condition:' section")
            if "meta" in secs:
                rule.meta = _parse_meta(secs["meta"][0])
            if "strings" in secs:
                rule.strings = _parse_strings(secs["strings"][0], name)
            rule.condition_src = " ".join(secs["condition"][0].split())
            if not rule.condition_src:
                raise RuleError("empty condition")
            rule.condition = parse_condition(rule.condition_src, rule)
        except RuleError as e:
            raise RuleError(e.msg, name, line, source)
        rules.append(rule)
        pos = end + 1
    # resolve references to other rules inside conditions
    for r in rules:
        _check_rule_refs(r.condition, names, r)
    return rules

def load_rule_file(path: str, builtin: bool = False) -> List[Rule]:
    p = Path(path).expanduser()
    if p.is_dir():
        out: List[Rule] = []
        for f in sorted(list(p.glob("*.oyx")) + list(p.glob("*.yar")) + list(p.glob("*.rules"))):
            out.extend(load_rule_file(str(f), builtin))
        return out
    try:
        if p.stat().st_size > 8 * 1024 * 1024:
            raise RuleError("rule file larger than 8 MB", source=str(p))
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise RuleError(f"cannot read rule file: {e}", source=str(p))
    return parse_rules(text, str(p), builtin)
