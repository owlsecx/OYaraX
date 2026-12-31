from __future__ import annotations

import re
from typing import List, Tuple

from .rulemodel import RuleError, RuleString
from .ruletext import unescape_text

_WORD_B   = rb"[A-Za-z0-9_]"
_MAX_JUMP = 4096            # cap for open-ended hex jumps [n-]
_RE_WIN   = 4096            # assumed max match length for unbounded regexes

def _wide(b: bytes) -> bytes:
    return b"".join(bytes([c, 0]) for c in b)

def _hex_byte_re(tok: str) -> Tuple[bytes, int]:
    """Translate one hex token (AB, ??, A?, ?B, ~AB) to a regex fragment."""
    neg = tok.startswith("~")
    t = tok[1:] if neg else tok
    if t == "??":
        if neg:
            raise ValueError("~?? is meaningless")
        return b".", 1
    hi, lo = t[0], t[1]
    if hi != "?" and lo != "?":
        v = int(t, 16)
        return (b"[^" + re.escape(bytes([v])) + b"]" if neg else re.escape(bytes([v]))), 1
    if hi != "?" and lo == "?":
        base = int(hi, 16) << 4
        cls = b"\\x%02x-\\x%02x" % (base, base | 0x0F)
        return (b"[^" if neg else b"[") + cls + b"]", 1
    if hi == "?" and lo != "?":
        low = int(lo, 16)
        members = b"".join(b"\\x%02x" % ((h << 4) | low) for h in range(16))
        return (b"[^" if neg else b"[") + members + b"]", 1
    raise ValueError(f"bad hex token {tok}")

def compile_hex(body: str) -> Tuple[bytes, int, int]:
    """Compile a hex pattern body (without braces) into (regex, min_len, max_len)."""
    s = re.sub(r"\s+", " ", body).strip()
    toks = re.findall(r"~?[0-9A-Fa-f?]{2}|\[[^\]]*\]|\(|\)|\||\S", s)
    pos = 0

    def seq(depth: int) -> Tuple[bytes, int, int]:
        nonlocal pos
        parts: List[bytes] = []
        mn = mx = 0
        while pos < len(toks):
            t = toks[pos]
            if t == ")" or t == "|":
                break
            pos += 1
            if t == "(":
                alts: List[Tuple[bytes, int, int]] = [seq(depth + 1)]
                while pos < len(toks) and toks[pos] == "|":
                    pos += 1
                    alts.append(seq(depth + 1))
                if pos >= len(toks) or toks[pos] != ")":
                    raise ValueError("unbalanced '(' in hex string")
                pos += 1
                if any(not a[0] for a in alts):
                    raise ValueError("empty alternative in hex string")
                parts.append(b"(?:" + b"|".join(a[0] for a in alts) + b")")
                mn += min(a[1] for a in alts)
                mx += max(a[2] for a in alts)
            elif t.startswith("["):
                inner = t[1:-1].strip()
                jm = re.fullmatch(r"(\d*)\s*(-?)\s*(\d*)", inner)
                if not jm or (not jm.group(1) and not jm.group(3) and not jm.group(2)):
                    raise ValueError(f"bad jump {t}")
                lo = int(jm.group(1) or 0)
                if jm.group(2):
                    hi = int(jm.group(3)) if jm.group(3) else lo + _MAX_JUMP
                else:
                    hi = lo
                if hi < lo:
                    raise ValueError(f"jump {t}: upper bound below lower bound")
                if hi - lo > _MAX_JUMP * 4:
                    raise ValueError(f"jump {t} too large")
                if not parts:
                    raise ValueError("hex string cannot start with a jump")
                parts.append(b".{%d,%d}" % (lo, hi))
                mn += lo; mx += hi
            elif re.fullmatch(r"~?[0-9A-Fa-f?]{2}", t):
                frag, ln = _hex_byte_re(t.upper() if "?" not in t else t)
                parts.append(frag); mn += ln; mx += ln
            else:
                raise ValueError(f"unexpected token {t!r} in hex string")
        if parts and parts[-1].startswith(b".{"):
            raise ValueError("hex string cannot end with a jump")
        return b"".join(parts), mn, mx

    rx, mn, mx = seq(0)
    if pos != len(toks):
        raise ValueError(f"unexpected {toks[pos]!r} in hex string")
    if mn == 0:
        raise ValueError("empty hex string")
    return rx, mn, mx

def _regex_max_len(body: str) -> int:
    if re.search(r"(?<!\\)[*+]|\{\d*,\}", body):
        return _RE_WIN
    bounded = [int(x) for x in re.findall(r"\{(?:\d+,)?(\d+)\}", body)]
    return min(_RE_WIN, len(body) * 4 + sum(bounded) * 4 + 16)

def compile_string(rs: RuleString, rule: str = "") -> None:
    """Fill rs.regex / rs.max_len. Raises RuleError for invalid patterns."""
    flags = re.S
    try:
        if rs.kind == "text":
            raw = unescape_text(rs.raw[1:-1])
            if not raw:
                raise RuleError(f"empty text string {rs.ident}", rule)
            rs.pattern = raw
            variants: List[bytes] = []
            if "wide" in rs.modifiers:
                variants.append(re.escape(_wide(raw)))
            if "ascii" in rs.modifiers or "wide" not in rs.modifiers:
                variants.append(re.escape(raw))
            core = variants[0] if len(variants) == 1 else b"(?:" + b"|".join(variants) + b")"
            rs.max_len = len(raw) * (2 if "wide" in rs.modifiers else 1)
            if "nocase" in rs.modifiers:
                flags |= re.I
        elif rs.kind == "hex":
            core, _mn, mx = compile_hex(rs.raw[1:-1])
            rs.max_len = mx
        else:
            m = re.fullmatch(r"/(.*)/([is]*)", rs.raw, re.S)
            if not m:
                raise RuleError(f"bad regex literal for {rs.ident}", rule)
            body, rflags = m.group(1), m.group(2)
            if not body:
                raise RuleError(f"empty regex {rs.ident}", rule)
            core = body.replace("\\/", "/").encode("utf-8")
            if "i" in rflags or "nocase" in rs.modifiers:
                flags |= re.I
            if "s" not in rflags:
                flags &= ~re.S
            rs.max_len = _regex_max_len(body)
        if "fullword" in rs.modifiers:
            core = b"(?<!" + _WORD_B + b")(?:" + core + b")(?!" + _WORD_B + b")"
        rs.regex = re.compile(core, flags)
    except re.error as e:
        raise RuleError(f"invalid pattern in {rs.ident}: {e}", rule)
    except ValueError as e:
        raise RuleError(f"invalid hex string {rs.ident}: {e}", rule)
