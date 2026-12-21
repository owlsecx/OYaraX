from __future__ import annotations

import re
from typing import Any, Iterable, List, Optional, Set, Tuple

from .rulemodel import Rule, RuleError
from .ruletext import unescape_text

_COND_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<num>0x[0-9A-Fa-f]+|\d+(?:\.\d+)?(?:KB|MB|GB)?)
  | (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<strid>\$[A-Za-z0-9_]*\*?)
  | (?P<count>\#[A-Za-z0-9_]+)
  | (?P<offset>@[A-Za-z0-9_]+)
  | (?P<length>![A-Za-z0-9_]+)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>==|!=|<=|>=|\.\.|<<|>>|[<>()\[\],+\-*\\%&|^~])
""", re.X)

_KEYWORDS = {"and", "or", "not", "any", "all", "none", "of", "them", "at", "in",
             "true", "false", "filesize", "entropy", "magic", "filename", "extension",
             "contains", "icontains", "startswith", "endswith", "matches", "iequals"}

_UINT_FUNCS = {
    "uint8": (1, False, False), "uint16": (2, False, False), "uint32": (4, False, False),
    "uint16be": (2, True, False), "uint32be": (4, True, False),
    "int8": (1, False, True), "int16": (2, False, True), "int32": (4, False, True),
    "int16be": (2, True, True), "int32be": (4, True, True),
}

def tokenize_condition(src: str) -> List[Tuple[str, str]]:
    toks: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(src):
        m = _COND_TOKEN.match(src, pos)
        if not m:
            raise RuleError(f"unexpected character {src[pos]!r} in condition at col {pos + 1}")
        kind = m.lastgroup or ""
        val = m.group(0)
        pos = m.end()
        if kind == "ws":
            continue
        if kind == "ident" and val in _KEYWORDS:
            kind = "kw"
        toks.append((kind, val))
    toks.append(("eof", ""))
    return toks

def _num_value(tok: str) -> Any:
    if tok.lower().startswith("0x"):
        return int(tok, 16)
    mult = 1
    for suf, mul in (("KB", 1024), ("MB", 1024 ** 2), ("GB", 1024 ** 3)):
        if tok.endswith(suf):
            tok, mult = tok[:-2], mul
            break
    return float(tok) * mult if "." in tok else int(tok) * mult

# ═══════════════════════════════════════════════════════════════
# CONDITION LANGUAGE — RECURSIVE DESCENT PARSER  (→ tuple AST)
# ═══════════════════════════════════════════════════════════════

class _CondParser:
    """Recursive-descent parser: or → and → not → cmp → sum → term → unary → primary."""

    def __init__(self, src: str, rule: Optional[Rule]) -> None:
        self.toks = tokenize_condition(src)
        self.i = 0
        self.rule = rule
        self.idents = [s.ident for s in rule.strings] if rule else []

    # helpers
    def peek(self, k: int = 0) -> Tuple[str, str]:
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def take(self) -> Tuple[str, str]:
        t = self.toks[self.i]
        self.i = min(self.i + 1, len(self.toks) - 1)
        return t

    def accept(self, val: str) -> bool:
        if self.peek()[1] == val and self.peek()[0] in ("kw", "op"):
            self.take(); return True
        return False

    def expect(self, val: str) -> None:
        if not self.accept(val):
            got = self.peek()[1] or "end of condition"
            raise RuleError(f"expected '{val}' but found '{got}'")

    def _resolve_set(self, pat: str) -> List[str]:
        if pat == "$":
            raise RuleError("anonymous '$' is only valid in string definitions")
        if pat.endswith("*"):
            pre = pat[:-1]
            out = [s for s in self.idents if s.startswith(pre)]
            if not out:
                raise RuleError(f"no strings match {pat}")
            return out
        if pat not in self.idents:
            raise RuleError(f"undefined string {pat}")
        return [pat]

    def _check_id(self, sigil_id: str) -> str:
        ident = "$" + sigil_id[1:]
        if ident not in self.idents:
            raise RuleError(f"undefined string {ident} (from {sigil_id})")
        return ident

    # grammar
    def parse(self) -> Any:
        node = self.p_or()
        if self.peek()[0] != "eof":
            raise RuleError(f"unexpected '{self.peek()[1]}' in condition")
        return node

    def p_or(self) -> Any:
        node = self.p_and()
        while self.accept("or"):
            node = ("or", node, self.p_and())
        return node

    def p_and(self) -> Any:
        node = self.p_not()
        while self.accept("and"):
            node = ("and", node, self.p_not())
        return node

    def p_not(self) -> Any:
        if self.accept("not"):
            return ("not", self.p_not())
        return self.p_cmp()

    def p_cmp(self) -> Any:
        left = self.p_sum()
        k, v = self.peek()
        if k == "op" and v in ("==", "!=", "<", "<=", ">", ">="):
            self.take()
            return ("cmp", v, left, self.p_sum())
        if k == "kw" and v in ("contains", "icontains", "startswith", "endswith",
                               "matches", "iequals"):
            self.take()
            right = self.p_sum()
            if v == "matches":
                if right[0] != "str":
                    raise RuleError("'matches' needs a string literal regex")
                try:
                    right = ("rx", re.compile(right[1], re.I))
                except re.error as e:
                    raise RuleError(f"bad regex after 'matches': {e}")
            return ("strop", v, left, right)
        return left

    def p_sum(self) -> Any:
        node = self.p_term()
        while self.peek() in (("op", "+"), ("op", "-")):
            op = self.take()[1]
            node = ("arith", op, node, self.p_term())
        return node

    def p_term(self) -> Any:
        node = self.p_unary()
        while self.peek()[0] == "op" and self.peek()[1] in ("*", "\\", "%") \
                and not (self.peek()[1] == "%" and self.peek(1) == ("kw", "of")):
            op = self.take()[1]
            node = ("arith", op, node, self.p_unary())
        return node

    def p_unary(self) -> Any:
        if self.accept("-"):
            return ("neg", self.p_unary())
        return self.p_primary()

    def p_range(self) -> Tuple[Any, Any]:
        self.expect("(")
        lo = self.p_sum()
        self.expect("..")
        hi = self.p_sum()
        self.expect(")")
        return lo, hi

    def p_set(self) -> List[str]:
        if self.accept("them"):
            if not self.idents:
                raise RuleError("'them' used but rule has no strings")
            return list(self.idents)
        self.expect("(")
        ids: List[str] = []
        while True:
            k, v = self.take()
            if k != "strid":
                raise RuleError(f"expected string identifier in set, found '{v}'")
            for x in self._resolve_set(v):
                if x not in ids:
                    ids.append(x)
            if self.accept(")"):
                break
            self.expect(",")
        return ids

    def p_quant_of(self, quant: Tuple[Any, ...]) -> Any:
        self.expect("of")
        return ("of", quant, self.p_set())

    def p_primary(self) -> Any:
        k, v = self.take()
        if k == "op" and v == "(":
            node = self.p_or()
            self.expect(")")
            return node
        if k == "num":
            n = _num_value(v)
            if self.peek() == ("kw", "of"):
                return self.p_quant_of(("num", ("num", n)))
            if self.peek() == ("op", "%") and self.peek(1) == ("kw", "of"):
                self.take()
                return self.p_quant_of(("pct", ("num", n)))
            return ("num", n)
        if k == "str":
            return ("str", unescape_text(v[1:-1]).decode("utf-8", "replace"))
        if k == "kw":
            if v in ("true", "false"):
                return ("bool", v == "true")
            if v in ("any", "all", "none"):
                return self.p_quant_of((v,))
            if v in ("filesize", "entropy", "magic", "filename", "extension"):
                return ("var", v)
            raise RuleError(f"unexpected keyword '{v}' in condition")
        if k == "strid":
            if v.endswith("*"):
                raise RuleError(f"wildcard {v} only valid inside a set")
            ident = self._resolve_set(v)[0]
            if self.accept("at"):
                return ("at", ident, self.p_sum())
            if self.peek() == ("kw", "in"):
                self.take()
                lo, hi = self.p_range()
                return ("in", ident, lo, hi)
            return ("strref", ident)
        if k == "count":
            ident = self._check_id(v)
            if self.peek() == ("kw", "in"):
                self.take()
                lo, hi = self.p_range()
                return ("count_in", ident, lo, hi)
            return ("count", ident)
        if k in ("offset", "length"):
            ident = self._check_id(v)
            idx: Any = ("num", 1)
            if self.accept("["):
                idx = self.p_sum()
                self.expect("]")
            return (k, ident, idx)
        if k == "ident":
            if v in _UINT_FUNCS:
                self.expect("(")
                arg = self.p_sum()
                self.expect(")")
                size, be, signed = _UINT_FUNCS[v]
                return ("uint", size, be, signed, arg)
            return ("ruleref", v)
        raise RuleError(f"unexpected '{v or 'end of condition'}' in condition")

def parse_condition(src: str, rule: Optional[Rule] = None) -> Any:
    return _CondParser(src, rule).parse()

def _walk(node: Any) -> Iterable[Any]:
    if isinstance(node, tuple):
        yield node
        for ch in node[1:]:
            if isinstance(ch, tuple):
                yield from _walk(ch)

def _check_rule_refs(node: Any, names: Set[str], rule: Rule) -> None:
    for n in _walk(node):
        if n[0] == "ruleref" and n[1] not in names:
            raise RuleError(f"unknown identifier '{n[1]}' (not a rule or keyword)",
                            rule.name, rule.line, rule.source)
        if n[0] == "ruleref" and n[1] == rule.name:
            raise RuleError("rule references itself", rule.name, rule.line, rule.source)

def rule_dependencies(rule: Rule) -> List[str]:
    return [n[1] for n in _walk(rule.condition) if n[0] == "ruleref"]
