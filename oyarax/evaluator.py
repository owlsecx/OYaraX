from __future__ import annotations

import fnmatch
import os
from typing import Any, Callable, Dict, List, Optional, Tuple

from .condition import rule_dependencies
from .rulemodel import Rule, RuleError
from .severity import sev_at_least

class EvalCtx:
    """Everything a condition can observe about one scanned file."""

    def __init__(self, hits: Dict[str, List[Tuple[int, int]]], filesize: int,
                 entropy: Optional[float], magic: str, path: str,
                 reader: Callable[[int, int], Optional[bytes]],
                 rule_eval: Optional[Callable[[str], bool]] = None) -> None:
        self.hits = hits
        self.filesize = filesize
        self.entropy = entropy
        self.magic = magic
        self.path = path
        self.reader = reader
        self.rule_eval = rule_eval

    def var(self, name: str) -> Any:
        if name == "filesize":
            return self.filesize
        if name == "entropy":
            return self.entropy
        if name == "magic":
            return self.magic
        if name == "filename":
            return os.path.basename(self.path)
        if name == "extension":
            return os.path.splitext(self.path)[1].lstrip(".").lower()
        return None

def _truthy(v: Any) -> bool:
    if v is None:
        return False
    return bool(v)

def evaluate(node: Any, ctx: EvalCtx) -> Any:
    """Evaluate a condition AST. Undefined values propagate as None (→ false)."""
    op = node[0]
    if op in ("bool", "num", "str"):
        return node[1]
    if op == "var":
        return ctx.var(node[1])
    if op == "and":
        return _truthy(evaluate(node[1], ctx)) and _truthy(evaluate(node[2], ctx))
    if op == "or":
        return _truthy(evaluate(node[1], ctx)) or _truthy(evaluate(node[2], ctx))
    if op == "not":
        return not _truthy(evaluate(node[1], ctx))
    if op == "cmp":
        a, b = evaluate(node[2], ctx), evaluate(node[3], ctx)
        if a is None or b is None:
            return False
        if isinstance(a, str) != isinstance(b, str):
            return False
        if isinstance(a, bool):
            a = int(a)
        if isinstance(b, bool):
            b = int(b)
        try:
            return {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b,
                    ">": a > b, ">=": a >= b}[node[1]]
        except TypeError:
            return False
    if op == "strop":
        a = evaluate(node[2], ctx)
        if not isinstance(a, str):
            return False
        if node[1] == "matches":
            return bool(node[3][1].search(a))
        b = evaluate(node[3], ctx)
        if not isinstance(b, str):
            return False
        al, bl = a.lower(), b.lower()
        return {"contains": b in a, "icontains": bl in al, "startswith": al.startswith(bl),
                "endswith": al.endswith(bl), "iequals": al == bl}[node[1]]
    if op == "arith":
        a, b = evaluate(node[2], ctx), evaluate(node[3], ctx)
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            return None
        if node[1] == "+":
            return a + b
        if node[1] == "-":
            return a - b
        if node[1] == "*":
            return a * b
        if b == 0:
            return None
        if node[1] == "\\":
            return a // b if isinstance(a, int) and isinstance(b, int) else a / b
        return a % b
    if op == "neg":
        v = evaluate(node[1], ctx)
        return -v if isinstance(v, (int, float)) else None
    if op == "strref":
        return bool(ctx.hits.get(node[1]))
    if op == "at":
        off = evaluate(node[2], ctx)
        return isinstance(off, int) and any(h[0] == off for h in ctx.hits.get(node[1], []))
    if op in ("in", "count_in"):
        lo, hi = evaluate(node[2], ctx), evaluate(node[3], ctx)
        if not isinstance(lo, (int, float)) or not isinstance(hi, (int, float)):
            return False if op == "in" else 0
        inside = [h for h in ctx.hits.get(node[1], []) if lo <= h[0] <= hi]
        return bool(inside) if op == "in" else len(inside)
    if op == "count":
        return len(ctx.hits.get(node[1], []))
    if op in ("offset", "length"):
        idx = evaluate(node[2], ctx)
        lst = ctx.hits.get(node[1], [])
        if not isinstance(idx, int) or idx < 1 or idx > len(lst):
            return None
        return lst[idx - 1][0] if op == "offset" else lst[idx - 1][1]
    if op == "uint":
        _, size, be, signed, arg = node
        off = evaluate(arg, ctx)
        if not isinstance(off, int) or off < 0:
            return None
        data = ctx.reader(off, size)
        if not data or len(data) < size:
            return None
        return int.from_bytes(data, "big" if be else "little", signed=signed)
    if op == "of":
        quant, ids = node[1], node[2]
        n = sum(1 for i in ids if ctx.hits.get(i))
        q = quant[0]
        if q == "any":
            return n >= 1
        if q == "all":
            return n == len(ids)
        if q == "none":
            return n == 0
        k = evaluate(quant[1], ctx)
        if not isinstance(k, (int, float)):
            return False
        if q == "pct":
            return n * 100 >= k * len(ids)
        return n >= k
    if op == "ruleref":
        return bool(ctx.rule_eval(node[1])) if ctx.rule_eval else False
    raise RuleError(f"internal: unknown node {op}")

# ═══════════════════════════════════════════════════════════════
# RULESET
# ═══════════════════════════════════════════════════════════════

class Ruleset:
    """A merged collection of rules ready for scanning."""

    def __init__(self, rules: Optional[List[Rule]] = None) -> None:
        self.rules: List[Rule] = []
        self.by_name: Dict[str, Rule] = {}
        self.errors: List[str] = []
        for r in rules or []:
            self.add(r)

    def add(self, rule: Rule) -> bool:
        if rule.name in self.by_name:
            self.errors.append(f"duplicate rule '{rule.name}' from {rule.source} ignored")
            return False
        self.rules.append(rule)
        self.by_name[rule.name] = rule
        return True

    def extend(self, rules: List[Rule]) -> int:
        return sum(1 for r in rules if self.add(r))

    def __len__(self) -> int:
        return len(self.rules)

    @property
    def overlap(self) -> int:
        """Bytes carried between chunks so patterns spanning a boundary are found."""
        m = max([r.max_len for r in self.rules] or [1])
        return max(1, min(m, 64 * 1024))

    @property
    def string_count(self) -> int:
        return sum(len(r.strings) for r in self.rules)

    def validate_refs(self) -> None:
        for r in self.rules:
            for dep in rule_dependencies(r):
                if dep not in self.by_name:
                    self.errors.append(f"rule '{r.name}' references unknown rule '{dep}'")

    def filter(self, names: Optional[List[str]] = None, tags: Optional[List[str]] = None,
               min_sev: Optional[str] = None) -> "Ruleset":
        keep: List[Rule] = []
        for r in self.rules:
            if names and not any(fnmatch.fnmatchcase(r.name.lower(), n.lower()) for n in names):
                continue
            if tags and not set(t.lower() for t in r.tags) & set(t.lower() for t in tags):
                continue
            if min_sev and not sev_at_least(r.severity, min_sev):
                continue
            keep.append(r)
        # pull in dependencies of kept rules so references still resolve
        names_kept = {r.name for r in keep}
        changed = True
        while changed:
            changed = False
            for r in list(keep):
                for dep in rule_dependencies(r):
                    if dep not in names_kept and dep in self.by_name:
                        keep.append(self.by_name[dep]); names_kept.add(dep); changed = True
        return Ruleset(keep)
