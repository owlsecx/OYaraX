from __future__ import annotations

import re

def unescape_text(lit: str) -> bytes:
    """Decode a quoted text literal body (\\n \\t \\r \\\\ \\" \\xHH \\0)."""
    out = bytearray()
    i, n = 0, len(lit)
    while i < n:
        ch = lit[i]
        if ch == "\\" and i + 1 < n:
            e = lit[i + 1]
            if e == "n":   out += b"\n"; i += 2
            elif e == "t": out += b"\t"; i += 2
            elif e == "r": out += b"\r"; i += 2
            elif e == "0": out += b"\x00"; i += 2
            elif e == "\\": out += b"\\"; i += 2
            elif e == '"': out += b'"'; i += 2
            elif e == "x" and i + 3 < n + 1 and re.fullmatch(r"[0-9A-Fa-f]{2}", lit[i + 2:i + 4] or ""):
                out.append(int(lit[i + 2:i + 4], 16)); i += 4
            else:
                out += ch.encode("utf-8") + e.encode("utf-8"); i += 2
        else:
            out += ch.encode("utf-8")
            i += 1
    return bytes(out)
