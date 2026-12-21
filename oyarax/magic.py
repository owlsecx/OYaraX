from __future__ import annotations

from typing import Callable, Dict, List, Optional, Tuple

MAGIC_TABLE: List[Tuple[int, bytes, str, str]] = [
    (0, b"MZ",                    "PE",       "executable"),
    (0, b"\x7fELF",               "ELF",      "executable"),
    (0, b"\xfe\xed\xfa\xce",      "Mach-O",   "executable"),
    (0, b"\xfe\xed\xfa\xcf",      "Mach-O",   "executable"),
    (0, b"\xce\xfa\xed\xfe",      "Mach-O",   "executable"),
    (0, b"\xcf\xfa\xed\xfe",      "Mach-O",   "executable"),
    (0, b"\xca\xfe\xba\xbe",      "Java-Class/Mach-O-FAT", "executable"),
    (0, b"dex\n",                 "DEX",      "executable"),
    (0, b"\x00asm",               "WASM",     "executable"),
    (0, b"PK\x03\x04",            "ZIP",      "archive"),
    (0, b"PK\x05\x06",            "ZIP",      "archive"),
    (0, b"\x1f\x8b",              "GZIP",     "archive"),
    (0, b"BZh",                   "BZIP2",    "archive"),
    (0, b"\xfd7zXZ\x00",          "XZ",       "archive"),
    (0, b"\x28\xb5\x2f\xfd",      "ZSTD",     "archive"),
    (0, b"7z\xbc\xaf\x27\x1c",    "7Z",       "archive"),
    (0, b"Rar!\x1a\x07",          "RAR",      "archive"),
    (0, b"MSCF",                  "CAB",      "archive"),
    (0, b"!<arch>\n",             "AR/DEB",   "archive"),
    (0, b"\xed\xab\xee\xdb",      "RPM",      "archive"),
    (257, b"ustar",               "TAR",      "archive"),
    (0, b"%PDF-",                 "PDF",      "document"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2/MS-Office", "document"),
    (0, b"{\\rtf",                "RTF",      "document"),
    (0, b"\x89PNG\r\n\x1a\n",     "PNG",      "image"),
    (0, b"\xff\xd8\xff",          "JPEG",     "image"),
    (0, b"GIF87a",                "GIF",      "image"),
    (0, b"GIF89a",                "GIF",      "image"),
    (0, b"BM",                    "BMP",      "image"),
    (0, b"II*\x00",               "TIFF",     "image"),
    (0, b"MM\x00*",               "TIFF",     "image"),
    (0, b"\x00\x00\x01\x00",      "ICO",      "image"),
    (8, b"WEBP",                  "WEBP",     "image"),
    (0, b"ID3",                   "MP3",      "media"),
    (0, b"OggS",                  "OGG",      "media"),
    (0, b"fLaC",                  "FLAC",     "media"),
    (4, b"ftyp",                  "MP4/MOV",  "media"),
    (0, b"\x1a\x45\xdf\xa3",      "MKV/WEBM", "media"),
    (0, b"SQLite format 3\x00",   "SQLITE",   "data"),
    (0, b"\xd4\xc3\xb2\xa1",      "PCAP",     "data"),
    (0, b"\x0a\x0d\x0d\x0a",      "PCAPNG",   "data"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "LNK", "shortcut"),
    (0, b"-----BEGIN ",           "PEM",      "crypto"),
    (0, b"\x30\x82",              "DER/ASN1", "crypto"),
    (32769, b"CD001",             "ISO9660",  "disk"),
    (0, b"hsqs",                  "SQUASHFS", "disk"),
    (0, b"QFI\xfb",               "QCOW",     "disk"),
    (0, b"#!",                    "SCRIPT",   "script"),
    (0, b"<?php",                 "PHP",      "script"),
]

_TEXT_HINTS: List[Tuple[bytes, str, str]] = [
    (b"<?php",          "PHP",        "script"),
    (b"<%@",            "JSP/ASP",    "script"),
    (b"<%",             "ASP",        "script"),
    (b"<html",          "HTML",       "markup"),
    (b"<!doctype html", "HTML",       "markup"),
    (b"<?xml",          "XML",        "markup"),
    (b"<svg",           "SVG",        "markup"),
    (b"param(",         "PowerShell", "script"),
    (b"@echo off",      "Batch",      "script"),
]

def _is_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head[:4096]:
        # UTF-16 text has many NULs — treat BOM'd data as text
        return head[:2] in (b"\xff\xfe", b"\xfe\xff")
    sample = head[:4096]
    bad = sum(1 for b in sample if b < 9 or (13 < b < 32 and b != 27))
    return bad / max(len(sample), 1) < 0.05

def identify_magic(head: bytes, reader: Optional[Callable[[int, int], Optional[bytes]]] = None
                   ) -> Dict[str, str]:
    """Identify file type from leading bytes (+ optional random-access reader)."""
    res = {"type": "DATA", "category": "unknown", "detail": ""}
    if not head:
        res.update(type="EMPTY", category="empty")
        return res
    def at(off: int, n: int) -> bytes:
        if off + n <= len(head):
            return head[off:off + n]
        if reader:
            return reader(off, n) or b""
        return b""
    for off, sig, label, cat in MAGIC_TABLE:
        if at(off, len(sig)) == sig:
            if label == "BMP" and len(head) > 14 and head[6:10] != b"\x00\x00\x00\x00":
                continue
            if label == "DER/ASN1" and len(head) < 64:
                continue
            res.update(type=label, category=cat)
            break
    t = res["type"]
    try:
        if t == "PE" and len(head) >= 0x40:
            e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
            sig = at(e_lfanew, 4) if 0 < e_lfanew < 16 * 1024 * 1024 else b""
            if sig == b"PE\x00\x00":
                coff = at(e_lfanew + 4, 20)
                opt = at(e_lfanew + 24, 2)
                machine = int.from_bytes(coff[0:2], "little") if len(coff) >= 2 else 0
                chars = int.from_bytes(coff[18:20], "little") if len(coff) >= 20 else 0
                arch = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64"}.get(machine, hex(machine))
                kind = "DLL" if chars & 0x2000 else "EXE"
                bits = "PE32+" if opt == b"\x0b\x02" else "PE32"
                res["detail"] = f"{bits} {kind} {arch}"
            else:
                res.update(type="MZ", detail="DOS MZ (no PE header)")
        elif t == "ELF" and len(head) >= 20:
            cls = {1: "32-bit", 2: "64-bit"}.get(head[4], "?")
            endian = "little" if head[5] == 1 else "big"
            etype = int.from_bytes(head[16:18], endian)
            mach = int.from_bytes(head[18:20], endian)
            kind = {1: "REL", 2: "EXEC", 3: "DYN/PIE", 4: "CORE"}.get(etype, "?")
            arch = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS",
                    243: "RISC-V", 20: "PPC", 21: "PPC64"}.get(mach, str(mach))
            res["detail"] = f"{cls} {kind} {arch}"
        elif t == "ZIP":
            window = head[:65536]
            if b"[Content_Types].xml" in window:
                res["detail"] = "Office Open XML (docx/xlsx/pptx)"
            elif b"AndroidManifest.xml" in window or b"classes.dex" in window:
                res.update(type="APK", category="executable", detail="Android package")
            elif b"META-INF/MANIFEST.MF" in window:
                res.update(type="JAR", category="executable", detail="Java archive")
            elif b"mimetypeapplication/vnd.oasis" in window:
                res["detail"] = "OpenDocument"
        elif t == "SCRIPT":
            first = head.split(b"\n", 1)[0][:80].decode("latin-1", "replace")
            res["detail"] = first
            for k in ("python", "bash", "sh", "perl", "ruby", "node", "php", "pwsh"):
                if k in first:
                    res["type"] = f"SCRIPT/{k.upper()}"
                    break
        elif t == "PDF":
            res["detail"] = head[:8].decode("latin-1", "replace").strip()
            if b"/JavaScript" in head or b"/JS" in head:
                res["detail"] += "  (JavaScript present)"
            if b"/OpenAction" in head or b"/Launch" in head:
                res["detail"] += "  (auto-action)"
    except (IndexError, ValueError):
        pass
    if res["type"] == "DATA":
        low = head[:2048].lower().lstrip()
        if head[:3] == b"\xef\xbb\xbf" or _is_text(head):
            res.update(type="TEXT", category="text")
            for sig, label, cat in _TEXT_HINTS:
                if sig in low:
                    res.update(type=label, category=cat)
                    break
            else:
                if low[:1] in (b"{", b"[") and low.rstrip()[-1:] in (b"}", b"]"):
                    res.update(type="JSON", category="data")
    return res
