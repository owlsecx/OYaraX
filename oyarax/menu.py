from __future__ import annotations

import sys
import time

from .colours import C, color, no_color
from .identity import __website__
from .interactive import module_about, module_entropy, module_export, module_ioc, module_magic, module_quarantine, module_quick, module_rules, module_scan, module_settings, module_tester
from .ui import banner, clear, err, pause, terminal_width, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Scan Path",           "recursive rule + IOC + entropy scan"),
    ("2",  C.GREEN,   "Quick File Scan",     "scan one file, full detail"),
    ("3",  C.CYAN,    "Rule Manager",        "list / inspect / load rule files"),
    ("4",  C.CYAN,    "Rule Tester",         "compile & test a rule on a sample"),
    ("5",  C.CYAN,    "Hash & IOC Lists",    "md5/sha1/sha256 + string IOCs"),
    ("6",  C.MAGENTA, "Entropy Analyzer",    "flag packed / encrypted files"),
    ("7",  C.MAGENTA, "File Type (Magic)",   "identify by magic bytes"),
    ("8",  C.MAGENTA, "Quarantine Report",   "list matches, optional safe copy"),
    ("9",  C.BLUE,    "Export Results",      "TXT / CSV / JSON / HTML + clipboard"),
    ("S",  C.YELLOW,  "Settings",            "workers, sizes, globs, entropy ..."),
    ("A",  C.YELLOW,  "About",               "version & rule syntax"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_scan, "2": module_quick, "3": module_rules, "4": module_tester,
    "5": module_ioc, "6": module_entropy, "7": module_magic, "8": module_quarantine,
    "9": module_export, "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Unexpected error: {type(e).__name__}: {e}")
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
