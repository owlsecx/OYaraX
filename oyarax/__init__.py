# OYaraX — Signature & IOC Malware Scanner
# Pure-Python, YARA-inspired malware scanner. Parses and compiles a rule
# dialect (text / hex-with-wildcards / regex strings, string modifiers, and a
# boolean condition language with counts, offsets, uintNN() and rule references)
# into a matcher, and scans files/trees with hash and filename IOC sets, Shannon
# entropy scoring, magic-byte identification and extension-mismatch detection.
# Ships built-in rules, a severity model, quarantine-copy, and TXT / CSV / JSON
# reporting. Offline and read-only (quarantine copies, never deletes).

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
