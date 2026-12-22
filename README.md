<h1 align="center">🦉 OYaraX</h1>

<p align="center"><b>Signature & IOC Malware Scanner</b><br/>
rules · hex wildcards · regex · conditions · hash IOC · entropy · magic · recursive scan · quarantine copy</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **READ-ONLY.** OYaraX scans and reports. When asked to act on a match it
> **copies** the file to a quarantine directory — it never deletes or modifies
> the original. Scan only systems and files you are authorised to assess.

## 📌 Overview

OYaraX is a **pure-Python malware scanner** with its own YARA-inspired rule
language (`.oyx`). It parses and compiles rules — **text**, **hex with
wildcards / jumps**, and **regex** strings with modifiers (nocase, wide,
fullword, …) — and a real **boolean condition language** supporting string
counts, offsets (`$a at N`, `$a in (..)`), `uint8/16/32()` reads, `of` sets, and
**references to other rules** — then matches them against files with a dependency
-ordered evaluator. No `yara` C library required.

Beyond signatures it carries the rest of a triage toolkit: **hash** and
**filename IOC** sets, **Shannon entropy** scoring (to flag packed/encrypted
blobs), **magic-byte** file identification and **extension-mismatch** detection,
recursive directory scanning with include/exclude globs, size caps and
worker threads. Every hit is severity-scored, and results export to **TXT**,
**CSV** and **JSON**. Matched files can be **copied** to a quarantine folder for
offline analysis.

## 💭 Why I built this

Real YARA is excellent but it's a C dependency I can't always install on a box
I'm triaging, and its tooling doesn't bundle the hash-IOC / entropy / magic
checks I reach for in the same pass. I wanted one self-contained Python file —
droppable onto any Linux host with nothing but the standard library — that
speaks a familiar rule syntax, does IOC and entropy and magic in the same scan,
and quarantines by *copying* so I never destroy evidence.

## ✨ Features

- **Rule engine** — text / hex-wildcard / regex strings, modifiers, full condition language
- **Rule references** — conditions can depend on other rules, resolved in order
- **IOC** — SHA-256 hash sets and filename/glob IOC matching
- **Entropy** — Shannon entropy scoring with verdicts and a visual bar
- **Magic** — magic-byte file-type identification + extension-mismatch flags
- **Scanning** — recursive, include/exclude globs, size caps, worker threads
- **Severity** — weighted scoring and a worst-severity summary
- **Quarantine** — copy (never move/delete) matched files for analysis
- **Exports** — TXT, CSV, JSON; built-in demo rules and a rule tester
- Interactive menu and full CLI

## 📥 Install

```bash
git clone https://github.com/owlsecx/OYaraX.git
cd OYaraX
pip install .           # installs the `OYaraX` command
# or: python3 -m oyarax
```

Pure standard library — no third-party dependencies, no `yara` C library.

## 🚀 Usage

```bash
OYaraX                                   # interactive menu
OYaraX -p /path/to/scan                   # scan with built-in rules
OYaraX -p /srv -r myrules.oyx --format json -o hits.json
OYaraX -p /srv --ioc-hashes bad.txt --min-severity high --fail-on high
OYaraX --test-rule myrule.oyx             # validate a rule
OYaraX --magic suspicious.bin             # identify file type
OYaraX --version
```

## 🗂️ Project layout

A Python package (`oyarax/`): `identity`, `colours`, `ui`, `config_store`,
`severity`, `rulemodel`, `ruletext`, `ruleparser`, `compiler`, `condition`,
`evaluator`, `entropy`, `magic`, `builtins`, `ioc`, `scanner`, `session`,
`render`, `report`, `output`, `interactive`, `menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OYaraX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
