# 🦉 OYaraX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OForensics-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OYaraX** — Signature & IOC Malware Scanner

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OYaraX is a pure-Python signature and IOC malware scanner with its own .oyx rule format. It scans files and directories with built-in and user rules, hash and string IOC lists and optional entropy flagging, and reports matches with rule, tags and severity. Rules can be listed, linted and tested on a single target, and matching files can be copied to a quarantine folder for analysis.

---

## ✨ Features

- Own .oyx rule format with built-in demo rules and auto-loaded user rules (~/OYaraX/rules)
- Hash IOC lists (MD5 / SHA-1 / SHA-256) and string IOC lists
- Optional entropy flagging with a configurable threshold
- Include / exclude globs, maximum file size, symlink control and parallel workers
- Filtering by tag, rule name and minimum severity
- TXT, CSV and JSON output, with --fail-on exit codes for CI
- Copy matching files to a quarantine folder
- Rule listing, linting and single-rule testing (--list-rules, --test-rule)

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OYaraX --path /var/www
./OYaraX --path ./samples --rules my.oyx --no-builtin
./OYaraX --path /srv --ioc-hashes bad.txt --ioc-strings iocs.txt
./OYaraX --path ~/Downloads --entropy --min-entropy 7.5
./OYaraX --path /opt --json -o report.json --fail-on high
./OYaraX --path /tmp --copy-matches ~/OYaraX/quarantine/case1
./OYaraX --list-rules --tag webshell
./OYaraX --test-rule rule.oyx
./OYaraX --test-rule rule.oyx --path sample.bin
./OYaraX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OYaraX --help   # watch every network call
firejail --net=none ./OYaraX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
