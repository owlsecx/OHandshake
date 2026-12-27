<h1 align="center">🦉 OHandshake</h1>

<p align="center"><b>WPA / WPA2 Handshake Analyzer</b><br/>
4-way detection · PMKID · completeness · hashcat -m 22000 export · offline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWireless-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWireless"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHandshake/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only captures from networks you own or have written authorisation to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OHandshake is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OHandshake is an offline wpa / wpa2 handshake analyzer written in Go. A pcap full of EAPOL frames is useless until you know which handshakes are complete, which have a PMKID, and which will actually crack. I got tired of juggling three tools just to answer that, so I wrote one offline analyzer that reconstructs the 4-way, scores completeness, and exports hashcat -m 22000. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

A pcap full of EAPOL frames is useless until you know which handshakes are complete, which have a PMKID, and which will actually crack. I got tired of juggling three tools just to answer that, so I wrote one offline analyzer that reconstructs the 4-way, scores completeness, and exports hashcat -m 22000. That is OHandshake.

— Khaled.s.Haddad

---

## ✨ Features

- **4-way handshake reconstruction** with completeness scoring
- **PMKID** detection and extraction
- **hashcat -m 22000** export for crackable handshakes, straight from the command
  line with `--export-22000 FILE` (writes the `WPA*02*` EAPOL lines for every usable
  4-way handshake, for an offline PSK audit against your own wordlist)
- Offline pcap / pcapng analysis — no live capture required
- Graded findings report as txt / md / json / csv / SARIF
- **Batch mode** — `--batch DIR` analyses every capture in a folder into one
  aggregate posture table, with optional per-file reports via `--output DIR`
- **CI severity gate** — `--fail-on critical|high|medium|low` exits non-zero when any
  finding reaches that severity
- Interactive menu, synthetic demo and self-test
- Standard library only — one static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OHandshake` from the
[v2.0.0 release](https://github.com/owlsecx/OHandshake/releases/tag/v2.0.0):

```bash
chmod +x OHandshake
./OHandshake
```

**From source:**

```bash
git clone https://github.com/owlsecx/OHandshake.git
cd OHandshake
go build -o OHandshake .
./OHandshake
# or install it into your Go bin directory:
go install github.com/owlsecx/OHandshake@latest
```

---

## 🚀 Usage

```bash
# analyse a capture
OHandshake --input capture.pcap

# machine-readable
OHandshake --input capture.pcapng --format json --output hs.json

# SARIF for a pipeline
OHandshake --input capture.pcap --format sarif --output hs.sarif

# synthetic walkthrough, no capture needed
OHandshake --demo

# export hashcat -m 22000 lines for every usable handshake
OHandshake --input capture.pcap --export-22000 handshakes.22000
# then audit offline against your own wordlist:
#   hashcat -m 22000 handshakes.22000 wordlist.txt

# analyse every capture in a directory into one posture table
OHandshake --batch ./captures

# CI gate: exit non-zero if any finding is HIGH or worse
OHandshake --input capture.pcap --fail-on high
```

Run `OHandshake` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go           flags, entry point and usage
ui.go             colours, banner, prompts and tables
report.go         finding model, grading, how-to and txt/md/json/csv/sarif export
util.go           stats, file I/O and formatting helpers
reader.go         byte reader and hex-dump input
capture.go        pcap / pcapng loading
radiotap.go       radiotap header parsing
dot11.go          802.11 frame and information-element parsing
rsn.go            RSN / WPA security elements
eapol.go          EAPOL key-frame and PMKID parsing
channel.go        frequency / channel / band helpers
mac.go            MAC formatting and OUI vendor lookup
craft.go          synthetic frame crafting (demo / tests)
handshake.go      handshake reconstruction, scoring and 22000 export
handshake_lab.go  synthetic capture generation
tui.go            interactive menu and screens
help.go           in-app help pages
selftest.go       built-in self-tests
```

---

## 🔍 Transparency

OHandshake is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHandshake/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
