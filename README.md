<h1 align="center">🦉 OAppArmorGen</h1>

<p align="center"><b>AppArmor Profile Studio</b><br/>
generate · harden · lint — from templates, from ELF binaries, or from your own profile text</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OHarden-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAppArmorGen/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Generate and lint profiles only for systems you administer or are authorised to harden. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAppArmorGen is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAppArmorGen is an AppArmor profile generator and linter written in pure Go. It builds a sane starting profile in seconds — from one of seven templates (`minimal`, `cli`, `network-service`, `python`, `systemd-daemon`, `container`, `strict`) or straight from a binary's ELF (interpreter and shared-library needs) — then grades any profile you feed back, flagging over-broad globs, `Ux` escapes, dangerous capabilities and missing deny rules (exit `3` on HIGH/CRITICAL, so it gates CI). It can pair the profile with a systemd hardening snippet and export reports as txt / JSON / Markdown / CSV / SARIF. One static binary, standard library only.

---

## 💭 Why I built this

Writing AppArmor profiles by hand is a slog, and the profiles people copy off the internet are either wide open or so tight the app won't start. I wanted something that hands me a sane starting point in seconds — picked from a template or read straight out of the binary's ELF — and then grades what I wrote back. OAppArmorGen is that: a single static Go binary, no abstractions library on the host required.

— Khaled.s.Haddad

---

---

## ✨ Features

- **Templates** — `minimal`, `cli`, `network-service`, `python`, `systemd-daemon`, `container`, `strict`
- **From a binary** — inspects an ELF, pulls interpreter and shared-library needs, writes a matching profile
- **Linter** — scores a profile and flags over-broad globs, `Ux` escapes, dangerous caps, missing deny rules (exit 3 on HIGH/CRITICAL, so it gates CI)
- **systemd snippet** — optional hardening directives to pair with the profile
- **Capability reference** — `--caps` lists the high-risk capabilities and why they matter
- **Reports** — print or save as `.json` / `.md` / `.csv` / `.sarif`
- **Every template loads** — checked with `apparmor_parser`; the name of the profile is written out
- **HTML report** with `--save report.html`
- **No grade without a profile** — `--lint` refuses other files

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAppArmorGen` from the
[v2.0.0 release](https://github.com/owlsecx/OAppArmorGen/releases/tag/v2.0.0):

```bash
chmod +x OAppArmorGen
./OAppArmorGen
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAppArmorGen.git
cd OAppArmorGen
go build -o OAppArmorGen .
./OAppArmorGen
```

---

## 🚀 Usage

```bash
OAppArmorGen                                   # interactive menu
OAppArmorGen --template network-service --attach /usr/bin/myd --name myd
OAppArmorGen --binary /usr/bin/myapp -o usr.bin.myapp
OAppArmorGen --lint ./usr.bin.myapp            # exit 3 on HIGH/CRITICAL
OAppArmorGen --template strict --json
OAppArmorGen --caps
```

Run with no arguments for the full interactive studio.

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
binary.go
config.go
lint.go
main.go
profile.go
prompt.go
report.go
tui.go
ui.go
util.go
html.go, htmlreport.go   HTML report
```

---

## 🔍 Transparency

OAppArmorGen is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAppArmorGen/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
