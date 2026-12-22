<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-white.png">
    <img src="docs/logo-dark.png" width="120" alt="MANTIS logo">
  </picture>
</p>

<h1 align="center">MANTIS</h1>

**Multi-engine Analysis aNd Threat Inspection System**: one click to check an installer (or any file) with 10+ antivirus engines, unpack it, verify its signature and get a VirusTotal-style report you can export as a PDF or PNG.

![MANTIS demo](docs/demo.gif)

> Built for the "can we install this software?" request: instead of hashing, unpacking and running several scanners by hand, MANTIS does it in one go and produces a clean, shareable report.

---

## Features

- **One-click check.** Choose a file and MANTIS hashes it, checks its digital signature, looks it up on VirusTotal, unpacks it and scans it.
- **Unpacks installers safely.** Detects Inno Setup, Advanced Installer, MSI, NSIS and archives and extracts them **without installing anything** (no admin rights needed).
- **Many engines.** Uses [Thor AV Multiscanner](https://github.com/lifka/thor-av-multiscanner) (AVG, ClamAV, Comodo, eScan, F-PROT, McAfee, Sophos, Windows Defender and more, each in its own Docker container), plus **ClamAV** and **Microsoft Defender** on the PC itself.
- **Cloud lookups (optional).** **VirusTotal**, **Sophos Intelix** and **SentinelOne** check every scanned file's hash automatically once you add API keys. Without keys, those rows become guided manual checks.
- **VirusTotal-style results.** A verdict banner, a "security vendors' analysis" grid, and Details / Files / Activity tabs, with dark and light themes.
- **Clean reports.** A **1-page summary** as PDF or PNG, or a full PDF listing every file.
- **Smart defaults.** Duplicate files are skipped. Libraries, bundled script libraries and help files are left out unless you tick them. Known scan "notes" (packer / archive member / empty file) are not counted as detections.
- **Big-file mode.** Installers over 650 MB are covered by Defender and hash lookups on the original, while every engine scans the files inside (fast). An optional full scan raises engine and ClamAV limits.
- **Choose your engines.** Quick (4), Standard or your own pick, and run them all at once or one at a time on lighter PCs.
- **One-click setup.** `Install_MANTIS_Tools.bat` installs and repairs everything (unpackers, ClamAV with signatures, Thor and its engines, Docker checks) and shows its progress.
- **No Python packages needed.** The app is a single Python file using only the standard library.

## Screenshots

| Results (dark) | Results (light) |
|---|---|
| ![Results dark](docs/results-dark.png) | ![Results light](docs/results-light.png) |

| Choose files to scan | 1-page summary report |
|---|---|
| ![Choose files](docs/choose-files.png) | ![Summary report](docs/report-summary.png) |

| Files tab | Setup check |
|---|---|
| ![Files tab](docs/files-tab.png) | ![Setup check](docs/setup-check.png) |

*Screenshots use a demo file and demo results.*

## How it works

```mermaid
flowchart LR
    U[Browser<br/>localhost:8787] --> M[MANTIS<br/>Python, runs in WSL Ubuntu]
    M --> H[Hashes + signature<br/>PowerShell]
    M --> X[Unpack<br/>innoextract / msiextract / 7-Zip /<br/>Advanced Installer extract]
    M --> T[Thor AV Multiscanner<br/>engines in Docker]
    M --> C[ClamAV]
    M --> D[Microsoft Defender]
    M --> API[VirusTotal / Sophos Intelix /<br/>SentinelOne APIs]
    M --> R[Report<br/>PDF / PNG]
```

1. **Checks:** hashes (MD5 / SHA-1 / SHA-256), Authenticode signature, VirusTotal lookup.
2. **Unpack:** finds the installer type and extracts it, then lists the runnable files (duplicates removed).
3. **You choose** which files to scan (sensible defaults are ticked).
4. **Scans:** Defender and ClamAV first, then Thor's engines file by file, with cloud lookups in parallel.
5. **Report:** verdict plus every engine's result, exportable as a 1-page PDF or PNG.

## Requirements

- Windows 10 or 11 with **WSL 2** and **Ubuntu** (`wsl --install` in an admin PowerShell)
- **Docker Desktop** with WSL integration turned on for Ubuntu (Settings > Resources > WSL integration)
- About 10 GB of free disk space for the engine images
- Optional: [ClamAV for Windows](https://www.clamav.net/downloads). Otherwise MANTIS uses ClamAV inside Ubuntu.
- Optional: API keys for VirusTotal (free), Sophos Intelix (free tier on AWS Marketplace) and SentinelOne (console API token)

## Install

1. **Download** this repository (green **Code** button > *Download ZIP*, or the latest [Release](../../releases)) and unzip it anywhere, for example `C:\Tools\MANTIS`.
2. Open **Docker Desktop** and wait for *Engine running*.
3. Double-click **`Install_MANTIS_Tools.bat`** and type your Ubuntu password when asked. The first run downloads the engines (a few GB). Run it again any time Setup check shows red.
4. Double-click **`Start_MANTIS.bat`**. Your browser opens **http://localhost:8787**.
5. Click **Setup check**: everything should be green (grey items are optional).

## Use

> Open **Docker Desktop** before you scan. The header shows **Docker running** or **Docker not running**, and MANTIS warns you before starting a scan without it (Thor's engines need Docker). If you forgot, start Docker and click **Re-run Thor engines** on the results page.

1. Click **Browse...** (or paste a path), then **Start check**.
2. Review the list of files to scan and click **Start scans**.
3. Read the **DETECTION** tab. For SentinelOne / Intelix / VirusTotal without API keys, use the buttons in their rows.
4. Click **Export > PDF: summary** to save the report.

Unpacked files and scan records go to `work\` and reports go to `reports\` inside the MANTIS folder. Settings and API keys stay in Ubuntu (`~/.mantis/config.json`) and never go into this folder.

### Settings

| Setting | What it does |
|---|---|
| VirusTotal API key | Looks up every scanned file (free key: 4 lookups a minute) |
| Sophos Intelix Client ID / Secret | Hash reputation for every file; optionally uploads unknown files of 10 MB or less for static analysis |
| SentinelOne console URL + API token | Checks hashes against your SentinelOne console's threat records |
| Thor engines | Quick / Standard / custom, run all at once or one at a time |
| Full scan of big files | Scans files over 650 MB fully (much slower) |

## Notes and limits

- **Use a dedicated scan PC or VM.** MANTIS never installs the software it checks, but for Advanced Installer packages it runs the installer's own `/extract` mode, and only if the file's digital signature is valid.
- **Not a replacement for your antivirus or EDR.** MANTIS combines other tools' verdicts. Treat a clean result as "no known threat found", not as a guarantee.
- **Some engines need licenses.** Avira, Dr.Web and ZONER need paid license files and are off by default.
- **ClamAV limits.** ClamAV can scan files up to 4 GB.
- **Privacy.** Hash lookups only send the hash. Only the optional Intelix upload sends file contents.

## Credits and licenses

- **MANTIS** is released under the [MIT License](LICENSE).
- [Thor AV Multiscanner](https://github.com/lifka/thor-av-multiscanner) (GPL-2.0) and its engine images are **not included**: the installer downloads them from their own sources. Each antivirus engine is covered by its vendor's license.
- [html2canvas](https://github.com/niklasvh/html2canvas) and [jsPDF](https://github.com/parallax/jsPDF) (both MIT) are included in `static/` for offline PDF/PNG export.

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.

## About

Designed by **Jonathan Angelo Tan**, built with Claude (Anthropic) as an AI coding assistant. Issues and pull requests are welcome.
