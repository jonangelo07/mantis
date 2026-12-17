# Changelog

## 1.1.0
- VirusTotal detail: Details tab now lists the engines that flagged a file with each engine's malware name, plus the detection breakdown and a link to the full VirusTotal report.
- Popular threat label and Threat categories (from VirusTotal's threat classification) shown in a bar on the Detection tab and as header chips.

## 1.0.0
First public release.
- One-click check: hashes, Authenticode signature, VirusTotal lookup
- Installer unpacking: Inno Setup, Advanced Installer, MSI, NSIS, archives (nothing gets installed)
- Engines: Thor AV Multiscanner (Docker), ClamAV, Microsoft Defender
- Optional automatic VirusTotal / Sophos Intelix / SentinelOne hash lookups
- VirusTotal-style results with Detection / Details / Files / Activity tabs, dark and light themes
- 1-page summary export (PDF or PNG) and full PDF export
- Engine presets, one-at-a-time mode, big-file mode
- One-click tool installer with progress output
