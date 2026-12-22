# Changelog

## 1.2.1
- Fixed: after the first scan, Browse... could open the file window behind the browser (or not seem to open at all), so MANTIS had to be restarted. The window now comes to the front, shows as "MANTIS - choose a file" on the taskbar, and only one can be open at a time.

## 1.2.0
- New MANTIS logo in the header, the browser tab icon and exported reports (light and dark versions).
- Docker check: the header shows "Docker running" / "Docker not running" and updates by itself, with a warning banner when Docker is off.
- Starting scans while Docker is off asks first, because Thor's engines can't run without it.
- If Docker is off (or stops mid-scan), Thor stops cleanly and the engines show "Docker not running" instead of "Unable to process".
- New "Re-run Thor engines" button on the results page, so you can start Docker and re-run Thor without a new check.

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
