# Changelog

## 1.2.2
- Fixed: after a scan, Browse... (and other Windows tools) could stop working until MANTIS was restarted. Windows can pull the folder MANTIS was started in out from under WSL during a scan; MANTIS now notices and moves to a valid folder before starting any Windows tool.
- If Browse ever fails, the reason is now shown under the path box instead of the button just flickering.

## 1.2.1
- Browse...: only one file window can be open at a time. A second click no longer stacks hidden windows; it shows a hint to check the taskbar instead.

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
