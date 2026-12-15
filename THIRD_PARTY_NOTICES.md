# Third-party notices

## Included in this repository

| Component | Version | License | Location |
|---|---|---|---|
| [html2canvas](https://github.com/niklasvh/html2canvas) | 1.4.1 | MIT, (c) Niklas von Hertzen | `static/html2canvas.min.js` (license: `static/LICENSE.html2canvas.txt`) |
| [jsPDF](https://github.com/parallax/jsPDF) | 2.5.2 | MIT, (c) James Hall and yWorks GmbH | `static/jspdf.umd.min.js` (license: `static/LICENSE.jspdf.txt`) |

## Downloaded by the installer (not included)

`Install_MANTIS_Tools.bat` / `setup_tools.sh` download these from their own sources. They keep their own licenses.

| Component | License | Notes |
|---|---|---|
| [Thor AV Multiscanner](https://github.com/lifka/thor-av-multiscanner) | GPL-2.0 | Cloned from GitHub; MANTIS runs it to drive the engines. The installer applies small compatibility fixes to the local copy (a Python 3.12+ event-loop fix and web-UI upload limits). |
| Antivirus engine Docker images (malice/*) | Each vendor's license / EULA | Pulled from Docker Hub. Some engines (Avira, Dr.Web, ZONER) need their own paid license files. |
| ClamAV, 7-Zip (p7zip), innoextract, msitools, cabextract | GPL / LGPL (see each project) | Installed from Ubuntu's package repositories. |

## Services used optionally

VirusTotal, SophosLabs Intelix and SentinelOne are used only if you add your own API keys, under each service's terms.
