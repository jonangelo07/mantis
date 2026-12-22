#!/usr/bin/env python3
"""
MANTIS - Multi-engine Analysis aNd Threat Inspection System
One-click malware checks for installers and other files, with a VirusTotal-style report.

https://github.com/<your-username>/mantis  ·  MIT License

Runs inside WSL (Ubuntu) on Windows and drives:
  - hashes, digital signature (PowerShell), VirusTotal lookup
  - installer unpacking (innoextract / Advanced Installer / 7-Zip)
  - Thor AV Multiscanner (Docker engines), ClamAV (Windows), Microsoft Defender
  - guided SentinelOne and Sophos Intelix checks
and writes an HTML report.

Start:  double-click Start_MANTIS.bat  (or: python3 mantis.py)  then open http://localhost:8787
No extra Python packages needed.
"""
import ast, glob, hashlib, html, json, os, re, shutil, signal, socket, subprocess, sys
import threading, time, traceback, urllib.request, urllib.error, uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

__version__ = "1.2.2"
HOME = os.path.expanduser("~")
APP_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.path.join(HOME, ".mantis")
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")

DEFAULTS = {
    "port": 8787,
    "work_dir": os.path.join(APP_DIR, "work"),          # unpacked files + scan records
    "report_dir": os.path.join(APP_DIR, "reports"),     # exported PDF / PNG reports
    "thor_dir": os.path.join(HOME, "thor-av-multiscanner/thor"),
    "thor_app_dir": os.path.join(HOME, "thor-av-multiscanner/app"),
    "thor_ui_python": os.path.join(HOME, "thorenv/bin/python"),
    "thor_ui_port": 5050,
    "thor_python": "python3",
    "thor_timeout_s": 900,
    "thor_big_timeout_s": 7200,
    "thor_engines": None,          # None = every engine except Avira / Dr. Web / ZONER (they need paid licenses)
    "thor_parallel": True,         # False = one engine at a time (lighter on the PC, slower)
    "thor_seconds_per_file": 90,
    "powershell": "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
    "explorer": "/mnt/c/Windows/explorer.exe",
    "clamav_dir": "/mnt/c/Program Files/ClamAV",
    "defender_glob": ["/mnt/c/ProgramData/Microsoft/Windows Defender/Platform/*/MpCmdRun.exe",
                      "/mnt/c/Program Files/Windows Defender/MpCmdRun.exe"],
    "sentinelone_glob": "/mnt/c/Program Files/SentinelOne/*/SentinelCtl.exe",
    "wslpath": "wslpath",
    "vt_api_key": "",
    "vt_base": "https://www.virustotal.com/api/v3",
    "vt_max_files": 25,
    "vt_delay_s": 16,
    "intelix_client_id": "",
    "intelix_client_secret": "",
    "intelix_token_url": "https://api.labs.sophos.com/oauth2/token",
    "intelix_base": "https://de.api.labs.sophos.com",
    "intelix_upload_unknown": False,
    "s1_url": "",
    "s1_token": "",
    "clamdb_dir": os.path.join(HOME, ".mantis/clamdb"),
    "big_file_mb": 650,
}

RUNNABLE = {"exe", "msi", "msp", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse",
            "wsf", "hta", "scr", "jar", "lnk", "com", "sys", "dll", "cpl", "ocx", "py", "sh"}
DEFAULT_ON = RUNNABLE - {"dll", "sys", "ocx", "cpl"}
LIB_DIR_HINT = re.compile(r"(^|/)(scriptlib|lib|libs|site-packages|dist-packages|node_modules|python\d*|ironpython[^/]*)(/|$)", re.I)
DOC_DIR_HINT = re.compile(r"(^|/)(help|helpfiles|docs?|documentation|manual|samples?|examples?)(/|$)", re.I)
ARCHIVE_EXT = {"zip", "7z", "rar", "cab", "iso", "tar", "gz", "tgz", "bz2", "xz", "msi", "msp"}
# Windows Defender inside Thor reports scan notes as "infected". These are not detections.
NOTE_PATTERNS = re.compile(r"nUFS|Scanning archive member|^#fp|^Packer\b|^Empty file|Limits\.Exceeded", re.I)

LOCK = threading.RLock()
JOBS = {}
PROCS = {}          # job_id -> set of running Popen


# ---------------------------------------------------------------- config / utils
def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_FILE) as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    except Exception as e:
        print("config.json unreadable:", e)
    for k in ("thor_dir", "thor_app_dir", "thor_ui_python", "work_dir", "report_dir"):
        cfg[k] = os.path.expanduser(cfg[k])
    return cfg


CFG = load_config()


def save_config(updates):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    cur = {}
    try:
        with open(CONFIG_FILE) as f:
            cur = json.load(f)
    except Exception:
        pass
    cur.update(updates)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cur, f, indent=2)
    CFG.update(updates)


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def to_linux(p):
    p = p.strip().strip('"').strip("'").strip()
    if not p:
        return p
    if re.match(r"^[A-Za-z]:[\\/]", p) or p.startswith("\\\\"):
        try:
            return subprocess.run([CFG["wslpath"], "-u", p], capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:
            d = p[0].lower()
            return f"/mnt/{d}/" + p[3:].replace("\\", "/")
    return os.path.expanduser(p)


def to_windows(p):
    m = re.match(r"^/mnt/([a-z])(/.*)?$", p)
    if m and CFG.get("wslpath") == "wslpath":
        return f"{m.group(1).upper()}:" + (m.group(2) or "\\").replace("/", "\\")
    try:
        out = subprocess.run([CFG["wslpath"], "-w", p], capture_output=True, text=True, timeout=10).stdout.strip()
        if out:
            return out
    except Exception:
        pass
    m = re.match(r"^/mnt/([a-z])/(.*)$", p)
    return f"{m.group(1).upper()}:\\" + m.group(2).replace("/", "\\") if m else p


def file_hashes(path):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:80]


def ps_quote(s):
    return "'" + s.replace("'", "''") + "'"


def defender_exe():
    """Real MpCmdRun.exe: newest numbered Platform folder (not the CurrentVersion link), else Program Files."""
    found = []
    for p in glob.glob("/mnt/c/ProgramData/Microsoft/Windows Defender/Platform/*/MpCmdRun.exe"):
        ver = os.path.basename(os.path.dirname(p))
        if re.match(r"^\d+(\.\d+)+", ver) and not os.path.islink(os.path.dirname(p)):
            found.append((tuple(int(x) for x in re.findall(r"\d+", ver)), p))
    if found:
        return sorted(found)[-1][1]
    pf = "/mnt/c/Program Files/Windows Defender/MpCmdRun.exe"
    if os.path.isfile(pf):
        return pf
    return first_existing(CFG["defender_glob"])


def first_existing(patterns):
    pats = patterns if isinstance(patterns, list) else [patterns]
    for pat in pats:
        hits = sorted(glob.glob(pat))
        if hits:
            return hits[-1]
    return None


def port_open(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


# ---------------------------------------------------------------- job state
def new_step(title):
    return {"title": title, "status": "pending", "summary": "", "log": [], "data": {}}


STEP_ORDER = [
    ("info", "File info and hashes"),
    ("signature", "Digital signature"),
    ("virustotal", "VirusTotal"),
    ("unpack", "Unpack installer"),
    ("thor", "Thor AV Multiscanner"),
    ("clamav", "ClamAV (local)"),
    ("defender", "Microsoft Defender (local)"),
    ("sentinelone", "SentinelOne (manual)"),
    ("intelix", "Sophos Intelix (manual)"),
]


def create_job(path, opts):
    jid = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
    name = os.path.basename(path)
    job = {
        "id": jid, "created": now(), "path": path, "win": to_windows(path), "name": name,
        "opts": opts, "status": "running", "phase": "checks", "files": [],
        "steps": {k: new_step(t) for k, t in STEP_ORDER},
        "work": os.path.join(CFG["work_dir"], f"{jid}_{safe_name(name)}"),
        "vault_copies": [], "report": "", "cancel": False,
    }
    job["thor_engines"] = selected_engines()
    for k in ("thor", "clamav", "defender", "unpack"):
        if not opts.get(k, True):
            job["steps"][k]["status"] = "skipped"
            job["steps"][k]["summary"] = "Turned off"
    os.makedirs(job["work"], exist_ok=True)
    with LOCK:
        JOBS[jid] = job
    persist(job)
    return job


def persist(job):
    try:
        with LOCK:
            data = json.dumps({k: v for k, v in job.items() if k != "cancel"}, default=str)
        with open(os.path.join(job["work"], "job.json"), "w") as f:
            f.write(data)
    except Exception as e:
        print("persist failed:", e)


def load_old_jobs():
    for p in sorted(glob.glob(os.path.join(CFG["work_dir"], "*", "job.json")))[-50:]:
        try:
            with open(p) as f:
                job = json.load(f)
            job["cancel"] = False
            if job.get("status") == "running":
                job["status"] = "interrupted"
                for s in job["steps"].values():
                    if s["status"] == "running":
                        s["status"] = "error"; s["summary"] = "Interrupted (MANTIS was closed)"
                for f_ in job.get("files", []):
                    if f_.get("thor", {}).get("status") == "running":
                        f_["thor"]["status"] = "pending"
            reclassify(job)
            JOBS[job["id"]] = job
        except Exception:
            pass


def reclassify(job):
    """Apply the current 'scan note, not a detection' rules to saved Thor results."""
    changed = False
    for f in job.get("files", []):
        t = f.get("thor") or {}
        eng = t.get("engines")
        if not eng:
            continue
        for e in eng.values():
            if e.get("state") == "detected" and NOTE_PATTERNS.search(str(e.get("result", ""))):
                e["state"] = "note"; changed = True
        det = sum(1 for e in eng.values() if e.get("state") == "detected")
        notes = sum(1 for e in eng.values() if e.get("state") == "note")
        if det != t.get("det"):
            t.update(det=det, notes=notes, status="detected" if det else "clean")
    if changed:
        th = job["steps"]["thor"]
        sel = [f for f in job["files"] if f.get("selected")]
        flagged = [f for f in sel if (f.get("thor") or {}).get("status") == "detected"]
        notes = sum((f.get("thor") or {}).get("notes", 0) for f in sel)
        done = sum(1 for f in sel if (f.get("thor") or {}).get("status") in ("clean", "detected"))
        th["status"] = "bad" if flagged else "ok"
        th["summary"] = f"{done}/{len(sel)} files scanned · " + (f"{len(flagged)} file(s) flagged" if flagged else "0 real detections") + \
                        (f" · {notes} scan notes (not detections)" if notes else "")


def step(job, key, status=None, summary=None, log=None, **data):
    with LOCK:
        s = job["steps"][key]
        if job.get("cancel") and s["status"] == "skipped" and s["summary"].startswith("Cancelled"):
            return
        if status: s["status"] = status
        if summary is not None: s["summary"] = summary
        if log:
            s["log"].extend(str(log).splitlines() if isinstance(log, str) else log)
            s["log"] = s["log"][-400:]
        s["data"].update(data)
    persist(job)


def run_win(job, cmd, timeout=600, label=""):
    """Run a Windows program from Ubuntu; retry once if it returns nothing (interop hiccup)."""
    for attempt in (1, 2):
        rc, out = run(job, cmd, timeout=timeout)
        if out.strip() or rc == 0 or cancelled(job):
            return rc, out
        step(job, label or "defender", log=f"(no output, exit code {rc}; retrying in 10 s)" if attempt == 1 else f"(no output again, exit code {rc})")
        time.sleep(10)
    return rc, out


def run_stream(job, cmd, on_line, timeout=6 * 3600):
    """Run a command and call on_line(line) for each output line as it arrives. Returns (rc, output)."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    with LOCK:
        PROCS.setdefault(job["id"], set()).add(p)
    out, t0 = [], time.time()
    try:
        for raw in iter(p.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            out.append(line)
            try:
                on_line(line)
            except Exception:
                pass
            if time.time() - t0 > timeout:
                kill(p); out.append("(timed out)"); break
        p.wait(timeout=30)
    finally:
        with LOCK:
            PROCS.get(job["id"], set()).discard(p)
    return p.returncode if p.returncode is not None else -9, "\n".join(out)


class Ticker:
    """Shows elapsed time on a step while a tool that prints no progress is running."""
    def __init__(self, job, key, label):
        self.job, self.key, self.label, self.stop = job, key, label, threading.Event()
    def __enter__(self):
        t0 = time.time()
        def loop():
            while not self.stop.wait(5):
                el = int(time.time() - t0)
                step(self.job, self.key, summary=f"{self.label} ({el // 60} min {el % 60:02d} s so far)")
        threading.Thread(target=loop, daemon=True).start(); return self
    def __exit__(self, *a):
        self.stop.set()


def run(job, cmd, timeout=600, cwd=None, env=None):
    ensure_cwd()
    """Run a command, register it for cancel, return (rc, stdout+stderr)."""
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         start_new_session=True)
    with LOCK:
        PROCS.setdefault(job["id"], set()).add(p)
    try:
        out, _ = p.communicate(timeout=timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        kill(p)
        out, rc = b"(timed out)", -9
    finally:
        with LOCK:
            PROCS.get(job["id"], set()).discard(p)
    return rc, out.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def kill(p):
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except Exception:
        try: p.kill()
        except Exception: pass


def cancelled(job):
    return job.get("cancel")


# ---------------------------------------------------------------- phase 1: checks
def phase1(job):
    try:
        do_info(job)
        if cancelled(job): return finish_cancel(job)
        do_signature(job)
        do_virustotal(job)
        if cancelled(job): return finish_cancel(job)
        if job["opts"].get("unpack", True):
            do_unpack(job)
        if cancelled(job): return finish_cancel(job)
        build_file_list(job)
        if cancelled(job):
            return
        big = job["files"][0]["size"] > CFG["big_file_mb"] * (1 << 20)
        if len(job["files"]) == 1 and (not big or job["opts"].get("full_big")):   # nothing unpacked: scan straight away
            job["files"][0]["selected"] = True
            return phase2(job)
        if len(job["files"]) == 1 and big:
            job["files"][0]["note"] = ("Could not be unpacked. Tick it to run every engine on the whole file "
                                       "(30 min to 2+ hours), or start without it: Defender and the hash lookups still check it.")
        with LOCK:
            job["phase"] = "select"
            job["status"] = "waiting"
        persist(job)
    except Exception:
        with LOCK:
            job["status"] = "error"
            job["error"] = traceback.format_exc()
        persist(job)


def cancel_job(job):
    with LOCK:
        job["cancel"] = True
        procs = list(PROCS.get(job["id"], []))
        job["status"] = "cancelled"
        job["finished"] = now()
        for k, s_ in job["steps"].items():
            if s_["status"] in ("running", "pending") and k not in ("sentinelone", "intelix"):
                s_["status"] = "skipped"
                s_["summary"] = "Cancelled" + (f" ({s_['summary']})" if s_["summary"] and s_["status"] == "running" else "")
        for f in job.get("files", []):
            if (f.get("thor") or {}).get("status") == "running":
                f["thor"] = {"status": "pending"}
    for p_ in procs:
        kill(p_)
    # programs started on the Windows side keep running when their Ubuntu launcher stops: end them too
    names = [n for n, used in (("clamscan.exe", any("clamscan" in " ".join(map(str, p_.args)) for p_ in procs)),
                               ("MpCmdRun.exe", any("MpCmdRun" in " ".join(map(str, p_.args)) for p_ in procs))) if used]
    tk = "/mnt/c/Windows/System32/taskkill.exe"
    for n in names:
        if os.path.exists(tk):
            try:
                subprocess.run([tk, "/F", "/IM", n], capture_output=True, timeout=20)
            except Exception:
                pass
    persist(job)


def finish_cancel(job):
    with LOCK:
        job["status"] = "cancelled"
        for s in job["steps"].values():
            if s["status"] in ("running", "pending") and not s["title"].endswith("(manual)"):
                s["status"] = "skipped"; s["summary"] = s["summary"] or "Cancelled"
    persist(job)


def do_info(job):
    step(job, "info", "running", "Hashing file...")
    p = job["path"]
    size = os.path.getsize(p)
    md5, sha1, sha256 = file_hashes(p)
    with open(p, "rb") as f:
        head = f.read(8)
    kind = "Windows program (PE)" if head[:2] == b"MZ" else \
           "MSI / Office compound file" if head[:4] == b"\xd0\xcf\x11\xe0" else \
           "ZIP archive" if head[:2] == b"PK" else \
           "PDF document" if head[:4] == b"%PDF" else \
           "7-Zip archive" if head[:6] == b"7z\xbc\xaf\x27\x1c" else "Other"
    step(job, "info", "ok", f"{human(size)} · {kind}", size=size, size_h=human(size), md5=md5, sha1=sha1,
         sha256=sha256, kind=kind, ext=os.path.splitext(p)[1].lower().lstrip("."))


def powershell(job, script, timeout=120):
    return run(job, [CFG["powershell"], "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                     "-Command", script], timeout=timeout)


SIG_SCRIPT = r"""
$ErrorActionPreference='SilentlyContinue'
$r = foreach($p in @(%s)) {
  $s = Get-AuthenticodeSignature -LiteralPath $p
  [pscustomobject]@{ Path=$p; Status="$($s.Status)"; Message=$s.StatusMessage;
    Signer=$s.SignerCertificate.Subject; Issuer=$s.SignerCertificate.Issuer;
    Thumbprint=$s.SignerCertificate.Thumbprint;
    ValidFrom= if($s.SignerCertificate){$s.SignerCertificate.NotBefore.ToString('yyyy-MM-dd')};
    ValidTo= if($s.SignerCertificate){$s.SignerCertificate.NotAfter.ToString('yyyy-MM-dd')} }
}
ConvertTo-Json -InputObject @($r) -Compress
"""


def signatures(job, win_paths, timeout=600):
    """Return {winpath: sigdict}. Uses a list file for many paths."""
    if not win_paths:
        return {}
    if len(win_paths) <= 5:
        arr = ",".join(ps_quote(p) for p in win_paths)
    else:
        lst = os.path.join(job["work"], "siglist.txt")
        with open(lst, "w", encoding="utf-8") as f:
            f.write("\n".join(win_paths))
        arr = f"Get-Content -Encoding UTF8 -LiteralPath {ps_quote(to_windows(lst))}"
    rc, out = powershell(job, SIG_SCRIPT % arr, timeout=timeout)
    if not re.search(r"\[.*\]", out, re.S):
        time.sleep(10)
        rc, out = powershell(job, SIG_SCRIPT % arr, timeout=timeout)
    m = re.search(r"\[.*\]", out, re.S)
    if not m:
        raise RuntimeError(out.strip()[:500] or f"PowerShell exit code {rc}")
    res = {}
    for d in json.loads(m.group(0)):
        res[d.get("Path")] = d
    return res


def short_cn(subject):
    if not subject:
        return ""
    m = re.search(r"CN=(\"[^\"]+\"|[^,]+)", subject)
    return (m.group(1) if m else subject).strip('"')


def do_signature(job):
    step(job, "signature", "running", "Checking with PowerShell...")
    try:
        sig = signatures(job, [job["win"]], timeout=120).get(job["win"]) or {}
    except Exception as e:
        return step(job, "signature", "error", "Could not run PowerShell from WSL", log=str(e))
    st = sig.get("Status", "Unknown")
    signer, issuer = short_cn(sig.get("Signer")), short_cn(sig.get("Issuer"))
    if st == "Valid":
        step(job, "signature", "ok", f"Valid · signed by {signer}", **sig, signer_cn=signer, issuer_cn=issuer)
    elif st == "NotSigned":
        step(job, "signature", "warn", "Not signed", **sig)
    else:
        step(job, "signature", "bad", f"{st}: {sig.get('Message','')}", **sig, signer_cn=signer, issuer_cn=issuer)


def vt_lookup(sha):
    """Return dict(state, result, malicious, total) or raise."""
    key = CFG.get("vt_api_key", "").strip()
    req = urllib.request.Request(f"{CFG['vt_base']}/files/{sha}", headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            d = json.load(r)["data"]["attributes"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"state": "notfound", "result": "Not found on VirusTotal"}
        raise
    st = d.get("last_analysis_stats", {})
    mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
    total = sum(v for k, v in st.items() if k in ("malicious", "suspicious", "undetected", "harmless"))
    names = sorted({v.get("result") for v in (d.get("last_analysis_results") or {}).values()
                    if v.get("category") == "malicious" and v.get("result")})[:3]
    return {"state": "detected" if mal else "clean", "result": f"{mal}/{total}" + (f" ({', '.join(names)})" if names else ""),
            "malicious": mal, "suspicious": sus, "total": total}


def do_virustotal(job):
    sha = job["steps"]["info"]["data"]["sha256"]
    link = f"https://www.virustotal.com/gui/file/{sha}"
    key = CFG.get("vt_api_key", "").strip()
    if not key:
        return step(job, "virustotal", "manual", "Open the link to check (add an API key in Settings to check automatically)",
                    link=link)
    step(job, "virustotal", "running", "Looking up hash...", link=link)
    try:
        req = urllib.request.Request(f"{CFG['vt_base']}/files/{sha}", headers={"x-apikey": key})
        with urllib.request.urlopen(req, timeout=30) as r:
            d = json.load(r)["data"]["attributes"]
        st = d.get("last_analysis_stats", {})
        mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
        undet, harm = st.get("undetected", 0), st.get("harmless", 0)
        total = mal + sus + undet + harm
        date = datetime.fromtimestamp(d.get("last_analysis_date", 0)).strftime("%Y-%m-%d") if d.get("last_analysis_date") else ""
        # Popular threat classification (same info VirusTotal shows: suggested label + categories)
        ptc = d.get("popular_threat_classification") or {}
        label = (ptc.get("suggested_threat_label") or "").strip()
        cats = [c.get("value") for c in (ptc.get("popular_threat_category") or []) if c.get("value")]
        names = [{"count": n.get("count"), "value": n.get("value")}
                 for n in (ptc.get("popular_threat_name") or []) if n.get("value")]
        # Per-engine results for the engines that flagged the file (name + the verdict they gave)
        results = d.get("last_analysis_results") or {}
        engines = sorted(
            [{"name": k, "result": v.get("result"), "category": v.get("category")}
             for k, v in results.items() if v.get("category") in ("malicious", "suspicious") and v.get("result")],
            key=lambda e: (e["name"] or "").lower())
        status = "bad" if mal else ("warn" if sus else "ok")
        step(job, "virustotal", status, f"{mal}/{total} engines flagged it" + (f" ({sus} suspicious)" if sus else "") +
             (f" · last analysed {date}" if date else ""),
             malicious=mal, suspicious=sus, undetected=undet, harmless=harm, total=total,
             vt_label=label, vt_categories=cats, vt_names=names, vt_engines=engines, vt_date=date, vt_link=link)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            step(job, "virustotal", "warn", "Not found on VirusTotal (never uploaded)", found=False)
        else:
            step(job, "virustotal", "error", f"VirusTotal API error {e.code}", log=str(e))
    except Exception as e:
        step(job, "virustotal", "error", "Could not reach VirusTotal", log=str(e))


def file_markers(path):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(6 << 20)
            if size > (12 << 20):
                f.seek(-(6 << 20), 2)
            tail = f.read(6 << 20)
    except Exception:
        return set()
    blob = head + tail
    marks = set()
    for name, pat in (("advanced", b"Advanced Installer"), ("advanced", b"Caphyon"), ("inno", b"Inno Setup"),
                      ("nsis", b"Nullsoft"), ("installshield", b"InstallShield"), ("wix", b"WixBundle"),
                      ("sfx7z", b"7z\xbc\xaf\x27\x1c")):
        if pat in blob:
            marks.add(name)
    return marks


def count_files(d):
    n = 0
    for _, _, fs in os.walk(d):
        n += len(fs)
    return n


class UnpackWatch:
    """Shows 'N files, X MB so far' while an extractor runs."""
    def __init__(self, job, out, label):
        self.job, self.out, self.label, self.stop = job, out, label, threading.Event()
        self.t = threading.Thread(target=self.loop, daemon=True)
    def __enter__(self):
        self.t.start(); return self
    def __exit__(self, *a):
        self.stop.set()
    def loop(self):
        t0 = time.time()
        while not self.stop.wait(3):
            n = size = 0
            for root, _, fs in os.walk(self.out):
                for fn in fs:
                    n += 1
                    try: size += os.path.getsize(os.path.join(root, fn))
                    except Exception: pass
            step(self.job, "unpack", summary=f"{self.label}: {n} files, {human(size)} so far ({int(time.time() - t0)} s)")


def do_unpack(job):
    p = job["path"]
    ext = job["steps"]["info"]["data"]["ext"]
    out = os.path.join(job["work"], "extracted")
    os.makedirs(out, exist_ok=True)
    sig_ok = job["steps"]["signature"]["status"] == "ok"
    step(job, "unpack", "running", "Working out installer type (reading the start and end of the file)...")
    marks = file_markers(p) if ext == "exe" else set()
    step(job, "unpack", log=f"File type markers: {', '.join(sorted(marks)) or 'none'}")

    def done(method, extra=""):
        n = count_files(out)
        if n == 0:
            return False
        step(job, "unpack", "ok", f"{n} files unpacked with {method}{extra}", method=method, out=out,
             out_win=to_windows(out), count=n)
        return True

    tried = []
    # 1) plain archives / MSI
    if ext in ("msi", "msp") and shutil.which("msiextract"):
        tried.append("msiextract")
        rc, o = run(job, ["msiextract", "-C", out, p], timeout=1800)
        step(job, "unpack", log=o[-3000:])
        if rc == 0 and done("msiextract (MSI)"): return
    if ext in ARCHIVE_EXT:
        tried.append("7-Zip")
        with UnpackWatch(job, out, "Unpacking with 7-Zip"):
            rc, o = run(job, ["7z", "x", "-y", f"-o{out}", p], timeout=1800)
        step(job, "unpack", log=o[-3000:])
        if done("7-Zip"): return
    if ext == "exe":
        step(job, "unpack", log=f"Detected: {', '.join(sorted(marks)) or 'unknown installer type'}")
        # 2) Advanced Installer first when its marker is present (e.g. Caphyon-built installers)
        if "advanced" in marks:
            if not sig_ok:
                step(job, "unpack", log="Advanced Installer package, but its signature is not valid, so it was not run.")
            else:
                tried.append("Advanced Installer /extract")
                out_w = to_windows(out)
                script = ("$env:__COMPAT_LAYER='RunAsInvoker'; "
                          f"Start-Process -FilePath {ps_quote(job['win'])} -ArgumentList {ps_quote('/extract \"' + out_w + '\"')} -Wait")
                step(job, "unpack", summary="Advanced Installer package: extracting (no install)...")
                with UnpackWatch(job, out, "Advanced Installer package: extracting (nothing gets installed)"):
                    rc, o = powershell(job, script, timeout=3600)
                step(job, "unpack", log=o[-3000:])
                if done("Advanced Installer /extract", " (no admin, nothing installed)"): return
        # 3) Inno Setup: quick check first (2 min max), extract only if it really is Inno
        if shutil.which("innoextract") and ("inno" in marks or not marks):
            step(job, "unpack", summary="Checking for Inno Setup (up to 2 min)...")
            rc, o = run(job, ["innoextract", "--list", "-s", p], timeout=120)
            if rc == 0 and "not a supported" not in o.lower():
                tried.append("innoextract")
                with UnpackWatch(job, out, "Unpacking with innoextract"):
                    rc, o = run(job, ["innoextract", "-s", "-d", out, p], timeout=3600)
                step(job, "unpack", log=o[-3000:])
                if rc == 0 and done("innoextract (Inno Setup)"): return
            else:
                step(job, "unpack", log="Not an Inno Setup installer.")
        # 4) NSIS / 7z SFX / other: 7-Zip
        if shutil.which("7z"):
            tried.append("7-Zip")
            with UnpackWatch(job, out, "Unpacking with 7-Zip (up to 20 min)"):
                rc, o = run(job, ["7z", "x", "-y", f"-o{out}", p], timeout=1200)
            step(job, "unpack", log=o[-3000:])
            n = count_files(out)
            if n:
                blobs = [f for f in os.listdir(out) if re.fullmatch(r"\[\d+\]|\.rsrc|\.text|\.data|\.rdata|CERTIFICATE", f)]
                partial = " (partial: may only be the program's resources)" if blobs and not ({"nsis", "sfx7z"} & marks) else ""
                step(job, "unpack", "ok" if not partial else "warn", f"{n} files unpacked with 7-Zip{partial}",
                     method="7-Zip", out=out, out_win=to_windows(out), count=n)
                return
    if not tried:
        step(job, "unpack", "skipped", "Not an installer or archive: scanning the file itself")
    else:
        step(job, "unpack", "warn", f"Could not unpack ({', '.join(tried)} tried): scanning the file itself")


def build_file_list(job):
    files = []
    mb = job["steps"]["info"]["data"]["size"] / (1 << 20)
    main = {"path": job["path"], "win": job["win"], "rel": job["name"] + "  (original file)", "size": job["steps"]["info"]["data"]["size"],
            "ext": job["steps"]["info"]["data"]["ext"], "sha256": job["steps"]["info"]["data"]["sha256"],
            "md5": job["steps"]["info"]["data"]["md5"], "sha1": job["steps"]["info"]["data"]["sha1"], "main": True,
            "selected": mb <= CFG["big_file_mb"] or bool(job["opts"].get("full_big")),
            "note": "" if mb <= CFG["big_file_mb"] else (f"Big file ({mb:.0f} MB): full scan is on, this one will take long"
                    if job["opts"].get("full_big") else f"Big file ({mb:.0f} MB): off unless you tick it or use 'Full scan of big files'")}
    files.append(main)
    out = job["steps"]["unpack"]["data"].get("out")
    if out and os.path.isdir(out):
        base_summary = job["steps"]["unpack"]["summary"]
        step(job, "unpack", summary=base_summary + " · finding runnable files...")
        seen = {main["sha256"]: main}
        dupes = 0
        cands = []
        for root, dirs, fs in os.walk(out):
            dirs.sort()
            for fn in sorted(fs):
                ext = os.path.splitext(fn)[1].lower().lstrip(".")
                if ext in RUNNABLE:
                    cands.append((os.path.join(root, fn), ext))
        LIB = ("dll", "sys", "ocx", "cpl")
        to_hash = sum(1 for _, e in cands if e not in LIB)
        hashed = 0
        lib_seen = set()
        for fp, ext in cands:
            if cancelled(job):
                return
            rel = os.path.relpath(fp, out)
            try:
                size = os.path.getsize(fp)
            except Exception:
                continue
            if ext in LIB:
                # libraries are off by default: list them without reading them (hashed later only if ticked)
                key = (os.path.basename(fp).lower(), size)
                if key in lib_seen:
                    dupes += 1
                    continue
                lib_seen.add(key)
                files.append({"path": fp, "win": to_windows(fp), "rel": rel, "size": size, "ext": ext, "sha256": "",
                              "md5": "", "sha1": "", "selected": False, "note": "Library (off by default)", "main": False,
                              "lazy": True})
                continue
            try:
                md5, sha1, sha = file_hashes(fp)
            except Exception:
                continue
            hashed += 1
            if hashed % 10 == 0 or hashed == to_hash:
                step(job, "unpack", summary=base_summary + f" · checking files {hashed}/{to_hash}...")
            if sha in seen:
                dupes += 1
                seen[sha]["dupes"] = seen[sha].get("dupes", 0) + 1
                continue
            sel, note = ext in DEFAULT_ON, ""
            if sel and ext in ("js",) and DOC_DIR_HINT.search(rel):
                sel, note = False, "Help/docs script"
            elif sel and ext in ("py", "js", "sh") and LIB_DIR_HINT.search(rel):
                sel, note = False, "Bundled library script (off by default)"
            entry = {"path": fp, "win": to_windows(fp), "rel": rel, "size": size, "ext": ext,
                     "sha256": sha, "md5": md5, "sha1": sha1, "selected": sel, "note": note, "main": False}
            seen[sha] = entry
            if size > CFG["big_file_mb"] * (1 << 20):
                entry["big"] = True
                if not job["opts"].get("full_big"):
                    entry["selected"] = False
                    entry["note"] = (entry["note"] + " · " if entry["note"] else "") + f"Big file ({size >> 20} MB): tick to scan fully"
            files.append(entry)
        for f in files:
            if f.get("dupes"):
                f["note"] = (f["note"] + " · " if f["note"] else "") + f"Same file in {f['dupes']} other place(s)"
        step(job, "unpack", summary=base_summary + f" · {len(files) - 1} unique runnable files",
             log=f"Runnable files: {len(files) - 1} unique ({dupes} duplicates removed)")
    files[1:] = sorted(files[1:], key=lambda f: (not f["selected"], f["ext"], f["rel"].lower()))
    for f in files:
        f["thor"] = {"status": "pending"}
    with LOCK:
        job["files"] = files
    persist(job)


# ---------------------------------------------------------------- phase 2: scans
# ---------------------------------------------------------------- cloud checks (VT per file, Sophos Intelix, SentinelOne)
INTELIX_TOKEN = {"token": None, "exp": 0}


def intelix_ready():
    return bool(CFG.get("intelix_client_id") and CFG.get("intelix_client_secret"))


def s1_ready():
    return bool(CFG.get("s1_url") and CFG.get("s1_token"))


def http_json(url, headers=None, data=None, method=None, timeout=60):
    req = urllib.request.Request(url, headers=headers or {}, data=data, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def intelix_token(force=False):
    if INTELIX_TOKEN["token"] and time.time() < INTELIX_TOKEN["exp"] - 60 and not force:
        return INTELIX_TOKEN["token"]
    import base64
    basic = base64.b64encode(f"{CFG['intelix_client_id']}:{CFG['intelix_client_secret']}".encode()).decode()
    d = http_json(CFG["intelix_token_url"], {"Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"},
                  data=b"grant_type=client_credentials", method="POST")
    INTELIX_TOKEN.update(token=d["access_token"], exp=time.time() + int(d.get("expires_in", 3600)))
    return INTELIX_TOKEN["token"]


def intelix_score(score, name=""):
    """SophosLabs reputation: 0-19 malware, 20-29 PUA, 30-69 unknown/suspicious, 70-100 known good."""
    if score is None:
        return {"state": "none", "result": "No verdict"}
    score = int(score)
    if score < 20:
        return {"state": "detected", "result": (name or "Malware") + f" (score {score})", "score": score}
    if score < 30:
        return {"state": "detected", "result": (name or "Potentially unwanted") + f" (PUA, score {score})", "score": score}
    if score < 70:
        return {"state": "unknown", "result": f"Unknown to Sophos (score {score})", "score": score}
    return {"state": "clean", "result": f"Known good (score {score})", "score": score}


def intelix_get(url):
    for auth in (intelix_token(), "Bearer " + intelix_token()):
        try:
            return http_json(url, {"Authorization": auth})
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                continue
            raise
    intelix_token(force=True)
    return http_json(url, {"Authorization": intelix_token()})


def intelix_lookup(f):
    d = intelix_get(f"{CFG['intelix_base']}/lookup/files/v1/{f['sha256']}")
    return intelix_score(d.get("reputationScore"), d.get("detectionName", ""))


def intelix_static(f):
    """Upload a small file (max 10 MB) for Intelix static analysis. Off unless enabled in Settings."""
    boundary = uuid.uuid4().hex
    with open(f["path"], "rb") as fh:
        content = fh.read()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_name(os.path.basename(f['path']))}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + content + f"\r\n--{boundary}--\r\n".encode()
    hdr = {"Authorization": intelix_token(), "Content-Type": f"multipart/form-data; boundary={boundary}"}
    d = http_json(f"{CFG['intelix_base']}/analysis/file/static/v1", hdr, data=body, method="POST", timeout=180)
    job_id = d.get("jobId")
    for _ in range(40):
        rep = d.get("report") or {}
        if rep.get("score") is not None:
            r = intelix_score(rep.get("score"), (rep.get("detection") or {}).get("sophos", "") if isinstance(rep.get("detection"), dict) else "")
            r["result"] += " · static analysis"
            return r
        if not job_id:
            break
        time.sleep(6)
        d = intelix_get(f"{CFG['intelix_base']}/analysis/file/static/v1/reports/{job_id}")
    return {"state": "unknown", "result": "Static analysis did not finish"}


def s1_check(f):
    base = CFG["s1_url"].rstrip("/")
    hdr = {"Authorization": f"ApiToken {CFG['s1_token']}"}
    threats = http_json(f"{base}/web/api/v2.1/threats?contentHashes={f['sha1']}&limit=10", hdr).get("data") or []
    rank = None
    try:
        rank = (http_json(f"{base}/web/api/v2.1/hashes/{f['sha1']}/reputation", hdr).get("data") or {}).get("rank")
    except Exception:
        pass
    if threats:
        ti = threats[0].get("threatInfo") or threats[0]
        name = ti.get("threatName") or ti.get("classification") or "Threat"
        return {"state": "detected", "result": f"{name} ({len(threats)} threat record(s) in console)", "rank": rank}
    return {"state": "clean", "result": "No threats in SentinelOne console" + (f" · reputation rank {rank}" if rank is not None else ""),
            "rank": rank}


def combine(job, key, label, sel, attr):
    st = [f.get(attr) for f in sel if f.get(attr)]
    det = [f for f in sel if (f.get(attr) or {}).get("state") == "detected"]
    errs = [x for x in st if x.get("state") == "error"]
    if det:
        step(job, key, "bad", f"{len(det)} file(s) flagged: " + "; ".join(f"{f['rel'].replace('  (original file)','')}: {f[attr]['result']}" for f in det[:3]),
             result="detected", auto=True)
    elif st and len(errs) == len(st):
        step(job, key, "error", f"{label} lookups failed (see log)", auto=True)
    elif st:
        unk = sum(1 for x in st if x.get("state") in ("unknown", "notfound", "none"))
        step(job, key, "ok", f"{len(st) - len(errs)} file(s) checked · 0 flagged" + (f" · {unk} unknown / not found" if unk else ""),
             result="clean", auto=True)


def cloud_checks(job, sel):
    main = job["files"][0] if job["files"] else None
    if main and main not in sel:
        sel = [main] + list(sel)       # hash lookups cost nothing, so the big original is always looked up
    vt_key = bool(CFG.get("vt_api_key"))
    if not (vt_key or intelix_ready() or s1_ready()):
        return
    # Intelix + SentinelOne: every selected file
    for key, ready, label, fn, attr in (("intelix", intelix_ready, "Sophos Intelix", intelix_lookup, "intelix"),
                                        ("sentinelone", s1_ready, "SentinelOne", s1_check, "s1")):
        if not ready() or cancelled(job):
            continue
        step(job, key, "running", f"Checking {len(sel)} file(s) via API...")
        for i, f in enumerate(sel):
            if cancelled(job):
                break
            try:
                r = fn(f)
                if key == "intelix" and r["state"] == "unknown" and CFG.get("intelix_upload_unknown") and f["size"] <= 10 * 1024 * 1024:
                    r = intelix_static(f)
            except Exception as e:
                r = {"state": "error", "result": f"Error: {e}"}
                step(job, key, log=f"{f['rel']}: {e}")
            with LOCK:
                f[attr] = r
            step(job, key, summary=f"{i + 1}/{len(sel)} checked")
        combine(job, key, label, sel, attr)
    # VirusTotal: the other files (free key = 4 lookups/minute)
    if vt_key:
        main = next((f for f in sel if f["main"]), None)
        if main:
            vs = job["steps"]["virustotal"]["data"]
            main["vt"] = {"state": "detected" if vs.get("malicious") else ("notfound" if vs.get("found") is False else "clean"),
                          "result": job["steps"]["virustotal"]["summary"]}
        others = [f for f in sel if not f["main"]][: int(CFG.get("vt_max_files", 25))]
        for i, f in enumerate(others):
            if cancelled(job):
                break
            try:
                r = vt_lookup(f["sha256"])
            except Exception as e:
                r = {"state": "error", "result": f"Error: {e}"}
            with LOCK:
                f["vt"] = r
            persist(job)
            if i < len(others) - 1:
                time.sleep(float(CFG.get("vt_delay_s", 16)))
        flagged = [f for f in others if (f.get("vt") or {}).get("state") == "detected"]
        if flagged and job["steps"]["virustotal"]["status"] != "bad":
            step(job, "virustotal", "bad", f"{len(flagged)} unpacked file(s) flagged on VirusTotal", auto=True)


def phase2(job):
    with LOCK:
        job["phase"] = "scan"
        job["status"] = "running"
    persist(job)
    sel = [f for f in job["files"] if f["selected"]]
    main = job["files"][0] if job["files"] else None
    if main and not main["selected"]:
        with LOCK:
            job["big_mode"] = True   # original covered by hash lookups + Defender; engines scan the unpacked files
    lazy = [f for f in sel if f.get("lazy") and not f.get("sha256")]
    for i, f in enumerate(lazy):
        if cancelled(job):
            return
        try:
            f["md5"], f["sha1"], f["sha256"] = file_hashes(f["path"])
        except Exception:
            pass
        if i % 20 == 0:
            step(job, "thor", summary=f"Preparing ticked libraries (.dll): {i + 1}/{len(lazy)}... Thor starts after ClamAV and Defender")
    if cancelled(job):
        return
    # Windows tools first (quick, and they misbehave when all Thor engines are loading the PC)
    try:
        safe(win_scans)(job, sel)
    except Exception:
        traceback.print_exc()
    threads = []
    if not sel:
        msg = "Nothing ticked: the big original was checked by Defender and the hash lookups instead"
        for k in ("thor", "clamav"):
            if job["steps"][k]["status"] == "pending":
                step(job, k, "skipped", msg)
    if job["opts"].get("thor", True) and sel:
        threads.append(threading.Thread(target=safe(do_thor), args=(job, sel), daemon=True))
    threads.append(threading.Thread(target=safe(cloud_checks), args=(job, sel), daemon=True))
    for t in threads: t.start()
    for t in threads: t.join()
    with LOCK:
        if job["status"] == "running":
            job["status"] = "cancelled" if cancelled(job) else "done"
            job["phase"] = "done"
            job["finished"] = now()
    persist(job)


def safe(fn):
    def w(job, *a):
        try:
            fn(job, *a)
        except Exception:
            tb = traceback.format_exc()
            print(tb)
            key = {"do_thor": "thor", "cloud_checks": "intelix"}.get(fn.__name__, "defender")
            step(job, key, "error", "Unexpected error (see log)", log=tb)
    return w


def win_scans(job, sel):
    # signatures of selected unpacked files
    others = [f for f in sel if not f["main"] and f["ext"] in ("exe", "msi", "dll", "sys", "ps1", "cat", "ocx", "cpl", "scr")]
    if others:
        try:
            sigs = signatures(job, [f["win"] for f in others], timeout=900)
            with LOCK:
                for f in others:
                    s = sigs.get(f["win"]) or {}
                    f["sig"] = {"status": s.get("Status", "?"), "signer": short_cn(s.get("Signer"))}
        except Exception as e:
            print("signature list failed:", e)
    if job["opts"].get("clamav", True) and not cancelled(job) and sel:
        do_clamav(job, sel)
    if job["opts"].get("defender", True) and not cancelled(job):
        do_defender(job, sel)
    for k in ("clamav", "defender"):
        if cancelled(job) and job["steps"][k]["status"] == "pending":
            step(job, k, "skipped", "Cancelled")


def parse_thor(out):
    for line in reversed(out.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return ast.literal_eval(line)
            except Exception:
                try:
                    return json.loads(line)
                except Exception:
                    pass
    return None


def classify_engines(detections):
    engines, det, notes = {}, 0, 0
    for av, r in (detections or {}).items():
        if not isinstance(r, dict) or "infected" not in r or r.get("error"):
            engines[av] = {"state": "noresult", "result": str(r.get("error", "")) if isinstance(r, dict) else ""}
            continue
        res = str(r.get("result") or "")
        if r.get("infected") and res:
            if NOTE_PATTERNS.search(res):
                engines[av] = {"state": "note", "result": res}; notes += 1
            else:
                engines[av] = {"state": "detected", "result": res}; det += 1
        else:
            engines[av] = {"state": "clean", "result": "Undetected"}
    return engines, det, notes


LICENSED = ("Avira", "Dr. Web", "ZONER AntiVirus")   # need a paid license file: never return results without one


def thor_config():
    try:
        with open(os.path.join(CFG["thor_dir"], "docker_configuration.json")) as f:
            return json.load(f)
    except Exception:
        return []


def selected_engines():
    names = [a["name"] for a in thor_config()]
    sel = CFG.get("thor_engines")
    if sel is None:
        return [n for n in names if n not in LICENSED]
    return [n for n in names if n in sel]


THOR_RUNNER = r"""
import sys, os, json, asyncio
thor_dir, cfg_path, target, parallel = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
sys.path.insert(0, thor_dir); os.chdir(thor_dir)
from core import scanner
cfg = json.load(open(cfg_path))
loop = asyncio.new_event_loop(); asyncio.set_event_loop(loop)
res = {}
groups = [cfg] if parallel else [[c] for c in cfg]
for g in groups:
    try:
        res.update(scanner.scan_file_parse_results(loop.run_until_complete(scanner.scan_file_async(target, g))))
    except Exception as e:
        for c in g:
            res[c["name"]] = {"error": str(e)}
    for c in g:
        res.setdefault(c["name"], {"error": "no output from engine"})
print(json.dumps({"detections": res}))
"""


def thor_job_config(job, big):
    cfg = [dict(a) for a in thor_config() if a["name"] in job.get("thor_engines", selected_engines())]
    if big:
        t = int(CFG["thor_big_timeout_s"])
        for a in cfg:
            cmd = a.get("scan_command", '--rm -v "{File_path}:/malware/{File_name}" {Image} {File_name}')
            cmd = re.sub(r"\s--timeout\s+\d+", "", cmd) + f" --timeout {t}"
            a["scan_command"] = cmd
    path = os.path.join(job["work"], "thor_engines_big.json" if big else "thor_engines.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    return path


BROWSE_LOCK = threading.Lock()


def ensure_cwd():
    """Windows can pull the folder MANTIS was started in out from under WSL during a scan (getcwd then fails),
    and every Windows tool started afterwards (Browse, Defender, PowerShell) fails at once. Move somewhere valid."""
    try:
        os.getcwd()
    except OSError:
        for d in (os.path.dirname(os.path.abspath(__file__)), "/mnt/c", os.path.expanduser("~"), "/"):
            try:
                os.chdir(d)
                return
            except OSError:
                continue
_DOCKER = {"t": 0, "ok": None, "detail": ""}
DOCKER_MSG = "Docker is not running. Open Docker Desktop, wait for 'Engine running', then click 'Re-run Thor engines'."


def docker_status(max_age=10):
    """Is the Docker engine reachable? Cached for max_age seconds (0 = check now)."""
    if _DOCKER["ok"] is not None and time.time() - _DOCKER["t"] < max_age:
        return _DOCKER["ok"], _DOCKER["detail"]
    try:
        r = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=15)
        ok = r.returncode == 0 and bool(r.stdout.strip())
        det = f"Docker {r.stdout.strip()}" if ok else (r.stderr.strip()[:200] or "Not reachable")
    except FileNotFoundError:
        ok, det = False, "docker command not found"
    except Exception as e:
        ok, det = False, str(e)[:200]
    _DOCKER.update(t=time.time(), ok=ok, detail=det)
    return ok, det


def do_thor(job, sel):
    td = CFG["thor_dir"]
    if not os.path.isfile(os.path.join(td, "thor.py")):
        return step(job, "thor", "error", f"thor.py not found in {td}")
    n = len(sel)
    if not docker_status(0)[0]:
        with LOCK:
            for f in sel:
                f["thor"] = {"status": "error", "error": "Docker not running"}
        persist(job)
        return step(job, "thor", "error", DOCKER_MSG)
    step(job, "thor", "running", f"0/{n} files scanned", done=0, total=n)
    totals = {"det": 0, "notes": 0, "errors": 0}
    t0 = time.time()
    for i, f in enumerate(sel):
        if cancelled(job):
            break
        if i and not docker_status(5)[0]:
            with LOCK:
                for g in sel[i:]:
                    g["thor"] = {"status": "error", "error": "Docker not running"}
            persist(job)
            return step(job, "thor", "error", f"Docker stopped during the scan after {i}/{n} files. " + DOCKER_MSG)
        with LOCK:
            f["thor"] = {"status": "running", "started": now()}
        persist(job)
        big = f["size"] > CFG["big_file_mb"] * (1 << 20)
        cfgp = thor_job_config(job, big)
        nengines = max(1, len(job.get("thor_engines") or []))
        tmo = CFG["thor_big_timeout_s"] if big else CFG["thor_timeout_s"]
        if not CFG.get("thor_parallel", True):
            tmo = tmo * min(nengines, 4)
        rc, out = run(job, [CFG["thor_python"], "-c", THOR_RUNNER, td, cfgp, f["path"], "1" if CFG.get("thor_parallel", True) else "0"],
                      cwd=td, timeout=tmo)
        res = parse_thor(out)
        detections = res.get("detections") if isinstance(res, dict) else None
        with LOCK:
            if detections is None:
                f["thor"] = {"status": "error", "error": out.strip()[-600:] or f"exit code {rc}"}
                totals["errors"] += 1
            else:
                engines, det, notes = classify_engines(detections)
                ran = sum(1 for e in engines.values() if e["state"] != "noresult")
                f["thor"] = {"status": "detected" if det else "clean", "engines": engines, "det": det, "notes": notes,
                             "ran": ran, "total": len(engines)}
                totals["det"] += det; totals["notes"] += notes
        done = i + 1
        el = time.time() - t0
        eta = (el / done) * (n - done)
        step(job, "thor", summary=f"{done}/{n} files scanned · {totals['det']} detections" +
             (f" · about {int(eta // 60)} min left" if n - done else ""), done=done, total=n,
             log=f"[{now()}] {f['rel']}: " + (f["thor"].get("status")))
    with LOCK:
        flagged = [f for f in sel if f["thor"].get("status") == "detected"]
        errs = [f for f in sel if f["thor"].get("status") == "error"]
    if cancelled(job):
        return step(job, "thor", "skipped", f"Cancelled after {sum(1 for f in sel if f['thor'].get('status') not in ('pending','running'))} files")
    if errs and len(errs) == n:
        hint = errs[0]["thor"]["error"]
        if "docker" in hint.lower():
            hint = "Docker is not reachable. Open Docker Desktop and try again.\n" + hint
        return step(job, "thor", "error", "Thor could not scan (see log)", log=hint)
    summary = f"{n - len(errs)}/{n} files scanned · " + (f"{len(flagged)} file(s) flagged" if flagged else "0 real detections")
    if totals["notes"]:
        summary += f" · {totals['notes']} Defender scan notes (not detections)"
    if errs:
        summary += f" · {len(errs)} failed"
    step(job, "thor", "bad" if flagged else ("warn" if errs else "ok"), summary)


def clam_db_files(d):
    return [f for f in glob.glob(os.path.join(d, "*")) if f.endswith((".cvd", ".cld"))]


def clamscan_path():
    p = os.path.join(CFG["clamav_dir"], "clamscan.exe")
    w = shutil.which("clamscan")
    win_ok = os.path.isfile(p) and clam_db_files(os.path.join(CFG["clamav_dir"], "database"))
    if win_ok:
        return p, True
    if w and clam_db_files(CFG["clamdb_dir"]):
        return w, False
    if os.path.isfile(p):
        return p, True
    return (w, False) if w else (None, False)


def do_clamav(job, sel):
    exe, is_win = clamscan_path()
    if not exe:
        return step(job, "clamav", "error", "ClamAV not found (C:\\Program Files\\ClamAV or clamscan in Ubuntu)")
    step(job, "clamav", "running", f"Scanning {len(sel)} files...")
    lst = os.path.join(job["work"], "clam_list.txt")
    with open(lst, "w", encoding="utf-8") as f:
        f.write("\n".join(x["win"] if is_win else x["path"] for x in sel) + "\n")
    logf = os.path.join(job["work"], "clamav_report.txt")
    lim = "4000M" if job["opts"].get("full_big") or any(x["size"] > (2000 << 20) for x in sel) else "2000M"
    args = [f"--max-filesize={lim}", f"--max-scansize={lim}", "--max-files=100000", "--max-recursion=50",
            "--max-scantime=1800000", "--alert-exceeds-max=yes",
            f"--file-list={to_windows(lst) if is_win else lst}", f"--log={to_windows(logf) if is_win else logf}"]
    if is_win:
        db = os.path.join(CFG["clamav_dir"], "database")
        if os.path.isdir(db):
            args.insert(0, f"--database={to_windows(db)}")
    elif clam_db_files(CFG["clamdb_dir"]):
        args.insert(0, f"--database={CFG['clamdb_dir']}")
    total = len(sel)
    cnt = {"n": 0, "last": 0.0}
    def on_line(line):
        if re.search(r": (OK|.+ FOUND|Empty file|Excluded|Symbolic link)\s*$", line):
            cnt["n"] += 1
            if time.time() - cnt["last"] > 2 or cnt["n"] == total:
                cnt["last"] = time.time()
                step(job, "clamav", summary=f"Scanning: {cnt['n']}/{total} files checked")
    def clam(cmd):
        cnt["n"] = 0
        return run_stream(job, cmd, on_line)
    rc, out = clam([exe] + args)
    if cancelled(job):
        return
    if is_win and not out.strip():
        step(job, "clamav", log=f"(no output, exit code {rc}; retrying in 10 s)")
        time.sleep(10)
        rc, out = clam([exe] + args)
    if cancelled(job):
        return
    if not re.search(r"Infected files:", out) and is_win and shutil.which("clamscan") and clam_db_files(CFG["clamdb_dir"]):
        step(job, "clamav", log=f"Windows ClamAV gave no result (exit code {rc}); using ClamAV in Ubuntu instead.")
        with open(lst, "w", encoding="utf-8") as f:
            f.write("\n".join(x["path"] for x in sel) + "\n")
        args = [a for a in args if not a.startswith(("--file-list=", "--log=", "--database="))] + [
            f"--file-list={lst}", f"--log={logf}", f"--database={CFG['clamdb_dir']}"]
        is_win = False
        rc, out = clam([shutil.which("clamscan")] + args)
    found = [l for l in out.splitlines() if l.rstrip().endswith("FOUND")]
    limits = [l for l in found if "Heuristics.Limits.Exceeded" in l]
    real = [l for l in found if l not in limits]
    m = re.search(r"Infected files:\s*(\d+)", out)
    scanned = re.search(r"Scanned files:\s*(\d+)", out)
    if not m:
        return step(job, "clamav", "error", f"ClamAV did not finish (exit code {rc}, see log)", log=out[-4000:] or "(no output)")
    known = re.search(r"Known viruses:\s*(\d+)", out)
    if (known and int(known.group(1)) == 0) or (scanned and int(scanned.group(1)) == 0 and sel):
        return step(job, "clamav", "error", "ClamAV has no virus signatures or scanned nothing: Setup check > Update ClamAV",
                    log=out[-4000:])
    s = f"{scanned.group(1) if scanned else '?'} files scanned · {len(real)} detections"
    if limits:
        s += f" · {len(limits)} too large to scan fully (limit note, not a virus)"
    def hit(line):
        m_ = re.match(r"^(.*?):\s+(\S+)\s+FOUND\s*$", line.strip())
        return (m_.group(1).strip().lower(), m_.group(2)) if m_ else (None, None)
    with LOCK:
        for x in sel:
            x["clam"] = {"state": "clean", "result": "Undetected"}
        for line in found:
            pth, name = hit(line)
            for x in sel:
                key = (x["win"] if is_win else x["path"]).lower()
                if pth and pth == key:
                    x["clam"] = {"state": "note" if "Limits.Exceeded" in name else "detected", "result": name}
    short = "\n".join(dict.fromkeys([l for l in out.splitlines() if "FOUND" in l or "ERROR" in l][:200] +
                       [l for l in out.splitlines() if ":" in l and not re.search(r": (OK|Empty file|Excluded|Symbolic link)\s*$", l)][-14:]))
    step(job, "clamav", "bad" if real else "ok", s, log=short[-6000:], found=real, limits=limits,
         report=to_windows(logf) if is_win else logf)


def do_defender(job, sel):
    exe = defender_exe() if CFG["defender_glob"] == DEFAULTS["defender_glob"] else first_existing(CFG["defender_glob"])
    if not exe:
        return step(job, "defender", "error", "MpCmdRun.exe not found")
    step(job, "defender", log=f"Using {to_windows(exe)}")
    targets = []
    main = [f for f in sel if f["main"]]
    if main:
        targets.append(main[0]["win"])
    elif job["opts"].get("defender_main", True):
        targets.append(job["win"])
    out_dir = job["steps"]["unpack"]["data"].get("out")
    if out_dir and os.path.isdir(out_dir):
        targets.append(to_windows(out_dir))
    step(job, "defender", "running", f"Scanning {len(targets)} target(s)...")
    threats, logs, failed = 0, [], 0
    for t in targets:
        if cancelled(job):
            return
        with Ticker(job, "defender", f"Scanning {'the original file' if t == job['win'] else 'the unpacked folder'}"):
            rc, out = run_win(job, [exe, "-Scan", "-ScanType", "3", "-File", t, "-DisableRemediation"], timeout=3 * 3600, label="defender")
        if cancelled(job):
            return
        if not out.strip():
            # fallback: Defender's PowerShell commands
            ps = (f"$t0=Get-Date; Start-MpScan -ScanType CustomScan -ScanPath {ps_quote(t)} -ErrorAction Stop; "
                  f"$d=@(Get-MpThreatDetection | Where-Object {{ $_.InitialDetectionTime -ge $t0 }}); "
                  "if($d.Count){ foreach($x in $d){ $n=(Get-MpThreat -ThreatID $x.ThreatID).ThreatName; "
                  "\"Threat : $n\"; foreach($r in $x.Resources){ \"file : $($r -replace '^file:_','')\" } }; \"found $($d.Count) threats\" } "
                  "else { 'Scanning found no threats.' }")
            rc2, out2 = powershell(job, ps, timeout=3 * 3600)
            out = f"(MpCmdRun gave no output, exit code {rc}; used Start-MpScan instead)\n{out2}"
            rc = 0 if "found no threats" in out2.lower() else (2 if "threats" in out2.lower() else rc2 or 1)
        logs.append(f"> {t}  (exit code {rc})\n{out.strip()}")
        m = re.search(r"found (\d+) threats", out, re.I)
        if m:
            threats += int(m.group(1))
        elif rc == 2:
            threats += 1
        elif "found no threats" not in out.lower() and rc != 0:
            failed += 1
    if failed == len(targets):
        return step(job, "defender", "error", "Defender scan failed: right-click the file > Scan with Microsoft Defender instead (details in log)",
                    log="\n\n".join(logs))
    alltext = "\n".join(logs)
    names = re.findall(r"Threat\s*:\s*(.+)", alltext)
    paths = [p_.strip().lower() for p_ in re.findall(r"file\s*:\s*(.+?)(?:->|$)", alltext, re.M)]
    with LOCK:
        for x in sel:
            x["defender"] = {"state": "clean", "result": "Undetected"}
            for i_, p_ in enumerate(paths):
                if p_ == x["win"].lower():
                    x["defender"] = {"state": "detected", "result": names[min(i_, len(names) - 1)].strip() if names else "Threat"}
    step(job, "defender", "bad" if threats else "ok",
         f"{threats} threat(s) found" if threats else f"No threats found ({len(targets)} target(s))", log="\n\n".join(logs),
         threats=[n_.strip() for n_ in names])


# ---------------------------------------------------------------- Thor web UI
THOR_UI_LOCK = threading.Lock()


def ensure_thor_ui(job):
    port = CFG["thor_ui_port"]
    if port_open(port):
        return True, ""
    with THOR_UI_LOCK:
        if port_open(port):
            return True, ""
        app, py = CFG["thor_app_dir"], CFG["thor_ui_python"]
        if not os.path.isfile(os.path.join(app, "index.py")):
            return False, f"Thor web UI not found in {app}"
        if not os.path.exists(py):
            py = "python3"
        log = open(os.path.join(CFG["work_dir"], "thor_ui.log"), "ab")
        subprocess.Popen([py, "index.py", "-p", str(port)], cwd=app, stdout=log, stderr=log, start_new_session=True)
        for _ in range(40):
            time.sleep(0.5)
            if port_open(port):
                return True, ""
        return False, "Thor web UI did not start (see mantis_work/thor_ui.log)"


def thor_ui_link(job, idx):
    f = job["files"][idx]
    ok, err = ensure_thor_ui(job)
    if not ok:
        return {"error": err}
    vault = os.path.join(CFG["thor_app_dir"], "vault")
    os.makedirs(vault, exist_ok=True)
    existing = [v for v in job["vault_copies"] if v.get("md5") == f["md5"] and os.path.exists(v["path"])]
    if not existing:
        dst = os.path.join(vault, datetime.now().strftime("%Y-%m-%d_%H-%M-%S") + "__" + safe_name(os.path.basename(f["path"])))
        shutil.copyfile(f["path"], dst)
        with LOCK:
            job["vault_copies"].append({"path": dst, "md5": f["md5"]})
        persist(job)
    return {"url": f"http://localhost:{CFG['thor_ui_port']}/file-analysis/{f['md5']}"}


def clear_vault_copies():
    n = 0
    with LOCK:
        for job in JOBS.values():
            keep = []
            for v in job.get("vault_copies", []):
                try:
                    os.remove(v["path"]); n += 1
                except FileNotFoundError:
                    pass
                except Exception:
                    keep.append(v)
            job["vault_copies"] = keep
    return n


# ---------------------------------------------------------------- verdict / report
def verdict(job):
    st = job["steps"]
    flagged = [k for k in ("virustotal", "thor", "clamav", "defender") if st[k]["status"] == "bad"]
    for k in ("sentinelone", "intelix"):
        if st[k]["data"].get("result") == "detected":
            flagged.append(k)
    pending_manual = [k for k in ("sentinelone", "intelix") if st[k]["status"] in ("pending", "manual")]
    errors = [k for k, s in st.items() if s["status"] == "error"]
    if flagged:
        return "bad", "Detections found: review before approving"
    if job["status"] == "cancelled":
        return "warn", "Cancelled: results are incomplete"
    if job["status"] in ("interrupted", "error"):
        return "warn", "Stopped before finishing: start a new check"
    if job["status"] == "waiting":
        return "running", "Waiting for you: choose the files to scan"
    if job["status"] != "done":
        return "running", "In progress"
    if st["signature"]["status"] == "bad":
        return "warn", "No detections, but the digital signature is not valid"
    if errors:
        return "warn", "No detections so far, but some checks failed (see below)"
    if pending_manual:
        return "warn", "No detections so far · finish the manual checks"
    return "ok", "Clean: no detections from any check"


def summary_text(job):
    st = job["steps"]
    info = st["info"]["data"]
    lines = [f"File: {job['name']}", f"Size: {info.get('size_h','')}", f"SHA-256: {info.get('sha256','')}",
             f"MD5: {info.get('md5','')}"]
    for k, t in STEP_ORDER[1:]:
        s = st[k]
        if s["status"] == "skipped" and s["summary"] == "Turned off":
            continue
        res = s["summary"] or s["status"]
        if k in ("sentinelone", "intelix"):
            r = s["data"].get("result")
            res = {"clean": "Clean", "detected": "Detected"}.get(r, "Not done yet") + (f" ({s['data'].get('note')})" if s["data"].get("note") else "")
        lines.append(f"{t.replace(' (manual)', '')}: {res}")
    lines.append(f"Verdict: {verdict(job)[1]}")
    lines.append("(Checked with MANTIS)")
    return "\n".join(lines)


LABEL = {"ok": "Clean", "bad": "Detected", "warn": "Check", "error": "Error", "skipped": "Skipped",
         "pending": "Waiting", "running": "Running", "manual": "Manual"}


# ---------------------------------------------------------------- health check
def health():
    checks = []

    def add(name, ok, detail, fix="", optional=False):
        checks.append({"name": name, "ok": ok, "detail": detail, "fix": fix, "optional": optional})

    ps_ok = os.path.exists(CFG["powershell"])
    if ps_ok:
        try:
            r = subprocess.run([CFG["powershell"], "-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"],
                               capture_output=True, text=True, timeout=30)
            ps_ok = r.returncode == 0
        except Exception:
            ps_ok = False
    add("Windows tools from Ubuntu (PowerShell)", ps_ok, "OK" if ps_ok else "Cannot run powershell.exe",
        "WSL interop must be on. Make sure MANTIS is started from Ubuntu (WSL), not a Linux VM.")
    d_ok, d_det = docker_status(0)
    add("Docker (needed by Thor)", d_ok, d_det, "Open Docker Desktop and wait until it says 'Engine running'.")
    t_ok = os.path.isfile(os.path.join(CFG["thor_dir"], "thor.py"))
    add("Thor AV Multiscanner", t_ok, (f"{len(selected_engines())} engine(s) selected · " + ("all at once" if CFG.get("thor_parallel", True) else "one at a time"))
        if t_ok else "thor.py not found", "Set the Thor folder in Settings.")
    ui = os.path.isfile(os.path.join(CFG["thor_app_dir"], "index.py"))
    add("Thor web UI", ui, ("running on port %d" % CFG["thor_ui_port"]) if port_open(CFG["thor_ui_port"]) else
        ("installed (starts automatically when you open a result)" if ui else "not found"), "")
    exe, is_win = clamscan_path()
    dbs = clam_db_files(os.path.join(CFG["clamav_dir"], "database") if is_win else CFG["clamdb_dir"])
    age = ""
    if dbs:
        days = (time.time() - max(os.path.getmtime(x) for x in dbs)) / 86400
        age = f" · signatures {days:.0f} day(s) old" + (" (click Update ClamAV)" if days > 3 else "")
    add("ClamAV", bool(exe and dbs), ((("Windows: " + to_windows(exe)) if is_win else "Ubuntu: " + exe) + age) if exe and dbs else
        ("installed but no virus signatures yet" if exe else "not found"), "Run Install_MANTIS_Tools.bat (in the MANTIS folder)")
    dfn = defender_exe() if CFG["defender_glob"] == DEFAULTS["defender_glob"] else first_existing(CFG["defender_glob"])
    add("Microsoft Defender", bool(dfn), to_windows(dfn) if dfn else "MpCmdRun.exe not found", "")
    s1 = first_existing(CFG["sentinelone_glob"])
    add("SentinelOne agent", bool(s1), "installed (manual right-click scan)" if s1 else "agent not found on this PC", "", optional=True)
    for tool, fix in (("7z", "Run Install_MANTIS_Tools.bat"), ("innoextract", "Run Install_MANTIS_Tools.bat"), ("msiextract", "Run Install_MANTIS_Tools.bat")):
        w = shutil.which(tool)
        add(f"{tool} (unpacking)", bool(w), w or "not installed", fix)
    vt = bool(CFG.get("vt_api_key"))
    add("VirusTotal (automatic)", vt, "API key set: every scanned file is looked up" if vt else "manual: add a free API key in Settings",
        "virustotal.com > sign up (free) > your name > API key", optional=True)
    add("Sophos Intelix (automatic)", intelix_ready(), "API set: every scanned file is looked up" if intelix_ready() else
        "manual: add Intelix Client ID / Secret in Settings", "Free tier via AWS Marketplace (SophosLabs Intelix)", optional=True)
    add("SentinelOne (automatic)", s1_ready(), "console API set: hashes checked against your console" if s1_ready() else
        "manual right-click scan: add console URL + API token in Settings", "Token: S1 console > your user > Actions > API Token Operations", optional=True)
    tp = os.path.join(CFG["thor_dir"], "thor.py")
    if os.path.isfile(tp):
        patched = "new_event_loop" in open(tp, encoding="utf-8", errors="replace").read()
        add("Thor Python fix", patched or sys.version_info < (3, 12), "applied" if patched else "not needed" if sys.version_info < (3, 12) else "missing",
            "Run Install_MANTIS_Tools.bat")
    return checks


TASKS = {}


def run_task(name, cmd, cwd=None, timeout=3600):
    TASKS[name] = {"status": "running", "log": "", "started": now()}

    def w():
        try:
            p = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=timeout)
            out = (p.stdout + p.stderr).decode("utf-8", "replace").replace("\r\n", "\n")
            TASKS[name] = {"status": "ok" if p.returncode == 0 else "error", "log": out[-8000:], "finished": now()}
        except Exception as e:
            TASKS[name] = {"status": "error", "log": str(e), "finished": now()}
    threading.Thread(target=w, daemon=True).start()


# ---------------------------------------------------------------- HTTP
def job_view(job):
    with LOCK:
        j = json.loads(json.dumps({k: v for k, v in job.items() if k not in ("cancel", "vault_copies")}, default=str))
    j["verdict"] = verdict(job)
    sel = [f for f in job["files"] if f.get("selected")]
    j["eta_min"] = round(len(sel) * CFG["thor_seconds_per_file"] / 60)
    j["spf"] = CFG["thor_seconds_per_file"]
    j["big_mb"] = CFG["big_file_mb"]
    return j


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else (json.dumps(body) if ctype == "application/json" else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        ensure_cwd()
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            return self.send(200, PAGE, "text/html")
        if u.path == "/api/jobs":
            with LOCK:
                lst = [{"id": j["id"], "name": j["name"], "created": j["created"], "status": j["status"],
                        "verdict": verdict(j)} for j in JOBS.values()]
            return self.send(200, sorted(lst, key=lambda x: x["id"], reverse=True)[:30])
        if u.path.startswith("/api/job/"):
            job = JOBS.get(u.path.split("/")[3])
            return self.send(200, job_view(job)) if job else self.send(404, {"error": "not found"})
        if u.path == "/api/health":
            return self.send(200, {"checks": health(), "config": {k: CFG[k] for k in ("thor_dir", "thor_app_dir", "work_dir", "report_dir", "thor_seconds_per_file", "s1_url", "intelix_upload_unknown")},
                                   "vt_key_set": bool(CFG.get("vt_api_key")), "intelix_set": intelix_ready(), "s1_set": s1_ready(), "tasks": TASKS})
        if u.path == "/api/engines":
            names = [a["name"] for a in thor_config()]
            imgs = {}
            try:
                out = subprocess.run(["docker", "images", "--format", "{{.Repository}} {{.Size}}"], capture_output=True, text=True, timeout=20).stdout
                imgs = dict(l.split(" ", 1) for l in out.splitlines() if " " in l)
            except Exception:
                pass
            cfgmap = {a["name"]: a for a in thor_config()}
            sel = selected_engines()
            return self.send(200, {"engines": [{"name": n, "on": n in sel, "size": imgs.get(cfgmap[n]["image"], ""),
                                                "installed": cfgmap[n]["image"] in imgs} for n in names],
                                   "parallel": CFG.get("thor_parallel", True), "big_mb": CFG["big_file_mb"]})
        if u.path == "/api/tasks":
            return self.send(200, TASKS)
        if u.path == "/api/docker":
            ok, det = docker_status(8)
            return self.send(200, {"ok": ok, "detail": det})
        if u.path.startswith("/static/"):
            fn = os.path.basename(u.path)
            fp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", fn)
            if os.path.isfile(fp):
                ctype = {".png": "image/png", ".ico": "image/x-icon", ".js": "application/javascript"}.get(os.path.splitext(fn)[1].lower(), "application/octet-stream")
                with open(fp, "rb") as f:
                    return self.send(200, f.read(), ctype)
            return self.send(404, "missing", "text/plain")
        if u.path == "/api/summary":
            job = JOBS.get(q.get("id", [""])[0])
            return self.send(200, {"text": summary_text(job)}) if job else self.send(404, {})
        self.send(404, {"error": "not found"})

    def do_POST(self):
        ensure_cwd()
        u = urlparse(self.path)
        b = self.body()
        try:
            if u.path == "/api/browse":
                # Only one file window at a time (a second click while one is open would stack hidden windows).
                if not BROWSE_LOCK.acquire(blocking=False):
                    return self.send(200, {"busy": True})
                try:
                    script = ("Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.Form -Property @{TopMost=$true};"
                              "$d=New-Object System.Windows.Forms.OpenFileDialog; $d.Title='Choose a file to check';"
                              "$d.InitialDirectory=[Environment]::GetFolderPath('UserProfile')+'\\Downloads';"
                              "if($d.ShowDialog($f) -eq 'OK'){ $d.FileName }")
                    t0 = time.time()
                    r = subprocess.run([CFG["powershell"], "-NoProfile", "-STA", "-Command", script], capture_output=True, timeout=600)
                    out = r.stdout.decode("utf-8", "replace").strip()
                    if not out and (r.returncode != 0 or time.time() - t0 < 3):
                        err = (r.stderr.decode("utf-8", "replace").strip() or "no error text")[-500:]
                        print(f"[browse] rc={r.returncode} after {time.time() - t0:.1f}s: {err}", flush=True)
                        return self.send(200, {"path": "", "diag": f"rc={r.returncode} after {time.time() - t0:.1f}s: {err}"})
                    return self.send(200, {"path": out.splitlines()[-1] if out else ""})
                except subprocess.TimeoutExpired:
                    return self.send(200, {"path": ""})
                finally:
                    BROWSE_LOCK.release()
            if u.path == "/api/start":
                path = to_linux(b.get("path", ""))
                if not path or not os.path.isfile(path):
                    return self.send(400, {"error": "File not found. Paste the full path, e.g. C:\\Users\\you\\Downloads\\setup.exe"})
                job = create_job(path, b.get("opts", {}))
                threading.Thread(target=phase1, args=(job,), daemon=True).start()
                return self.send(200, {"id": job["id"]})
            if u.path == "/api/select":
                job = JOBS[b["id"]]
                idxs = set(b.get("selected", []))
                with LOCK:
                    for i, f in enumerate(job["files"]):
                        f["selected"] = i in idxs
                    big_main = job["files"] and job["files"][0]["size"] > CFG["big_file_mb"] * (1 << 20)
                    if not any(f["selected"] for f in job["files"]) and not big_main:
                        return self.send(400, {"error": "Select at least one file"})
                    job["cancel"] = False
                threading.Thread(target=phase2, args=(job,), daemon=True).start()
                return self.send(200, {"ok": True})
            if u.path == "/api/cancel":
                job = JOBS[b["id"]]
                if job["status"] in ("running", "waiting"):
                    cancel_job(job)
                return self.send(200, {"ok": True})
            if u.path == "/api/manual":
                job = JOBS[b["id"]]
                key = b["key"]
                if key not in ("sentinelone", "intelix", "virustotal"):
                    return self.send(400, {})
                r = b.get("result")
                if key == "virustotal":
                    if r == "reset":
                        step(job, key, "manual", "Open the link to check")
                    else:
                        step(job, key, {"clean": "ok", "detected": "bad", "notfound": "warn"}[r],
                             {"clean": "0 detections (checked manually)", "detected": "Flagged (checked manually)",
                              "notfound": "Not found on VirusTotal (checked manually)"}[r])
                elif r == "reset":
                    step(job, key, "pending", "", result=None, note="")
                else:
                    step(job, key, {"clean": "ok", "detected": "bad"}.get(r, "manual"),
                         {"clean": "Clean", "detected": "Detected"}.get(r, ""), result=r, note=b.get("note", ""))
                return self.send(200, {"ok": True})
            if u.path == "/api/open":
                job = JOBS[b["id"]]
                what = b.get("what")
                if what == "file":
                    subprocess.Popen([CFG["explorer"], f"/select,{job['win']}"])
                elif what == "folder":
                    d = job["steps"]["unpack"]["data"].get("out_win") or os.path.dirname(job["win"])
                    subprocess.Popen([CFG["explorer"], d])
                elif what == "reports":
                    os.makedirs(CFG["report_dir"], exist_ok=True)
                    subprocess.Popen([CFG["explorer"], to_windows(CFG["report_dir"])])
                elif what == "fileidx":
                    subprocess.Popen([CFG["explorer"], f"/select,{job['files'][int(b['idx'])]['win']}"])
                return self.send(200, {"ok": True})
            if u.path == "/api/thorui":
                job = JOBS[b["id"]]
                return self.send(200, thor_ui_link(job, int(b["idx"])))
            if u.path == "/api/export":
                job = JOBS[b["id"]]
                kind = "pdf" if b.get("kind") == "pdf" else "png"
                data = b.get("data", "")
                raw = __import__("base64").b64decode(data.split(",", 1)[1] if "," in data else data)
                os.makedirs(CFG["report_dir"], exist_ok=True)
                fn = f"MANTIS_{safe_name(os.path.splitext(job['name'])[0])}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{kind}"
                path = os.path.join(CFG["report_dir"], fn)
                with open(path, "wb") as f_:
                    f_.write(raw)
                return self.send(200, {"path": to_windows(path), "name": fn})
            if u.path == "/api/testkeys":
                res = {}
                if CFG.get("vt_api_key"):
                    try:
                        vt_lookup("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"); res["vt"] = "OK"
                    except Exception as e:
                        res["vt"] = f"Failed: {e}"
                if intelix_ready():
                    try:
                        intelix_token(force=True); res["intelix"] = "OK"
                    except Exception as e:
                        res["intelix"] = f"Failed: {e}"
                if s1_ready():
                    try:
                        http_json(CFG["s1_url"].rstrip("/") + "/web/api/v2.1/system/status", {"Authorization": f"ApiToken {CFG['s1_token']}"}); res["s1"] = "OK"
                    except Exception as e:
                        res["s1"] = f"Failed: {e}"
                return self.send(200, res)
            if u.path == "/api/settings":
                upd = {}
                for k in ("vt_api_key", "thor_dir", "thor_app_dir", "thor_seconds_per_file", "intelix_client_id",
                          "intelix_client_secret", "s1_url", "s1_token"):
                    if k in b and b[k] not in ("", None):
                        v = str(b[k]).strip()
                        upd[k] = int(v) if k == "thor_seconds_per_file" else os.path.expanduser(v) if k in ("thor_dir", "thor_app_dir") else v
                if "intelix_upload_unknown" in b:
                    upd["intelix_upload_unknown"] = bool(b["intelix_upload_unknown"])
                for k in b.get("clear", []):
                    if k in ("vt_api_key", "intelix", "s1"):
                        if k == "intelix":
                            upd.update(intelix_client_id="", intelix_client_secret="")
                        elif k == "s1":
                            upd.update(s1_url="", s1_token="")
                        else:
                            upd["vt_api_key"] = ""
                if b.get("clear_vt"):
                    upd["vt_api_key"] = ""
                save_config(upd)
                return self.send(200, {"ok": True})
            if u.path == "/api/update":
                what = b.get("what")
                if what == "thor":
                    imgs = [a["image"] for a in thor_config() if a["name"] in selected_engines()]
                    script = ("set -u; for img in " + " ".join(imgs) + "; do echo \"== $img\"; n=mantis_upd_$$; "
                              "timeout 1800 docker run --name $n $img update 2>&1 | tail -3 && docker commit $n $img >/dev/null && echo saved; "
                              "docker rm -f $n >/dev/null 2>&1; done")
                    run_task("Update Thor engines", ["bash", "-c", script], timeout=7200)
                elif what == "cleanup":
                    imgs = [a["image"] for a in thor_config()]
                    script = ("n=0; for img in " + " ".join(imgs) + "; do ids=$(docker ps -a -q --filter status=exited --filter ancestor=$img); "
                              "[ -n \"$ids\" ] && n=$((n+$(echo \"$ids\" | wc -l))) && docker rm $ids >/dev/null; done; "
                              "echo \"Removed $n stopped engine container(s)\"; docker system df")
                    run_task("Clean up engine containers", ["bash", "-c", script], timeout=600)
                elif what == "clamav":
                    exe, is_win = clamscan_path()
                    fc = os.path.join(CFG["clamav_dir"], "freshclam.exe")
                    if is_win and os.path.exists(fc):
                        run_task("Update ClamAV", [fc], timeout=3600)
                    else:
                        os.makedirs(CFG["clamdb_dir"], exist_ok=True)
                        conf = os.path.join(CONFIG_DIR, "freshclam.conf")
                        if not os.path.exists(conf):
                            import getpass
                            with open(conf, "w") as f_:
                                f_.write(f"DatabaseDirectory {CFG['clamdb_dir']}\nDatabaseOwner {getpass.getuser()}\nDatabaseMirror database.clamav.net\n")
                        run_task("Update ClamAV", ["freshclam", f"--datadir={CFG['clamdb_dir']}", "--foreground",
                                                   f"--config-file={os.path.join(CONFIG_DIR, 'freshclam.conf')}"], timeout=3600)
                elif what == "defender":
                    dfn = defender_exe()
                    run_task("Update Defender", [dfn, "-SignatureUpdate"], timeout=3600)
                return self.send(200, {"ok": True})
            if u.path == "/api/engines":
                upd = {}
                if "engines" in b:
                    upd["thor_engines"] = [str(x) for x in b["engines"]]
                if "parallel" in b:
                    upd["thor_parallel"] = bool(b["parallel"])
                save_config(upd)
                return self.send(200, {"ok": True, "engines": selected_engines()})
            if u.path == "/api/rerun":
                job = JOBS[b["id"]]
                if job["status"] in ("running", "waiting"):
                    return self.send(400, {"error": "This check is still running"})
                sel = [f for f in job["files"] if f.get("selected") and os.path.exists(f["path"])]
                if not sel and not os.path.exists(job["path"]):
                    return self.send(400, {"error": "The files are gone (unpacked folder deleted?): start a new check"})
                for k in ("clamav", "defender"):
                    job["steps"][k].update(status="pending", summary="", log=[])
                with LOCK:
                    job["status"] = "running"; job["cancel"] = False
                def rr():
                    try:
                        win_scans(job, sel)
                    except Exception:
                        step(job, "defender", "error", "Unexpected error (see log)", log=traceback.format_exc())
                    with LOCK:
                        job["status"] = "done"; job["finished"] = now()
                    persist(job)
                threading.Thread(target=rr, daemon=True).start()
                return self.send(200, {"ok": True})
            if u.path == "/api/rerunthor":
                job = JOBS[b["id"]]
                if job["status"] in ("running", "waiting"):
                    return self.send(400, {"error": "This check is still running"})
                if not docker_status(0)[0]:
                    return self.send(400, {"error": "Docker is still not running. Open Docker Desktop and wait for 'Engine running'."})
                sel = [f for f in job["files"] if f.get("selected") and os.path.exists(f["path"])]
                if not sel:
                    return self.send(400, {"error": "The files are gone (unpacked folder deleted?): start a new check"})
                with LOCK:
                    job["steps"]["thor"].update(status="pending", summary="", log=[])
                    for f in sel:
                        f["thor"] = {"status": "pending"}
                    job["status"] = "running"; job["cancel"] = False
                def rt():
                    try:
                        do_thor(job, sel)
                    except Exception:
                        step(job, "thor", "error", "Unexpected error (see log)", log=traceback.format_exc())
                    with LOCK:
                        job["status"] = "done"; job["finished"] = now()
                    persist(job)
                threading.Thread(target=rt, daemon=True).start()
                return self.send(200, {"ok": True})
            if u.path == "/api/clearvault":
                return self.send(200, {"removed": clear_vault_copies()})
            self.send(404, {"error": "not found"})
        except KeyError:
            self.send(404, {"error": "Unknown job (restart?)"})
        except Exception as e:
            traceback.print_exc()
            self.send(500, {"error": str(e)})


PAGE = r"""<!DOCTYPE html><html data-theme="dark"><head><meta charset="utf-8"><title>MANTIS</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/png" href="/static/favicon.png">
<script>try{const t=localStorage.getItem('mantis-theme')||(matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');document.documentElement.dataset.theme=t}catch(e){}</script>
<style>
:root,[data-theme=light]{--bg:#f4f5f8;--card:#fff;--bd:#e1e4ea;--tx:#1d2030;--mut:#6b7185;--ok:#1b8a5a;--okbg:#e7f5ee;--bad:#d12c22;--badbg:#fdecea;--warn:#a86400;--warnbg:#fff3df;--acc:#3a5ccc;--chip:#eceff5;--hover:#f1f3f7;--btn:#fff;--pri:#1d2030;--pritx:#fff;--sh:0 1px 2px rgba(0,0,0,.04)}
[data-theme=dark]{--bg:#13151f;--card:#1e2131;--bd:#30354b;--tx:#e6e8f0;--mut:#9aa1b8;--ok:#4cc08f;--okbg:#18362c;--bad:#ff6b60;--badbg:#3c1f24;--warn:#e3aa4c;--warnbg:#3a2f1a;--acc:#8ea6ff;--chip:#2a2f45;--hover:#262a3d;--btn:#262a3c;--pri:#e6e8f0;--pritx:#13151f;--sh:none}
*{box-sizing:border-box}body{margin:0;font-family:"Segoe UI",Roboto,Arial,sans-serif;color:var(--tx);background:var(--bg);font-size:14px}
a{color:var(--acc)}
header{background:var(--card);border-bottom:1px solid var(--bd);padding:10px 24px;display:flex;align-items:center;gap:14px;position:sticky;top:0;z-index:5}
.brand{font-weight:800;letter-spacing:3px;font-size:18px;display:inline-flex;align-items:center}.logo{height:24px;width:auto;margin-right:10px}
[data-theme=dark] .lg-l,[data-theme=light] .lg-d{display:none}
.dpill{font-size:12px;padding:3px 10px;border-radius:12px;cursor:pointer;white-space:nowrap}.dpill.ok{background:var(--okbg);color:var(--ok)}.dpill.bad{background:var(--badbg);color:var(--bad)}
.dwarn{background:var(--warnbg);color:var(--warn);border:1px solid var(--warn);border-radius:8px;padding:10px 14px;margin-bottom:14px}.brand small{font-weight:400;letter-spacing:0;color:var(--mut);font-size:12px;margin-left:10px}
.sp{flex:1}
main{max-width:1220px;margin:18px auto;padding:0 18px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:6px;padding:16px 18px;margin-bottom:14px;box-shadow:var(--sh)}
.card h2{font-size:15px;margin:0 0 12px;font-weight:600}
input[type=text],input[type=password],input[type=number],select{width:100%;padding:8px 10px;border:1px solid var(--bd);border-radius:5px;font-size:14px;font-family:inherit;background:var(--bg);color:var(--tx)}
button{font-family:inherit;font-size:13px;padding:7px 14px;border-radius:5px;border:1px solid var(--bd);background:var(--btn);color:var(--tx);cursor:pointer}
button:hover{background:var(--hover)}button.primary{background:var(--pri);color:var(--pritx);border-color:var(--pri);font-weight:600}button.primary:hover{opacity:.9}
button:disabled{opacity:.45;cursor:default}button.sm{padding:4px 10px;font-size:12px}button.link{border:none;background:none;color:var(--acc);padding:0;font-size:inherit}
.row{display:flex;gap:8px;align-items:center}.wrap{flex-wrap:wrap}.muted{color:var(--mut)}.small{font-size:12px}.mono{font-family:Consolas,"Roboto Mono",monospace;font-size:12.5px;word-break:break-all}
.hidden{display:none!important}.err{color:var(--bad);margin-top:8px}
.opts label{margin-right:18px;white-space:nowrap}
.p{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;border:1px solid var(--bd);color:var(--mut)}
.p.ok{color:var(--ok);border-color:var(--ok);background:var(--okbg)}.p.bad{color:var(--bad);border-color:var(--bad);background:var(--badbg)}
.p.warn,.p.manual{color:var(--warn);border-color:var(--warn);background:var(--warnbg)}.p.error{color:var(--bad);border-color:var(--bad)}
table{border-collapse:collapse;width:100%}td,th{padding:9px 10px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}th{font-weight:600;font-size:12px;color:var(--mut)}
details summary{cursor:pointer;color:var(--mut);font-size:12px}pre{white-space:pre-wrap;word-break:break-all;background:var(--bg);border:1px solid var(--bd);padding:8px;font-size:12px;max-height:320px;overflow:auto;margin:6px 0 0;color:var(--tx)}
.spin{display:inline-block;width:11px;height:11px;border:2px solid var(--mut);border-top-color:transparent;border-radius:50%;animation:s 1s linear infinite;vertical-align:-1px}@keyframes s{to{transform:rotate(360deg)}}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px}.dot.g{background:var(--ok)}.dot.r{background:var(--bad)}.dot.o{background:var(--mut)}
/* VT-style result header */
.vt{background:var(--card);border:1px solid var(--bd);border-radius:6px;box-shadow:var(--sh);margin-bottom:6px}
.vt .ban{display:flex;align-items:center;gap:10px;padding:12px 18px;border-bottom:1px solid var(--bd);font-weight:600}
.vt .ban.ok{color:var(--ok)}.vt .ban.bad{color:var(--bad)}.vt .ban.warn{color:var(--warn)}.vt .ban.run{color:var(--mut)}
.vt .ban .sub{font-weight:400;color:var(--mut);font-size:12.5px;margin-left:6px}
.vt .body{display:flex;gap:18px;padding:16px 18px;align-items:center}
.vt .left{flex:1;min-width:0}.vt .hash{font-family:Consolas,monospace;font-size:13.5px;word-break:break-all}.vt .fname{margin:6px 0 10px;font-size:14px;word-break:break-all}
.chips span{display:inline-block;background:var(--chip);border-radius:12px;padding:3px 10px;font-size:12px;margin:0 6px 4px 0}
.chips span.bad{background:var(--badbg);color:var(--bad)}.chips span.ok{background:var(--okbg);color:var(--ok)}.chips span.warn{background:var(--warnbg);color:var(--warn)}
.vt .meta{display:flex;gap:0;align-items:center}.vt .meta>div{padding:0 22px;border-left:1px solid var(--bd)}.vt .meta .k{color:var(--mut);font-size:12.5px}.vt .meta .v{font-weight:600;margin-top:3px;white-space:nowrap}
.badge{width:56px;height:56px;border-radius:50%;background:var(--pri);color:var(--pritx);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:13px;letter-spacing:.5px}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--bd);margin:14px 0 0}
.tabs button{border:none;background:none;border-bottom:2px solid transparent;border-radius:0;padding:12px 18px;font-weight:600;font-size:13px;letter-spacing:.6px;color:var(--mut)}
.tabs button.on{color:var(--acc);border-bottom-color:var(--acc);border:1px solid var(--bd);border-bottom:2px solid var(--acc);border-radius:5px 5px 0 0;background:var(--card)}
.pane{background:var(--card);border:1px solid var(--bd);border-top:none;border-radius:0 0 6px 6px;padding:0 0 6px;box-shadow:var(--sh)}
.pane h3{font-size:14px;margin:0;padding:14px 18px;border-bottom:1px solid var(--bd);display:flex;align-items:center;gap:10px}
.grid{display:grid;grid-template-columns:1fr 1fr}
.eng{display:grid;grid-template-columns:42% 58%;border-bottom:1px solid var(--bd);padding:11px 18px;align-items:start}
.eng:nth-child(odd){border-right:1px solid var(--bd)}
.eng .n{font-weight:500}.eng .r{display:flex;gap:8px;align-items:flex-start}.eng .r .t{word-break:break-word}
.eng.det .r{color:var(--bad);font-weight:600}.eng.cl .r{color:var(--tx)}.eng .hint{color:var(--mut);font-size:11.5px;font-weight:400;margin-top:2px}
.tbar{display:flex;flex-wrap:wrap;gap:10px 28px;align-items:center;padding:12px 18px;border:1px solid var(--bd);border-radius:7px;background:var(--bg);margin:0 0 14px}
.tbar .tb{display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.tbar .tl{font-weight:600;font-size:12px;color:var(--mut);text-transform:none}
.tbar .tlab{color:var(--bad);font-weight:600}
.tbar .tcat{display:inline-block;background:var(--chip);border-radius:12px;padding:2px 11px;font-size:12px;margin:0 2px 0 0}
.vtdet{width:100%;border-collapse:collapse;margin-top:4px}
.vtdet td{padding:6px 10px;border-bottom:1px solid var(--bd);vertical-align:top}
.vtdet td.en{font-weight:500;width:40%}.vtdet td.rs{color:var(--bad);word-break:break-word}
.ic{flex:none;width:18px;height:18px;margin-top:1px}
.kv td:first-child{width:220px;color:var(--mut)}.kv td{border-bottom:1px solid var(--bd)}
.sec{padding:4px 18px 10px}.sec h4{margin:14px 0 6px;font-size:13px}
.menu{position:relative;display:inline-block}.menu .dd{position:absolute;right:0;top:32px;background:var(--card);border:1px solid var(--bd);border-radius:5px;min-width:190px;z-index:9;box-shadow:0 6px 18px rgba(0,0,0,.25)}
.menu .dd button{display:block;width:100%;text-align:left;border:none;border-radius:0;padding:9px 14px}
.files-sel{max-height:460px;overflow:auto;border:1px solid var(--bd);border-radius:5px}
.steps td:first-child{width:210px;font-weight:600}.steps td:nth-child(2){width:100px}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--pri);color:var(--pritx);padding:9px 16px;border-radius:5px;font-size:13px;z-index:20}
#exportView{position:fixed;left:-20000px;top:0;width:1150px;background:var(--bg);padding:20px}
#exportView .tabs{display:none}
.xh{font-weight:700;font-size:15px;margin:18px 0 8px}
</style></head><body>
<header><span class="brand"><img class="logo lg-d" src="/static/logo-white.png" alt=""><img class="logo lg-l" src="/static/logo-dark.png" alt="">MANTIS<small>Multi-engine file checks</small></span><span id="dockerpill" class="dpill hidden" onclick="toggle('setup');loadHealth()"></span><span class="sp"></span>
<span class="small muted" style="margin-right:4px">v1.2.2</span><button class="sm" id="themebtn" onclick="toggleTheme()"></button>
<button class="sm" onclick="toggle('setup')">Setup check</button><button class="sm" onclick="toggle('settings')">Settings</button><button class="sm" onclick="showHome()">New scan</button></header>
<main>
<div id="dockwarn" class="dwarn hidden"><b>Docker is not running.</b> Thor's engines (AVG, McAfee, Sophos and more) can't scan until it is. Open Docker Desktop and wait for <b>Engine running</b>. This message goes away by itself.</div>
<div id="setup" class="card hidden"><h2>Setup check</h2><div id="healthbox" class="muted">Checking...</div>
<div class="row wrap" style="margin-top:10px"><button class="sm" onclick="upd('thor')">Update Thor engines</button><button class="sm" onclick="upd('cleanup')">Clean up leftover containers</button><button class="sm" onclick="upd('clamav')">Update ClamAV</button><button class="sm" onclick="upd('defender')">Update Defender</button><button class="sm" onclick="clearVault()">Remove MANTIS copies from Thor vault</button><button class="sm" onclick="loadHealth()">Re-check</button></div>
<div id="tasks" class="small" style="margin-top:8px"></div></div>
<div id="settings" class="card hidden"><h2>Settings</h2>
<div class="small muted">VirusTotal API key (free account, optional; lets MANTIS look the hash up for you)</div>
<div class="row"><input type="password" id="vtkey" placeholder="leave blank to keep current"><button onclick="saveSettings()">Save</button><button onclick="saveSettings(true)">Remove key</button></div>
<div class="small muted" style="margin-top:14px">Sophos Intelix API (free tier via AWS Marketplace: Client ID and Client Secret)</div>
<div class="row"><input type="text" id="ixid" placeholder="Client ID (blank = keep)"><input type="password" id="ixsec" placeholder="Client Secret (blank = keep)"><button onclick="saveSettings('ix')">Save</button><button onclick="clearKey('intelix')">Remove</button></div>
<label class="small"><input type="checkbox" id="ixup" onchange="saveSettings('ixup')"> Upload files Sophos doesn't know yet (10 MB max) for static analysis, same as uploading on the Intelix website</label>
<div class="small muted" style="margin-top:14px">SentinelOne console API (console address + API token; ask the S1 admin if you don't have console access)</div>
<div class="row"><input type="text" id="s1url" placeholder="https://xxxx.sentinelone.net"><input type="password" id="s1tok" placeholder="API token (blank = keep)"><button onclick="saveSettings('s1')">Save</button><button onclick="clearKey('s1')">Remove</button></div>
<div class="row" style="margin-top:10px"><button class="sm" onclick="testKeys()">Test saved keys</button><span class="small" id="keytest"></span></div>
<div class="small muted" style="margin-top:14px">Thor folder</div><input type="text" id="thordir">
<div class="small muted" style="margin-top:10px">Seconds per file for Thor (used for time estimates)</div><input type="number" id="spf" style="width:120px">
<div class="small muted" id="vtstate" style="margin-top:8px"></div></div>

<div id="home">
<div class="card"><h2>Choose the file</h2>
<div class="row"><input type="text" id="path" placeholder="C:\Users\you\Downloads\setup.exe  (paste a path, or click Browse)"><button id="browsebtn" onclick="browse()">Browse...</button></div><div id="browsemsg" class="small muted"></div>
<div class="opts small" style="margin-top:12px">
<label><input type="checkbox" id="o_unpack" checked> Unpack installer</label>
<label><input type="checkbox" id="o_thor" checked> Thor</label>
<label><input type="checkbox" id="o_clamav" checked> ClamAV</label>
<label><input type="checkbox" id="o_defender" checked> Defender</label>
<label title="Files over 650 MB are skipped by default. Tick this to scan them fully (much slower)."><input type="checkbox" id="o_bigfull"> Full scan of big files (over 650 MB, slower)</label></div>
<div class="small" style="margin-top:10px"><span id="engsum" class="muted">Thor engines: loading...</span> <button class="link" onclick="toggleEng()">Change</button></div>
<div id="engbox" class="hidden" style="margin-top:8px;border:1px solid var(--bd);border-radius:5px;padding:12px">
<div class="row wrap small" style="margin-bottom:8px"><b>Presets:</b><button class="sm" onclick="preset('quick')">Quick (4 engines)</button><button class="sm" onclick="preset('std')">Standard (8 that work without a license)</button><button class="sm" onclick="preset('all')">All</button></div>
<div id="englist" class="small" style="display:grid;grid-template-columns:1fr 1fr;gap:4px 18px"></div>
<div class="small" style="margin-top:10px"><b>How to run them:</b>
<label style="margin-left:10px"><input type="radio" name="par" id="par1" onchange="saveEng()"> All at once (faster, heavier on the PC)</label>
<label style="margin-left:10px"><input type="radio" name="par" id="par0" onchange="saveEng()"> One at a time (lighter, slower)</label></div>
<div class="small muted" style="margin-top:8px">Only the ticked engines start a container, and only while a file is being scanned. Nothing keeps running in between. Avira, Dr. Web and ZONER need paid license files, so they never give a result here.</div></div>
<div class="row" style="margin-top:14px"><button class="primary" id="startbtn" onclick="start()">Start check</button><span id="starterr" class="err"></span></div>
<div class="small muted" style="margin-top:10px">MANTIS checks the hash, signature and VirusTotal, unpacks the installer, then lets you pick which files to scan. SentinelOne and Sophos Intelix are guided manual steps.</div></div>
<div class="card"><h2>Recent checks</h2><div id="hist" class="muted small">None yet</div></div>
</div>

<div id="jobview" class="hidden">
<div id="vthead"></div>
<div class="card hidden" id="selcard" style="margin-top:12px"><h2>Choose files to scan</h2>
<div class="small muted" id="selinfo"></div>
<div class="row wrap" style="margin:8px 0"><button class="sm" onclick="selAll(true)">Select all</button><button class="sm" onclick="selAll(false)">Select none</button><button class="sm" onclick="selExt()">Only .exe / .msi</button><span class="small" id="selcount"></span></div>
<div class="files-sel"><table><thead><tr><th></th><th>File</th><th>Type</th><th>Size</th><th>Note</th></tr></thead><tbody id="seltable"></tbody></table></div>
<div class="row" style="margin-top:12px"><button class="primary" onclick="startScans()">Start scans</button><span id="selerr" class="err"></span></div></div>
<div class="tabs" id="tabs">
<button data-t="detection" onclick="setTab('detection')">DETECTION</button><button data-t="details" onclick="setTab('details')">DETAILS</button>
<button data-t="files" onclick="setTab('files')">FILES</button><button data-t="activity" onclick="setTab('activity')">ACTIVITY</button></div>
<div class="pane" id="pane"></div>
</div>
</main>
<div id="exportView"></div>
<script src="/static/html2canvas.min.js"></script><script src="/static/jspdf.umd.min.js"></script>
<script>
let JOB=null,timer=null,selState=[],last=null,lastStr='',TAB='detection',SCOPE='all',NOTES={sentinelone:'',intelix:''};
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const hs=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':n<1073741824?(n/1048576).toFixed(2)+' MB':(n/1073741824).toFixed(2)+' GB';
const LABEL={ok:'Clean',bad:'Detected',warn:'Check',error:'Error',skipped:'Skipped',pending:'Waiting',running:'Running',manual:'Manual'};
const THOR_ENGINES=["AVG AntiVirus","Avira","ClamAV","Comodo Internet Security","Dr. Web","eScan Antivirus","F-PROT Antivirus","McAfee","Sophos","Windows Defender","ZONER AntiVirus"];
const IC={
ok:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="var(--ok)" stroke-width="2"><circle cx="12" cy="12" r="9.5"/><path d="M7.5 12.3l3 3 6-6.3"/></svg>',
bad:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="var(--bad)" stroke-width="2"><circle cx="12" cy="12" r="9.5"/><path d="M12 7v6.5M12 16.6v.4"/></svg>',
none:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="var(--mut)" stroke-width="2"><circle cx="12" cy="12" r="9.5"/><path d="M8 12h8"/></svg>',
wait:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="var(--mut)" stroke-width="2"><circle cx="12" cy="12" r="9.5"/><path d="M12 7v5l3 2"/></svg>',
warn:'<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="var(--warn)" stroke-width="2"><path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4M12 17v.4"/></svg>'};
async function api(p,b){const r=await fetch(p,b===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j}
function toast(t){const d=document.createElement('div');d.className='toast';d.textContent=t;document.body.appendChild(d);setTimeout(()=>d.remove(),3500)}
/* theme */
function setThemeBtn(){$('themebtn').textContent=document.documentElement.dataset.theme==='dark'?'\u2600 Light mode':'\u263E Dark mode'}
function toggleTheme(){const t=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=t;try{localStorage.setItem('mantis-theme',t)}catch(e){}setThemeBtn()}
setThemeBtn();
/* setup / settings */
function toggle(id){$(id).classList.toggle('hidden');if(id==='setup'&&!$(id).classList.contains('hidden'))loadHealth();if(id==='settings')loadSettings()}
async function loadHealth(){$('healthbox').innerHTML='<span class="spin"></span> Checking...';const h=await api('/api/health');
$('healthbox').innerHTML='<table>'+h.checks.map(c=>`<tr><td style="width:280px"><span class="dot ${c.ok?'g':c.optional?'o':'r'}"></span>${esc(c.name)}</td><td>${esc(c.detail)}${!c.ok&&c.fix?'<div class="small muted">'+esc(c.fix)+'</div>':''}</td></tr>`).join('')+'</table>';showTasks(h.tasks)}
function showTasks(t){$('tasks').innerHTML=Object.entries(t||{}).map(([k,v])=>`<details><summary>${esc(k)}: ${v.status==='running'?'<span class="spin"></span> running':esc(v.status)}</summary><pre>${esc(v.log||'')}</pre></details>`).join('')}
async function upd(w){await api('/api/update',{what:w});pollTasks()}
async function pollTasks(){const t=await api('/api/tasks');showTasks(t);if(Object.values(t).some(v=>v.status==='running'))setTimeout(pollTasks,3000)}
async function clearVault(){const r=await api('/api/clearvault',{});toast('Removed '+r.removed+' file(s) from the Thor vault')}
async function loadSettings(){const h=await api('/api/health');$('thordir').value=h.config.thor_dir;$('spf').value=h.config.thor_seconds_per_file;$('s1url').value=h.config.s1_url||'';$('ixup').checked=!!h.config.intelix_upload_unknown;
 $('vtstate').textContent=`Saved: VirusTotal ${h.vt_key_set?'yes':'no'} · Sophos Intelix ${h.intelix_set?'yes':'no'} · SentinelOne ${h.s1_set?'yes':'no'}. Keys are stored only on this PC (in Ubuntu, ~/.mantis/config.json).`}
async function saveSettings(what){const b={thor_dir:$('thordir').value,thor_seconds_per_file:$('spf').value};
 if(what===true)b.clear=['vt_api_key'];else{b.vt_api_key=$('vtkey').value;b.intelix_client_id=$('ixid').value;b.intelix_client_secret=$('ixsec').value;b.s1_url=$('s1url').value;b.s1_token=$('s1tok').value;b.intelix_upload_unknown=$('ixup').checked}
 await api('/api/settings',b);['vtkey','ixid','ixsec','s1tok'].forEach(i=>$(i).value='');loadSettings();toast('Settings saved')}
async function clearKey(k){await api('/api/settings',{clear:[k]});loadSettings();toast('Removed')}
async function testKeys(){$('keytest').textContent='Testing...';const r=await api('/api/testkeys',{});$('keytest').textContent=Object.keys(r).length?Object.entries(r).map(([k,v])=>({vt:'VirusTotal',intelix:'Intelix',s1:'SentinelOne'}[k])+': '+v).join(' · '):'No keys saved'}
/* home */
async function browse(){const b=$('browsebtn'),m=$('browsemsg');if(b.disabled)return;b.disabled=true;b.textContent='Window open...';m.textContent='A file window opened. If you can\'t see it, it may be behind the browser: check the taskbar.';
 try{const r=await api('/api/browse',{});if(r.busy){m.textContent='A file window is already open (it may be behind the browser): check the taskbar.';return}if(r.diag){m.textContent='Browse failed: '+r.diag;return}if(r.path)$('path').value=r.path;m.textContent=''}catch(e){m.textContent=e.message}finally{b.disabled=false;b.textContent='Browse...'}}
async function start(){$('starterr').textContent='';$('startbtn').disabled=true;
try{const o={unpack:$('o_unpack').checked,thor:$('o_thor').checked,clamav:$('o_clamav').checked,defender:$('o_defender').checked,full_big:$('o_bigfull').checked};
const r=await api('/api/start',{path:$('path').value,opts:o});openJob(r.id)}catch(e){$('starterr').textContent=e.message}finally{$('startbtn').disabled=false}}
async function loadHist(){const l=await api('/api/jobs');$('hist').innerHTML=l.length?'<table>'+l.map(j=>`<tr><td><button class="link" onclick="openJob('${j.id}')">${esc(j.name)}</button></td><td class="small muted">${esc(j.created)}</td><td><span class="p ${j.verdict[0]==='running'?'':j.verdict[0]}">${j.verdict[0]==='running'?esc(j.status):LABEL[j.verdict[0]]||''}</span></td><td class="small">${esc(j.verdict[1])}</td></tr>`).join('')+'</table>':'None yet'}
function showHome(){JOB=null;clearInterval(timer);$('home').classList.remove('hidden');$('jobview').classList.add('hidden');history.replaceState(null,'','/');loadHist()}
function openJob(id){JOB=id;selState=[];lastStr='';TAB='detection';SCOPE='all';$('home').classList.add('hidden');$('jobview').classList.remove('hidden');if(location.hash!=='#'+id)history.replaceState(null,'','#'+id);clearInterval(timer);refresh(true);timer=setInterval(refresh,2000)}
async function refresh(force){if(!JOB)return;let j;try{j=await api('/api/job/'+JOB)}catch(e){return}last=j;const str=JSON.stringify(j);if(str!==lastStr||force===true){lastStr=str;render(j)}}

/* ---------- model: engine rows for a scope ---------- */
function selFiles(j){return j.files.filter(f=>f.selected)}
function scopeFiles(j){if(SCOPE==='all')return selFiles(j);const f=j.files[+SCOPE];return f?[f]:selFiles(j)}
function thorNames(j){const s=new Set();j.files.forEach(f=>Object.keys((f.thor||{}).engines||{}).forEach(n=>s.add(n)));return s.size?[...s]:(j.thor_engines&&j.thor_engines.length?j.thor_engines:THOR_ENGINES)}
/* engine picker */
let ENG=null;
async function loadEng(){ENG=await api('/api/engines');const on=ENG.engines.filter(e=>e.on);
 $('engsum').textContent=`Thor engines: ${on.length} of ${ENG.engines.length} selected · ${ENG.parallel?'all at once':'one at a time'}`;
 $('englist').innerHTML=ENG.engines.map((e,i)=>`<label><input type="checkbox" ${e.on?'checked':''} onchange="ENG.engines[${i}].on=this.checked;saveEng()"> ${esc(e.name)} <span class="muted">${e.installed?esc(e.size):'(not downloaded)'}</span></label>`).join('');
 $('par1').checked=ENG.parallel;$('par0').checked=!ENG.parallel}
function toggleEng(){$('engbox').classList.toggle('hidden')}
async function saveEng(){if(!ENG)return;await api('/api/engines',{engines:ENG.engines.filter(e=>e.on).map(e=>e.name),parallel:$('par1').checked});loadEng()}
function preset(p){const quick=['ClamAV','Sophos','McAfee','Windows Defender'];const lic=['Avira','Dr. Web','ZONER AntiVirus'];ENG.engines.forEach(e=>e.on=p==='all'?true:p==='std'?!lic.includes(e.name):quick.includes(e.name));saveEng()}
function engRows(j){
 const files=scopeFiles(j),multi=SCOPE==='all'&&files.length>1,st=j.steps,rows=[];
 const nm=f=>multi?` (${f.rel.replace('  (original file)','')})`:'';
 const thorStep=st.thor.status;
 thorNames(j).forEach(n=>{
  const label=n==='ClamAV'?'ClamAV (Thor)':n==='Windows Defender'?'Windows Defender (Thor)':n;
  if(thorStep==='skipped'&&st.thor.summary==='Turned off'){return}
  let det=[],clean=0,notes=[],nores=0,running=false,pend=0;
  files.forEach(f=>{const t=f.thor||{};if(t.status==='running'){running=true;return}if(!t.engines){pend++;return}
   const e=t.engines[n];if(!e){nores++;return}
   if(e.state==='detected')det.push(e.result+nm(f));else if(e.state==='clean')clean++;else if(e.state==='note'){clean++;notes.push(e.result)}else nores++});
  if(det.length)rows.push({n:label,s:'det',t:det.join(', ')});
  else if(running||(pend&&['running','pending'].includes(thorStep)&&j.phase!=='done'))rows.push({n:label,s:running?'run':'wait',t:running?'Scanning':'Waiting'});
  else if(clean){const u=[...new Set(notes.map(x=>/^#fp/.test(x)?'false-positive tag':/^Empty file/.test(x)?'empty file':/Limits/.test(x)?'size limit':/archive member/.test(x)?'archive member':/^Packer/.test(x)?'packer':'file-type note'))];
   rows.push({n:label,s:'cl',t:'Undetected',h:notes.length?`Scan notes on ${notes.length} file(s), not detections (${u.join(', ')})`+(nores?` · no result for ${nores} file(s)`:''):(nores?`No result for ${nores} file(s)`:'')})}
  else rows.push({n:label,s:'none',t:pend&&thorStep==='error'?(/Docker/.test(st.thor.summary||'')?'Docker not running':'Thor error'):'Unable to process',h:''});
 });
 // local ClamAV
 const local=(key,label,perKey)=>{const s=st[key];if(s.status==='skipped'&&s.summary==='Turned off')return;
  if(s.status==='running')return rows.push({n:label,s:'run',t:'Scanning'});
  if(s.status==='pending')return rows.push({n:label,s:'wait',t:'Waiting'});
  if(s.status==='error')return rows.push({n:label,s:'none',t:'Error',h:s.summary});
  if(s.status==='skipped')return rows.push({n:label,s:'none',t:'Not run'});
  const per=files.map(f=>[f,f[perKey]]).filter(x=>x[1]);
  const dets=per.filter(x=>x[1].state==='detected');
  if(dets.length)return rows.push({n:label,s:'det',t:dets.map(x=>x[1].result+nm(x[0])).join(', ')});
  if(s.status==='bad'&&SCOPE==='all')return rows.push({n:label,s:'det',t:s.summary});
  const notes=per.filter(x=>x[1].state==='note');
  rows.push({n:label,s:'cl',t:'Undetected',h:notes.length?`Too large to scan fully: ${notes.length} file(s) (limit note, not a virus)`:''})};
 local('clamav','ClamAV (local)','clam');local('defender','Microsoft Defender (local)','defender');
 // cloud checks: VirusTotal / Sophos Intelix / SentinelOne (automatic when API keys are set, manual otherwise)
 const mainScope=SCOPE==='all'||(j.files[+SCOPE]||{}).main;
 const agg=(label,attr)=>{const per=files.map(f=>[f,f[attr]]).filter(x=>x[1]);if(!per.length)return false;
  const det=per.filter(x=>x[1].state==='detected'),err=per.filter(x=>x[1].state==='error'),unk=per.filter(x=>['unknown','notfound','none'].includes(x[1].state));
  if(det.length)rows.push({n:label,s:'det',t:det.map(x=>x[1].result+nm(x[0])).join(', ')});
  else if(err.length===per.length)rows.push({n:label,s:'none',t:'Error',h:err[0][1].result});
  else if(unk.length===per.length)rows.push({n:label,s:'none',t:per.length>1?'Not known':unk[0][1].result,h:per.length>1?`${unk.length} file(s) unknown / not found`:''});
  else rows.push({n:label,s:'cl',t:'Undetected',h:per.length>1?`${per.length-unk.length-err.length} of ${per.length} file(s) checked automatically`+(unk.length?` · ${unk.length} unknown`:''):per[0][1].result});
  return true};
 const busy=k=>st[k].status==='running';
 // VirusTotal
 if(!agg('VirusTotal','vt')){
  if(mainScope){const vt=st.virustotal;
   if(vt.status==='ok')rows.push({n:'VirusTotal',s:'cl',t:'Undetected',h:vt.summary});
   else if(vt.status==='bad')rows.push({n:'VirusTotal',s:'det',t:vt.summary});
   else if(vt.status==='warn')rows.push({n:'VirusTotal',s:'none',t:'Not found',h:vt.summary});
   else if(vt.status==='running')rows.push({n:'VirusTotal',s:'run',t:'Looking up'});
   else if(vt.status==='error')rows.push({n:'VirusTotal',s:'none',t:'Error',h:vt.summary});
   else rows.push({n:'VirusTotal',s:'man',k:'virustotal'});
  }else{const f=j.files[+SCOPE];rows.push({n:'VirusTotal',s:'link',t:'Look up this file',href:'https://www.virustotal.com/gui/file/'+f.sha256})}}
 // Intelix + SentinelOne
 [['intelix','Sophos Intelix','intelix'],['sentinelone','SentinelOne','s1']].forEach(([k,label,attr])=>{const s=st[k],r=s.data.result;
  if(busy(k))return rows.push({n:label,s:'run',t:'Checking via API'});
  if(agg(label,attr))return;
  if(!mainScope)return rows.push({n:label,s:'none',t:'Checked with the whole check'});
  if(r==='clean')rows.push({n:label,s:'cl',t:'Undetected',h:s.data.note||(s.data.auto?s.summary:'Checked manually'),k,done:!s.data.auto});
  else if(r==='detected')rows.push({n:label,s:'det',t:s.data.auto?s.summary:'Detected'+(s.data.note?' · '+s.data.note:''),k,done:!s.data.auto});
  else if(s.status==='error')rows.push({n:label,s:'none',t:'Error',h:s.summary});
  else rows.push({n:label,s:'man',k})});
 const ord={det:0,run:1,wait:2,man:3,cl:4,link:5,none:6};
 return rows.sort((a,b)=>(ord[a.s]-ord[b.s])||a.n.localeCompare(b.n));
}
function manualCtl(r,j,exp){if(exp)return `<span class="t muted">Not checked yet</span>`;
 if(r.k==='virustotal'){const sha=j.steps.info.data.sha256;return `<div><div class="row wrap"><a href="https://www.virustotal.com/gui/file/${sha}" target="_blank"><button class="sm">Open on VirusTotal</button></a><button class="sm" onclick="manual('virustotal','clean')">0 detections</button><button class="sm" onclick="manual('virustotal','notfound')">Not found</button><button class="sm" onclick="manual('virustotal','detected')">Flagged</button></div></div>`}
 const s1=r.k==='sentinelone';
 return `<div style="width:100%"><div class="small muted" style="margin-bottom:5px">${s1?'<button class="sm" onclick="openx(\'file\')">Show file in Explorer</button> then right-click > Scan with SentinelOne':'<a href="https://intelix.sophos.com/" target="_blank"><button class="sm">Open Sophos Intelix</button></a> <button class="sm" onclick="openx(\'folder\')">Open folder</button> upload the main files'}</div>
 <div class="row wrap"><button class="sm" onclick="manual('${r.k}','clean')">${s1?'Clean':'All clean'}</button><button class="sm" onclick="manual('${r.k}','detected')">Detected</button><input type="text" placeholder="note (optional)" style="max-width:200px;padding:4px 8px;font-size:12px" value="${esc(NOTES[r.k])}" oninput="NOTES['${r.k}']=this.value"></div></div>`}
function engHTML(j,exp){const rows=engRows(j);return `<div class="grid">`+rows.map(r=>{
 let ic,txt,cls='';
 if(r.s==='det'){ic=IC.bad;txt=esc(r.t);cls='det'}else if(r.s==='cl'){ic=IC.ok;txt='Undetected';cls='cl'}
 else if(r.s==='run'){ic='<span class="spin" style="margin:3px 4px 0 2px"></span>';txt=esc(r.t)}else if(r.s==='wait'){ic=IC.wait;txt='<span class="muted">'+esc(r.t)+'</span>'}
 else if(r.s==='none'){ic=IC.none;txt='<span class="muted">'+esc(r.t)+'</span>'}else if(r.s==='link'){ic=IC.none;txt=`<a href="${r.href}" target="_blank">${esc(r.t)}</a>`}
 else if(r.s==='man'){ic=exp?IC.wait:IC.warn;txt=manualCtl(r,j,exp)}
 const undo=r.done&&!exp?` <button class="link small" onclick="manual('${r.k}','reset')">change</button>`:'';
 return `<div class="eng ${cls}"><div class="n">${esc(r.n)}</div><div class="r">${ic}<div class="t">${txt}${undo}${r.h?`<div class="hint">${esc(r.h)}</div>`:''}</div></div></div>`}).join('')+(rows.length%2?'<div class="eng"></div>':'')+`</div>`}
function counts(j){const rows=engRows(j);return {det:rows.filter(r=>r.s==='det').length,total:rows.filter(r=>['det','cl'].includes(r.s)).length,
 busy:rows.some(r=>['run','wait'].includes(r.s)),man:rows.filter(r=>r.s==='man').length,rows}}

/* ---------- header ---------- */
function headHTML(j,exp){const c=counts(j),info=j.steps.info.data||{},sig=j.steps.signature,files=scopeFiles(j),one=SCOPE!=='all'?j.files[+SCOPE]:null;
 let cls,icon,text,sub='';
 if(j.status==='waiting'){cls='warn';icon=IC.warn;text='Waiting for you: choose the files to scan below'}
 else if(c.det){cls='bad';icon=IC.bad;text=`${c.det} security vendor${c.det>1?'s':''} flagged ${one||files.length<2?'this file':'these files'} as malicious`}
 else if(j.status==='running'||j.phase==='checks'){cls='run';icon='<span class="spin"></span>';const th=j.steps.thor.data||{};text='Scan in progress'+(th.total?` · Thor ${th.done||0}/${th.total} files`:'')}
 else if(['cancelled','interrupted','error'].includes(j.status)){cls='warn';icon=IC.warn;text=j.verdict[1]}
 else{cls='ok';icon=IC.ok;text=`No security vendors flagged ${one||files.length<2?'this file':'these files'} as malicious`}
 if(!c.det&&c.man&&j.status==='done')sub=`${c.man} manual check${c.man>1?'s':''} still to record`;
 if(sig.status==='bad'&&!one)sub=(sub?sub+' · ':'')+'digital signature is NOT valid';
 const f=one||j.files.find(x=>x.main)||{};
 const name=one?one.rel:j.name, sha=one?one.sha256:info.sha256||'', size=one?one.size:info.size, ext=(one?one.ext:info.ext)||'file';
 const chips=[];chips.push([ext,'']);if(!one&&info.kind)chips.push([info.kind.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/-$/,''),'']);
 const sgs=one?(one.sig||{}).status:sig.data.Status;
 if(sgs==='Valid')chips.push(['signed: '+((one?(one.sig||{}).signer:sig.data.signer_cn)||'valid'),'ok']);else if(sgs==='NotSigned')chips.push(['unsigned','warn']);else if(sgs&&sgs!=='?')chips.push(['signature: '+sgs.toLowerCase(),'bad']);
 const up=j.steps.unpack;if(!one&&up.data.method)chips.push(['unpacked: '+up.data.method.split(' (')[0].toLowerCase(),'']);
 if(!one&&j.files.length>1)chips.push([`${selFiles(j).length} of ${j.files.length} files scanned`,'']);
 if(!one&&j.big_mode)chips.push(['big file: original checked by Defender + hash lookups','']);
 const vtd0=(j.steps.virustotal&&j.steps.virustotal.data)||{};
 if(!one){if(vtd0.vt_label)chips.push(['threat: '+vtd0.vt_label,'bad']);(vtd0.vt_categories||[]).forEach(c=>chips.push([c,'bad']));}
 if(c.det)chips.push(['detected','bad']);
 const when=j.finished||j.created;
 const acts=exp?'':`<span class="sp"></span><button class="sm" onclick="copySummary()">Copy summary</button>
 <span class="menu"><button class="sm" onclick="this.nextElementSibling.classList.toggle('hidden');event.stopPropagation()">Export \u25BE</button><span class="dd hidden"><button onclick="exportAs('pdf')">PDF: summary (recommended)</button><button onclick="exportAs('png')">PNG: summary</button><button onclick="exportAs('pdf',true)">PDF: full, every file listed</button><button onclick="openx('reports')">Open reports folder</button></span></span>
 ${['running','waiting'].includes(j.status)?'<button class="sm" onclick="cancelJob()">Cancel</button>':''}
 ${['done','cancelled','interrupted'].includes(j.status)&&['clamav','defender'].some(k=>['error','skipped'].includes(j.steps[k].status)&&j.steps[k].summary!=='Turned off')?'<button class="sm" onclick="rerunLocal()">Re-run ClamAV + Defender</button>':''}
 ${['done','cancelled','interrupted'].includes(j.status)&&j.steps.thor&&j.steps.thor.status==='error'?'<button class="sm" onclick="rerunThor()">Re-run Thor engines</button>':''}`;
 return `<div class="vt"><div class="ban ${cls}">${icon}<span>${esc(text)}${sub?`<span class="sub">· ${esc(sub)}</span>`:''}</span>${acts}</div>
 <div class="body"><div class="left"><div class="hash">${esc(sha)}</div><div class="fname">${esc(name)}</div><div class="chips">${chips.map(([t,k])=>`<span class="${k}">${esc(t)}</span>`).join('')}</div></div>
 <div class="meta"><div><div class="k">Size</div><div class="v">${size!==undefined?hs(size):''}</div></div><div><div class="k">${j.finished?'Scan date':'Started'}</div><div class="v">${esc(when)}</div></div><div style="border-left:none;padding-right:0"><div class="badge">${esc(ext.toUpperCase().slice(0,4))}</div></div></div></div></div>`}

/* ---------- panes ---------- */
function scopeSel(j){const s=selFiles(j);if(s.length<2)return '';return `<span class="sp"></span><span class="small muted" style="font-weight:400">Results for</span><select style="width:auto;max-width:420px;padding:4px 8px;font-size:12.5px" onchange="SCOPE=this.value;render(last)"><option value="all"${SCOPE==='all'?' selected':''}>All scanned files (${s.length})</option>${j.files.map((f,i)=>f.selected?`<option value="${i}"${SCOPE==String(i)?' selected':''}>${esc(f.rel)}</option>`:'').join('')}</select>`}
function vtThreatBar(j){const mainScope=SCOPE==='all'||(j.files[+SCOPE]||{}).main;if(!mainScope)return '';
 const d=(j.steps.virustotal&&j.steps.virustotal.data)||{};if(!d.vt_label&&!((d.vt_categories||[]).length))return '';
 const cats=(d.vt_categories||[]).map(c=>`<span class="tcat">${esc(c)}</span>`).join('')||'<span class="muted">—</span>';
 return `<div class="tbar"><div class="tb"><span class="tl">Popular threat label</span>${d.vt_label?`<span class="tlab">${esc(d.vt_label)}</span>`:'<span class="muted">—</span>'}</div>`
  +`<div class="tb"><span class="tl">Threat categories</span>${cats}</div>`
  +`<div class="tb" style="margin-left:auto"><span class="muted small">via VirusTotal</span></div></div>`}
function detectionPane(j,exp){return `<h3>Security vendors' analysis ${exp?'':scopeSel(j)}</h3>${vtThreatBar(j)}${engHTML(j,exp)}`}
function kv(rows){return `<table class="kv">${rows.filter(r=>r[1]!==undefined&&r[1]!==null&&r[1]!=='').map(r=>`<tr><td>${esc(r[0])}</td><td class="${r[2]||''}">${r[3]?r[1]:esc(r[1])}</td></tr>`).join('')}</table>`}
function detailsPane(j,exp){const one=SCOPE!=='all'?j.files[+SCOPE]:null,info=j.steps.info.data||{},sig=j.steps.signature.data||{},up=j.steps.unpack;
 let h='<div class="sec">';
 if(one&&!one.main){const sg=one.sig||{};h+=`<h4>Basic properties</h4>`+kv([['File name',one.rel],['File type',one.ext],['File size',hs(one.size)],['MD5',one.md5,'mono'],['SHA-256',one.sha256,'mono'],['Location',one.win,'mono']])+`<h4>Signature info</h4>`+kv([['Status',sg.status||'Not checked'],['Signer',sg.signer]])}
 else{h+=`<h4>Basic properties</h4>`+kv([['File name',j.name],['File type',info.kind],['File size',`${info.size_h||''} (${(info.size||0).toLocaleString()} bytes)`],['MD5',info.md5,'mono'],['SHA-1',info.sha1,'mono'],['SHA-256',info.sha256,'mono'],['Location',j.win,'mono']])
 h+=`<h4>Signature info</h4>`+kv([['Status',sig.Status?`${sig.Status}${sig.Message?' · '+sig.Message:''}`:j.steps.signature.summary],['Signer',sig.Signer],['Issuer',sig.Issuer],['Thumbprint',sig.Thumbprint,'mono'],['Certificate valid',sig.ValidFrom?`${sig.ValidFrom} to ${sig.ValidTo}`:'']])
 h+=`<h4>Unpacking</h4>`+kv([['Result',up.summary||LABEL[up.status]],['Method',up.data.method],['Unpacked to',up.data.out_win?esc(up.data.out_win)+(exp?'':' <button class="sm" onclick="openx(\'folder\')">Open</button>'):'','mono',1]])}
 const s=j.steps;h+=`<h4>Scan</h4>`+kv([['Started',j.created],['Finished',j.finished||'Not yet'],['Thor AV Multiscanner',s.thor.summary||LABEL[s.thor.status]],['ClamAV (local)',s.clamav.summary||LABEL[s.clamav.status]],['Microsoft Defender (local)',s.defender.summary||LABEL[s.defender.status]],['VirusTotal',s.virustotal.summary]])
 const vt=s.virustotal.data||{};const vmain=!one||one.main;
 if(vmain&&(vt.vt_label||(vt.vt_categories||[]).length||(vt.vt_engines||[]).length)){
  h+=`<h4>VirusTotal detection</h4>`+kv([
   ['Popular threat label',vt.vt_label||'\u2014'],
   ['Threat categories',(vt.vt_categories||[]).join(', ')||'\u2014'],
   ['Detections',((vt.malicious!=null?vt.malicious+' malicious':'')+(vt.suspicious?' \u00b7 '+vt.suspicious+' suspicious':'')+(vt.total?' of '+vt.total+' engines':''))||''],
   ['Undetected / harmless',((vt.undetected||0)+(vt.harmless||0))+' engines'],
   ['Last analysed',vt.vt_date]]);
  const eng=vt.vt_engines||[];
  if(eng.length)h+=`<div class="small muted" style="margin:8px 0 4px">Engines that flagged this file (${eng.length}):</div><table class="vtdet"><tbody>`+
   eng.map(e=>`<tr><td class="en">${esc(e.name)}</td><td class="rs">${esc(e.result||'')}</td></tr>`).join('')+`</tbody></table>`;
  if(vt.vt_link&&!exp)h+=`<div style="margin-top:8px"><a href="${esc(vt.vt_link)}" target="_blank"><button class="sm">Open full report on VirusTotal</button></a></div>`;
 }
 h+=`<div class="small muted" style="margin-top:10px">Windows Defender lines inside Thor such as "nUFS", "Packer", "Scanning archive member" and "#fp..." are scan notes, not detections, and are not counted.</div></div>`;return h}
function filesPane(j,exp){const fs=j.files.map((f,i)=>[f,i]).filter(x=>x[0].selected);
 if(!fs.length)return `<div class="sec muted" style="padding:16px 18px">No files scanned yet.</div>`;
 return `<h3>Scanned files (${fs.length})</h3><table><thead><tr><th style="padding-left:18px">File</th><th>Type</th><th>Size</th><th>Signature</th><th>Detections</th>${exp?'':'<th></th>'}</tr></thead><tbody>`+fs.map(([f,i])=>{
 const t=f.thor||{},cl=f.clam||{},df=f.defender||{};const extra=(cl.state==='detected'?1:0)+(df.state==='detected'?1:0);
 let d;if(t.status==='running')d='<span class="spin"></span>';else if(t.status==='detected'||extra)d=`<span class="p bad">${(t.det||0)+extra} / ${(t.ran||0)+(cl.state?1:0)+(df.state?1:0)}</span>`;else if(t.status==='clean')d=`<span class="p ok">0 / ${(t.ran||0)+(cl.state?1:0)+(df.state?1:0)}</span>`;else if(t.status==='error')d='<span class="p error">Thor error</span>';else d='<span class="p">Waiting</span>';
 const sg=f.main?{status:j.steps.signature.data.Status,signer:j.steps.signature.data.signer_cn}:(f.sig||{});
 return `<tr><td style="padding-left:18px">${exp?'<span class="mono">'+esc(f.rel)+'</span>':`<button class="link mono" onclick="SCOPE='${i}';setTab('detection')">${esc(f.rel)}</button>`}<div class="small muted mono">${f.sha256.slice(0,32)}...</div></td><td>${esc(f.ext)}</td><td style="white-space:nowrap">${hs(f.size)}</td><td class="small">${esc(sg.status||'')}${sg.signer?'<br>'+esc(sg.signer):''}</td><td>${d}</td>${exp?'':`<td style="white-space:nowrap"><button class="sm" onclick="thorui(${i})">Thor UI</button> <button class="sm" onclick="openx('fileidx',${i})">Explorer</button> <a href="https://www.virustotal.com/gui/file/${f.sha256}" target="_blank"><button class="sm">VT</button></a></td>`}</tr>`}).join('')+'</tbody></table>'}
const ORDER=['info','signature','virustotal','unpack','thor','clamav','defender','sentinelone','intelix'];
function activityPane(j){return `<h3>Activity</h3><table class="steps"><tbody>`+ORDER.map(k=>{const s=j.steps[k];
 const lab=(k==='info'||k==='unpack')&&s.status==='ok'?'Done':k==='signature'?({ok:'Valid',warn:'Not signed',bad:'Invalid'}[s.status]||LABEL[s.status]):(LABEL[s.status]||s.status);
 const st=s.status==='running'?'<span class="p"><span class="spin"></span> Running</span>':`<span class="p ${s.status}">${lab}</span>`;
 let extra='';if(k==='thor'&&s.data.total){const pct=Math.round(100*(s.data.done||0)/s.data.total);extra=`<div style="height:5px;background:var(--chip);border-radius:3px;margin-top:6px"><div style="height:5px;width:${pct}%;background:var(--acc);border-radius:3px"></div></div>`}
 if(k==='unpack'&&s.data.out_win)extra=`<div style="margin-top:5px"><button class="sm" onclick="openx('folder')">Open unpacked folder</button></div>`;
 const log=s.log&&s.log.length?`<details><summary>Log</summary><pre>${esc(s.log.join('\n'))}</pre></details>`:'';
 return `<tr><td style="padding-left:18px">${esc(s.title)}</td><td>${st}</td><td>${esc(s.summary)}${extra}${log}</td></tr>`}).join('')+'</tbody></table>'}
function setTab(t){TAB=t;document.querySelectorAll('#tabs button').forEach(b=>b.classList.toggle('on',b.dataset.t===t));render(last)}
function render(j){if(!j)return;
 const openLogs=[...document.querySelectorAll('#pane details')].map((d,i)=>d.open?i:-1).filter(i=>i>=0),ae=document.activeElement,keepVal=ae&&ae.tagName==='INPUT'&&$('pane').contains(ae);
 if(keepVal)return; // don't redraw while typing a note
 $('vthead').innerHTML=headHTML(j);
 document.querySelectorAll('#tabs button').forEach(b=>b.classList.toggle('on',b.dataset.t===TAB));
 $('pane').innerHTML=TAB==='detection'?detectionPane(j):TAB==='details'?detailsPane(j):TAB==='files'?filesPane(j):activityPane(j);
 document.querySelectorAll('#pane details').forEach((d,i)=>{if(openLogs.includes(i))d.open=true});
 if(j.status==='waiting'){if(!selState.length)selState=j.files.map(f=>!!f.selected);$('selcard').classList.remove('hidden');renderSel(j)}else $('selcard').classList.add('hidden');
 if(['done','cancelled','error','interrupted'].includes(j.status)&&!['sentinelone','intelix'].some(k=>!j.steps[k].data.result))clearInterval(timer)}
document.addEventListener('click',()=>document.querySelectorAll('.menu .dd').forEach(d=>d.classList.add('hidden')));
/* selection */
function renderSel(j){if($('seltable').dataset.job===j.id+j.files.length)return updCount(j);$('seltable').dataset.job=j.id+j.files.length;
const bigMain=j.files[0]&&j.files[0].size>(j.big_mb||650)*1048576;
$('selinfo').innerHTML=(bigMain?`<div style="margin-bottom:8px;color:var(--tx)"><b>Big installer, recommended way:</b> the original (${hs(j.files[0].size)}) is checked by Microsoft Defender and the VirusTotal / Intelix / SentinelOne hash lookups, which handle big files quickly. Every engine then scans the files <i>inside</i> it. That covers the same content in far less time. Tick the original only if you need every engine on the whole file (30 min to 2+ hours).</div>`:'')+esc(`${j.files.length} file(s): the original plus ${j.files.length-1} unique runnable file(s) from the unpacked installer. Libraries (.dll), help-file scripts and files over ${j.big_mb||650} MB are off by default (tick them to scan anyway).`);
$('seltable').innerHTML=j.files.map((f,i)=>`<tr><td><input type="checkbox" ${selState[i]?'checked':''} onchange="selState[${i}]=this.checked;updCount(last)"></td><td class="mono">${esc(f.rel)}</td><td>${esc(f.ext)}</td><td>${hs(f.size)}</td><td class="small muted">${esc(f.note||'')}</td></tr>`).join('');updCount(j)}
function updCount(j){const n=selState.filter(x=>x).length,spf=(j&&j.spf)||90;$('selcount').textContent=`${n} selected · Thor takes about ${Math.max(1,Math.round(n*spf/60))} min`}
function selAll(v){selState=selState.map(()=>v);$('seltable').dataset.job='';renderSel(last)}
function selExt(){selState=last.files.map(f=>['exe','msi'].includes(f.ext));$('seltable').dataset.job='';renderSel(last)}
async function startScans(){$('selerr').textContent='';if(DOCKER_OK===false&&!confirm("Docker is not running, so Thor's engines (AVG, McAfee, Sophos and more) will not scan.\n\nOpen Docker Desktop first, or press OK to start without them."))return;if(!selState.some(x=>x)&&!(last.files[0]&&last.files[0].size>(last.big_mb||650)*1048576)){$('selerr').textContent='Select at least one file';return}try{await api('/api/select',{id:JOB,selected:selState.map((v,i)=>v?i:-1).filter(i=>i>=0)});selState=[];refresh(true)}catch(e){$('selerr').textContent=e.message}}
/* actions */
async function thorui(i){const w=window.open('about:blank','_blank');try{const r=await api('/api/thorui',{id:JOB,idx:i});if(r.url)w.location=r.url;else{w.close();alert(r.error)}}catch(e){w.close();alert(e.message)}}
async function openx(what,idx){await api('/api/open',{id:JOB,what,idx})}
async function manual(key,result){document.activeElement&&document.activeElement.blur();await api('/api/manual',{id:JOB,key,result,note:NOTES[key]||''});clearInterval(timer);timer=setInterval(refresh,2000);refresh(true)}
async function rerunThor(){try{await api('/api/rerunthor',{id:JOB});toast('Re-running Thor engines...');clearInterval(timer);timer=setInterval(refresh,2000);refresh(true)}catch(e){alert(e.message)}}
let DOCKER_OK=null;
async function pollDocker(){try{const d=await api('/api/docker');DOCKER_OK=d.ok;const p=$('dockerpill');p.classList.remove('hidden','ok','bad');p.classList.add(d.ok?'ok':'bad');p.textContent=d.ok?'Docker running':'Docker not running';p.title=d.ok?d.detail:"Open Docker Desktop and wait for 'Engine running'. Thor's engines need it.";$('dockwarn').classList.toggle('hidden',!!d.ok)}catch(e){}setTimeout(pollDocker,DOCKER_OK?30000:8000)}
async function rerunLocal(){try{await api('/api/rerun',{id:JOB});toast('Re-running ClamAV and Defender...');clearInterval(timer);timer=setInterval(refresh,2000);refresh(true)}catch(e){alert(e.message)}}
async function cancelJob(){if(confirm('Stop this check?')){await api('/api/cancel',{id:JOB});refresh(true)}}
async function copySummary(){const r=await api('/api/summary?id='+JOB);try{await navigator.clipboard.writeText(r.text);toast('Summary copied')}catch(e){prompt('Copy this:',r.text)}}
/* export: each section is captured separately, so big reports never exceed the browser's image size limit */
function filesRowsHTML(j,rows){const fake=Object.assign({},j,{files:j.files.map((f,i)=>Object.assign({},f,{selected:rows.includes(i)}))});return filesPane(fake,true)}
async function snap(el,bg,scale){return html2canvas(el,{backgroundColor:bg,scale:scale,windowWidth:1200,logging:false})}
function filesSummaryHTML(j,flagged){const idx=j.files.map((f,i)=>f.selected?i:-1).filter(i=>i>=0);const sel=idx.map(i=>j.files[i]);
 const by={};sel.forEach(f=>by[f.ext]=(by[f.ext]||0)+1);
 const types=Object.entries(by).sort((a,b)=>b[1]-a[1]).map(([e,n])=>`${n} .${e}`).join(', ');
 const progs=sel.filter(f=>['exe','msi','dll','sys','scr'].includes(f.ext)&&!f.main);
 const unsigned=progs.filter(f=>f.sig&&f.sig.status&&f.sig.status!=='Valid');
 const signers={};progs.forEach(f=>{if(f.sig&&f.sig.status==='Valid'&&f.sig.signer)signers[f.sig.signer]=(signers[f.sig.signer]||0)+1});
 const nores=sel.filter(f=>(f.thor||{}).status==='error').length;
 const notes=sel.reduce((a,f)=>a+((f.thor||{}).notes||0),0);
 const left=j.files.length-idx.length;
 const rows=[['Files scanned',esc(`${idx.length}`+(left?` of ${j.files.length} found (${left} left out: libraries, bundled scripts, help files)`:''))],['File types',esc(types)],
  ['Flagged',flagged.length?`<b style="color:var(--bad)">${flagged.length} file(s), listed below</b>`:'<span style="color:var(--ok)">None</span>'],
  progs.length?['Program files signed',(()=>{const chk=progs.filter(f=>f.sig&&f.sig.status&&f.sig.status!=='?');if(!chk.length)return '<span class="muted">Not checked (the signature check did not run for the unpacked files)</span>';
   const ok=chk.filter(f=>f.sig.status==='Valid').length;return esc(`${ok} of ${chk.length} valid`+(chk.length<progs.length?` (${progs.length-chk.length} not checked)`:'')+(Object.keys(signers).length?` · signers: `+Object.entries(signers).sort((a,b)=>b[1]-a[1]).slice(0,4).map(([k,n])=>k+' ('+n+')').join(', '):''))})()]:null,
  unsigned.length?['Unsigned / invalid programs',unsigned.slice(0,8).map(f=>`<span class="mono">${esc(f.rel)}</span> (${esc(f.sig.status)})`).join('<br>')+(unsigned.length>8?`<br>... and ${unsigned.length-8} more (full export lists all)`:'')]:null,
  notes?['Scan notes',esc(`${notes} engine note(s) such as Defender "packer" / "archive member" or "empty file": not detections`)]:null,
  nores?['Thor errors',esc(`${nores} file(s) could not be scanned by Thor`)]:null].filter(Boolean);
 return `<table class="kv">${rows.map(r=>`<tr><td>${esc(r[0])}</td><td>${r[1]}</td></tr>`).join('')}</table>`}
function detailsShort(j){const info=j.steps.info.data||{},sig=j.steps.signature.data||{},up=j.steps.unpack,s=j.steps;
 return `<div class="sec">`+kv([['MD5',info.md5,'mono'],['SHA-256',info.sha256,'mono'],['Location',j.win,'mono'],
  ['Signature',sig.Status?`${sig.Status} · ${sig.signer_cn||''} · issued by ${sig.issuer_cn||''}${sig.ValidFrom?` · cert ${sig.ValidFrom} to ${sig.ValidTo}`:''}`:s.signature.summary],
  ['Unpacking',up.summary||LABEL[up.status]],['Scan time',`${j.created} to ${j.finished||'not finished'}`]])+`</div>`}
async function exportAs(kind,full){const j=last;if(!j)return;toast('Preparing '+kind.toUpperCase()+'... (large reports take a moment)');
 const v=$('exportView'),bg=getComputedStyle(document.body).backgroundColor;
 const idx=j.files.map((f,i)=>f.selected?i:-1).filter(i=>i>=0);
 const flagged=idx.filter(i=>{const f=j.files[i];return (f.thor||{}).status==='detected'||(f.clam||{}).state==='detected'||(f.defender||{}).state==='detected'||['vt','intelix','s1'].some(k=>(f[k]||{}).state==='detected')});
 const blocks=[];const add=h=>blocks.push(h);
 add(`<div style="display:flex;align-items:baseline;gap:12px;margin-bottom:12px"><span class="brand"><img class="logo lg-d" src="/static/logo-white.png" alt=""><img class="logo lg-l" src="/static/logo-dark.png" alt="">MANTIS</span><span class="muted small">Scan report · generated ${new Date().toLocaleString()}</span></div>`+headHTML(j,true));
 add(`<div class="xh">Detection</div><div class="pane" style="border-top:1px solid var(--bd);border-radius:6px">${detectionPane(j,true)}</div>`);
 if(!full){
  if(idx.length>1)add(`<div class="xh">Files</div><div class="pane" style="border-top:1px solid var(--bd);border-radius:6px"><div class="sec">${filesSummaryHTML(j,flagged)}</div></div>`+
    (flagged.length?`<div class="xh">Flagged files</div><div class="pane" style="border-top:1px solid var(--bd);border-radius:6px">${filesRowsHTML(j,flagged.slice(0,25))}</div>`:''));
  add(`<div class="xh">Details</div><div class="pane" style="border-top:1px solid var(--bd);border-radius:6px">${detailsShort(j)}</div><div class="small muted" style="margin-top:8px">Summary report. For every file: MANTIS > Export > PDF: full.</div>`);
 }else{
  if(idx.length>1)for(let k=0;k<idx.length;k+=40){const part=idx.slice(k,k+40);add(`<div class="xh">${k?'Files (continued '+(k+1)+'-'+(k+part.length)+')':'Files ('+idx.length+')'}</div><div class="pane" style="border-top:1px solid var(--bd);border-radius:6px">${filesRowsHTML(j,part)}</div>`)}
  add(`<div class="xh">Details</div><div class="pane" style="border-top:1px solid var(--bd);border-radius:6px">${detailsPane(j,true)}</div>`);
 }
 const canv=[];const scale=kind==='png'?1.5:1.6;
 for(const h of blocks){v.innerHTML=h;v.querySelectorAll('.spin').forEach(x=>x.remove());await new Promise(r=>setTimeout(r,30));canv.push(await snap(v,bg,scale))}
 v.innerHTML='';
 let data,fname;const base='MANTIS_'+j.name.replace(/\.[^.]+$/,'').replace(/[^A-Za-z0-9._-]+/g,'_')+(full?'_full':'');
 if(kind==='png'){const W=Math.max(...canv.map(c=>c.width)),H=canv.reduce((a,c)=>a+c.height,0);
  if(W*H>200e6||H>32000){toast('Report too tall for one image: use PDF');return}
  const out=document.createElement('canvas');out.width=W;out.height=H;const cx=out.getContext('2d');cx.fillStyle=bg;cx.fillRect(0,0,W,H);let y=0;for(const c of canv){cx.drawImage(c,0,y);y+=c.height}
  data=out.toDataURL('image/png');fname=base+'.png'}
 else if(!full){const {jsPDF}=window.jspdf;const W=Math.max(...canv.map(c=>c.width)),H=canv.reduce((a,c)=>a+c.height,0);
  const out=document.createElement('canvas');out.width=W;out.height=H;const cx=out.getContext('2d');cx.fillStyle=bg;cx.fillRect(0,0,W,H);let yy=0;for(const c of canv){cx.drawImage(c,0,yy);yy+=c.height}
  const pw=595.28,m=18,iw=pw-2*m,ih=H*iw/W;const pdf=new jsPDF({orientation:'p',unit:'pt',format:[pw,ih+2*m],compress:true});
  pdf.setFillColor(bg);pdf.rect(0,0,pw,ih+2*m,'F');pdf.addImage(out.toDataURL('image/jpeg',0.92),'JPEG',m,m,iw,ih);
  data=pdf.output('datauristring');fname=base+'.pdf'}
 else{const {jsPDF}=window.jspdf;const pdf=new jsPDF({orientation:'p',unit:'pt',format:'a4',compress:true});
  const pw=pdf.internal.pageSize.getWidth(),ph=pdf.internal.pageSize.getHeight(),m=22,iw=pw-2*m,maxH=ph-2*m;let y=m,first=true;
  const newPage=()=>{if(!first)pdf.addPage();first=false;pdf.setFillColor(bg);pdf.rect(0,0,pw,ph,'F');y=m};newPage();
  for(const c of canv){const sc=iw/c.width;let off=0;
   while(off<c.height){let room=Math.floor((maxH-(y-m))/sc);if(room<60){newPage();room=Math.floor(maxH/sc)}
    const h=Math.min(room,c.height-off);if(off===0&&h<c.height&&c.height*sc<=maxH){newPage();continue}
    const t=document.createElement('canvas');t.width=c.width;t.height=h;const tx=t.getContext('2d');tx.drawImage(c,0,off,c.width,h,0,0,c.width,h);
    pdf.addImage(t.toDataURL('image/jpeg',0.9),'JPEG',m,y,iw,h*sc);y+=h*sc+6;off+=h}}
  data=pdf.output('datauristring');fname=base+'.pdf'}
 const a=document.createElement('a');a.href=data;a.download=fname;document.body.appendChild(a);a.click();a.remove();
 try{const r=await api('/api/export',{id:JOB,kind,data});toast('Saved to '+r.path)}catch(e){toast('Downloaded (could not save a copy: '+e.message+')')}}
loadEng().catch(()=>{$('engsum').textContent='Thor engines: could not read the Thor folder'});
if(location.hash.length>1)openJob(location.hash.slice(1));else loadHist();
pollDocker();
window.addEventListener('hashchange',()=>{const h=location.hash.slice(1);if(h&&h!==JOB)openJob(h)});
</script></body></html>"""


def open_browser(url):
    for cmd in (["/mnt/c/Windows/System32/cmd.exe", "/c", "start", "", url], ["cmd.exe", "/c", "start", "", url]):
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/mnt/c" if os.path.isdir("/mnt/c") else None)
            return
        except Exception:
            continue


def whats_on(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as r:
            body = r.read(4000).decode("utf-8", "replace")
        if "MANTIS" in body:
            return "mantis"
        return "other"
    except Exception:
        return "other"


def main():
    os.makedirs(CFG["work_dir"], exist_ok=True)
    load_old_jobs()
    port = int(os.environ.get("MANTIS_PORT", CFG["port"]))
    srv = None
    for p in range(port, port + 15):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", p), H)
            port = p
            break
        except OSError:
            who = whats_on(p)
            if who == "mantis":
                print(f"MANTIS is already running at http://localhost:{p} - opening it.")
                open_browser(f"http://localhost:{p}")
                return
    if not srv:
        print("No free port found between", port, "and", port + 14)
        return
    url = f"http://localhost:{port}"
    print(f"MANTIS {__version__} running: open {url}  (close this window to stop)")
    if not os.environ.get("MANTIS_NO_BROWSER"):
        open_browser(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
