#!/usr/bin/env bash
# MANTIS tool installer - runs inside Ubuntu (WSL). Safe to run again any time: it only fixes what is missing.
set -u
G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'
ok(){ echo "${G}[ OK ]${N} $*"; }
warn(){ echo "${Y}[ !! ]${N} $*"; }
bad(){ echo "${R}[FAIL]${N} $*"; }
step(){ echo; echo "${B}== $* ==${N}"; }
TODO=()

THOR_ROOT="$HOME/thor-av-multiscanner"
THOR="$THOR_ROOT/thor"
APP="$THOR_ROOT/app"
VENV="$HOME/thorenv"
MDIR="$HOME/.mantis"
CLAMDB="$MDIR/clamdb"
mkdir -p "$MDIR" "$CLAMDB"

echo "${B}MANTIS tool installer${N}"
echo "Your Ubuntu password is needed once (nothing shows while you type it; press Enter after)."
if ! sudo -v; then bad "Could not get admin rights in Ubuntu (sudo)."; exit 1; fi
( while true; do sudo -n true; sleep 50; done ) 2>/dev/null & KEEP=$!
trap 'kill $KEEP 2>/dev/null' EXIT

# ------------------------------------------------------------------ 1. packages
step "1/6 Unpacking tools and ClamAV"
echo "Updating Ubuntu's package list (progress below)..."
if ! timeout 600 sudo apt-get update 2>&1 | tee /tmp/mantis_apt.log | grep --line-buffered -E "^(Get|Hit|Err|Fetched|Reading)"; then :; fi
if grep -qE "^(Err|W: Failed|E: )" /tmp/mantis_apt.log; then warn "Some package servers could not be reached (office network/proxy?). Continuing..."; fi
PKGS="p7zip-full innoextract msitools cabextract clamav python3-venv python3-pip git curl"
echo "Installing tools (progress below)..."
if sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y $PKGS 2>&1 | tee -a /tmp/mantis_apt.log | grep --line-buffered -E "^(Get|Unpacking|Setting up|E: )"; \
   [ "${PIPESTATUS[0]}" = 0 ]; then
  ok "7-Zip, innoextract, msiextract, cabextract, ClamAV, git installed"
else
  bad "Some packages failed to install (see /tmp/mantis_apt.log)"; TODO+=("Check the internet connection and run the installer again")
fi

# ------------------------------------------------------------------ 2. ClamAV signatures (no admin, no Program Files)
step "2/6 ClamAV virus signatures"
cat > "$MDIR/freshclam.conf" <<EOF
DatabaseDirectory $CLAMDB
DatabaseOwner $(id -un)
DatabaseMirror database.clamav.net
ConnectTimeout 60
ReceiveTimeout 600
EOF
if ls "$CLAMDB"/*.c[lv]d >/dev/null 2>&1; then
  freshclam --config-file="$MDIR/freshclam.conf" --datadir="$CLAMDB" --foreground >/tmp/mantis_freshclam.log 2>&1
  ok "Signatures updated (stored in $CLAMDB)"
else
  echo "Downloading signatures (about 300 MB, a few minutes; progress below)..."
  freshclam --config-file="$MDIR/freshclam.conf" --datadir="$CLAMDB" --foreground 2>&1 | tee /tmp/mantis_freshclam.log | grep --line-buffered -E "Downloading|Testing|updated|ERROR"
  if ls "$CLAMDB"/*.c[lv]d >/dev/null 2>&1; then
    ok "Signatures downloaded"
  else
    bad "Signature download failed (see /tmp/mantis_freshclam.log)"
    TODO+=("ClamAV signatures: run the installer again later (the ClamAV server sometimes limits downloads)")
  fi
fi

# ------------------------------------------------------------------ 3. Docker
step "3/6 Docker (needed by Thor)"
DOCKER_OK=0
if ! command -v docker >/dev/null 2>&1; then
  bad "docker command not found in Ubuntu"
  TODO+=("Docker Desktop > Settings > Resources > WSL integration > turn on Ubuntu > Apply & restart, then run this installer again")
elif docker info >/dev/null 2>&1; then
  ok "Docker is running"; DOCKER_OK=1
elif ! id -nG | grep -qw docker; then
  sudo usermod -aG docker "$USER"
  warn "Added you to the docker group"
  TODO+=("Close this window, open it again (double-click Install_MANTIS_Tools.bat) so the docker permission applies")
else
  bad "Docker is not running"
  TODO+=("Open Docker Desktop, wait for 'Engine running', then run this installer again")
fi

# ------------------------------------------------------------------ 4. Thor AV Multiscanner
step "4/6 Thor AV Multiscanner"
if [ ! -f "$THOR/thor.py" ]; then
  git clone -q https://github.com/lifka/thor-av-multiscanner.git "$THOR_ROOT" && ok "Thor downloaded" || { bad "Could not download Thor"; TODO+=("Thor download failed: check internet and rerun"); }
fi
if [ -f "$THOR/thor.py" ]; then
  python3 -c "import pefile" 2>/dev/null || pip3 install -q --break-system-packages --user pefile >/dev/null 2>&1 \
    || sudo apt-get install -y -qq python3-pefile >/dev/null 2>&1
  python3 -c "import pefile" 2>/dev/null && ok "Python library pefile present" || bad "pefile missing"
  # Python 3.12+ fix (no running event loop)
  if grep -q "loop = asyncio.get_event_loop()" "$THOR/thor.py"; then
    sed -i 's/^loop = asyncio.get_event_loop()/loop = asyncio.new_event_loop(); asyncio.set_event_loop(loop)/' "$THOR/thor.py"
    ok "Applied Python fix to thor.py"
  else
    ok "thor.py Python fix already in place"
  fi
  if [ "$DOCKER_OK" = 1 ]; then
    # only the engines ticked in MANTIS (default: all except Avira / Dr. Web / ZONER, which need paid licenses)
    WANT=$(python3 - "$THOR/docker_configuration.json" "$MDIR/config.json" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
try:
    sel = json.load(open(sys.argv[2])).get("thor_engines")
except Exception:
    sel = None
for a in cfg:
    if (sel is None and a["name"] not in ("Avira", "Dr. Web", "ZONER AntiVirus")) or (sel is not None and a["name"] in sel):
        print(a["image"])
PY
)
    need=0
    for img in $WANT; do
      [ -z "$(docker images -q "$img" 2>/dev/null)" ] && need=1
    done
    if [ "$need" = 1 ]; then
      echo "Downloading the antivirus engine images (several GB, can take 20+ minutes)..."
      for img in $WANT; do
        if [ -z "$(docker images -q "$img" 2>/dev/null)" ]; then
          echo "  downloading $img ..."; docker pull "$img" 2>&1 | grep --line-buffered -E "Status|Error|error" | tail -1
        fi
      done
      ok "Engine images done"
    else
      ok "All engine images present"
    fi
    echo "Updating engine signatures for the selected engines (can take 10-30 min)..."
    for img in $WANT; do
      echo "  updating $img ..."
      timeout 1800 docker run --name "mantis_upd_$$" "$img" update >/tmp/mantis_thor_update.log 2>&1 \
        && docker commit "mantis_upd_$$" "$img" >/dev/null 2>&1 && echo "    done" || echo "    (update failed, the engine still works with its old signatures)"
      docker rm -f "mantis_upd_$$" >/dev/null 2>&1
    done
    ok "Engine updates finished"
    # clean up containers left behind by Thor's own update (thor.py -u never removes them)
    n=0
    for img in $(grep -o '"image": *"[^"]*"' "$THOR/docker_configuration.json" | cut -d'"' -f4); do
      ids=$(docker ps -a -q --filter status=exited --filter ancestor="$img" 2>/dev/null)
      [ -n "$ids" ] && n=$((n + $(echo "$ids" | wc -l))) && docker rm $ids >/dev/null 2>&1
    done
    ok "Removed $n leftover stopped engine container(s)"
  else
    warn "Skipped engine images/updates until Docker works"
  fi
fi

# ------------------------------------------------------------------ 5. Thor web UI (for screenshots)
step "5/6 Thor web UI"
if [ -f "$APP/index.py" ]; then
  [ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
  "$VENV/bin/python" -c "import quart" 2>/dev/null || "$VENV/bin/pip" install -q quart pefile >/dev/null 2>&1
  "$VENV/bin/python" -c "import quart" 2>/dev/null && ok "Web UI environment ready" || bad "Could not install the web UI (quart)"
  mkdir -p "$APP/vault"
  # large uploads + longer timeouts
  if ! grep -q 'MAX_CONTENT_LENGTH' "$APP/index.py"; then
    sed -i 's/^app = Quart(__name__)$/app = Quart(__name__)\napp.config["MAX_CONTENT_LENGTH"] = 2 * 1024**3\napp.config["BODY_TIMEOUT"] = 900\napp.config["RESPONSE_TIMEOUT"] = 900/' "$APP/index.py"
  fi
  grep -q 'file.save(path)' "$APP/utils.py" 2>/dev/null && sed -i 's/file.save(path)/open(path, "wb").write(file.stream.read())/' "$APP/utils.py"
  if [ -f "$APP/templates/home.html" ] && ! grep -q 'timeout: 600000' "$APP/templates/home.html"; then
    sed -i 's/\.dropzone({/.dropzone({ timeout: 600000,/' "$APP/templates/home.html"
  fi
  ok "Web UI fixes in place"
else
  warn "Thor web UI folder not found (Thor download step failed?)"
fi

# ------------------------------------------------------------------ 6. Windows side
step "6/6 Windows tools"
PS=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
if [ -x "$PS" ] && "$PS" -NoProfile -Command 'exit 0' >/dev/null 2>&1; then ok "PowerShell reachable from Ubuntu"; else bad "Cannot run Windows programs from Ubuntu"; TODO+=("WSL interop is off: ask IT, or run 'wsl --update' in PowerShell"); fi
ls /mnt/c/ProgramData/Microsoft/Windows\ Defender/Platform/*/MpCmdRun.exe >/dev/null 2>&1 || [ -f "/mnt/c/Program Files/Windows Defender/MpCmdRun.exe" ] \
  && ok "Microsoft Defender found" || warn "Defender command-line scanner not found"
ls "/mnt/c/Program Files/SentinelOne/"*/SentinelCtl.exe >/dev/null 2>&1 && ok "SentinelOne agent found" || warn "SentinelOne agent not found on this PC"

echo
echo "${B}==============================================${N}"
if [ ${#TODO[@]} -eq 0 ]; then
  echo "${G}${B}All done.${N} Start MANTIS and click 'Setup check': everything should be green."
else
  echo "${Y}${B}Almost done. Still to do:${N}"
  for t in "${TODO[@]}"; do echo " - $t"; done
fi
echo
echo "Optional (makes VirusTotal / Sophos Intelix / SentinelOne automatic): add the keys in MANTIS > Settings."
