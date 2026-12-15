#!/usr/bin/env bash
# Browser Panel — one-command install.
# Usage:  bash install.sh
set -euo pipefail
cd "$(dirname "$0")"
DIR="$(pwd)"

echo "== Browser Panel install =="
IS_TERMUX=0
case "${PREFIX:-}" in *com.termux*) IS_TERMUX=1;; esac
if [ "$(uname -o 2>/dev/null)" = "Android" ]; then IS_TERMUX=1; fi
if [ "$IS_TERMUX" = "1" ]; then echo "Termux detected."; fi

# 1. Python + venv
if ! command -v python3 >/dev/null; then
  echo "python3 not found. Install it first (e.g. sudo apt install python3 python3-venv)."
  exit 1
fi
if [ ! -d venv ]; then
  python3 -m venv venv
fi
./venv/bin/pip install --quiet --upgrade pip
if [ "$IS_TERMUX" = "1" ]; then
  ./venv/bin/pip install --quiet "aiohttp>=3.9"
else
  ./venv/bin/pip install --quiet -r requirements.txt
fi
echo "Python dependencies installed."

# 2. chrome-headless-shell (Chrome for Testing)
if [ "$IS_TERMUX" = "1" ]; then
  if ! command -v chromium >/dev/null && ! command -v chromium-browser >/dev/null; then
    echo "Chromium not found. Run: pkg install x11-repo tur-repo && pkg update && pkg install chromium"
    echo "Then run install.sh again."
    exit 1
  fi
  echo "Using Termux chromium: $(command -v chromium-browser || command -v chromium)"
elif [ ! -x chrome/chrome-headless-shell ]; then
  echo "Downloading chrome-headless-shell ..."
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) PLAT="linux64" ;;
    aarch64|arm64) PLAT="linux-arm64" ;;
    *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
  esac
  VERSION="$(python3 - <<'PY'
import json, urllib.request
url = ("https://googlechromelabs.github.io/chrome-for-testing/"
       "last-known-good-versions-with-downloads.json")
data = json.load(urllib.request.urlopen(url, timeout=30))
print(data["channels"]["Stable"]["version"])
PY
)"
  echo "Chrome version: $VERSION"
  mkdir -p chrome-tmp
  curl -fsSL -o chrome-tmp/chrome.zip \
    "https://storage.googleapis.com/chrome-for-testing-public/${VERSION}/${PLAT}/chrome-headless-shell-${PLAT}.zip"
  python3 -c "import zipfile; zipfile.ZipFile('chrome-tmp/chrome.zip').extractall('chrome-tmp')"
  rm -rf chrome
  mv "chrome-tmp/chrome-headless-shell-${PLAT}" chrome
  rm -rf chrome-tmp
  chmod +x chrome/chrome-headless-shell
fi
echo "Chromium ready."

# 3. Config (ask once)
if [ ! -f config.json ]; then
  echo
  echo "Telegram bot setup (create a bot with @BotFather first)."
  read -rp "Telegram bot token: " BOT_TOKEN
  read -rp "Your Telegram admin ID (numeric): " ADMIN_ID
  read -rp "API port [8080]: " API_PORT
  API_PORT="${API_PORT:-8080}"
  read -rp "Max Chromium sessions at one time [10]: " MAX_SESSIONS
  MAX_SESSIONS="${MAX_SESSIONS:-10}"
  umask 077
  cat > config.json <<EOF
{
  "bot_token": "${BOT_TOKEN}",
  "admin_id": ${ADMIN_ID},
  "api_port": ${API_PORT},
  "max_sessions": ${MAX_SESSIONS},
  "pool_size": $([ "$IS_TERMUX" = "1" ] && echo 1 || echo 2),
  "chrome_bin": "$([ "$IS_TERMUX" = "1" ] && command -v chromium-browser || command -v chromium || echo "")",
  "idle_timeout": 600,
  "maintenance": false,
  "public_url": "",
  "cloudflare": {}
}
EOF
  chmod 600 config.json
  echo "Config saved (chmod 600)."
fi

# 4. systemd service when available
if command -v systemctl >/dev/null && [ -d /etc/systemd/system ]; then
  sed "s|__DIR__|${DIR}|g; s|__USER__|$(whoami)|g" \
    browser-panel.service > /tmp/browser-panel.service
  if sudo cp /tmp/browser-panel.service /etc/systemd/system/ 2>/dev/null; then
    sudo systemctl daemon-reload
    sudo systemctl enable --now browser-panel
    echo "Service installed and started: browser-panel"
    echo "Logs: journalctl -u browser-panel -f"
  else
    echo "Could not install systemd service (no sudo?). Run manually:"
    echo "  cd ${DIR} && ./venv/bin/python app.py"
  fi
else
  echo "systemd not available. Run manually:"
  echo "  cd ${DIR} && ./venv/bin/python app.py"
fi

echo
echo "Done. Open your Telegram bot and send /start — only the admin ID"
echo "gets a reply; everyone else gets silence."
echo "Local API: http://localhost:$(python3 -c "import json;print(json.load(open('config.json'))['api_port'])" 2>/dev/null || echo 8080)"
