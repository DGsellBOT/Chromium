#!/data/data/com.termux/files/usr/bin/bash
# Browser Panel — one-command Termux (Android) install + run.
# Usage: curl -fsSL https://raw.githubusercontent.com/DGsellBOT/Chromium/main/install-termux.sh | bash
set -e
# Piped via curl | bash: never let apt/dpkg wait on a prompt nobody can see.
export DEBIAN_FRONTEND=noninteractive

echo "== Browser Panel (Termux) =="

# 1. Packages
pkg update -y || true
pkg install -y git python curl || true
pkg install -y x11-repo || true
# Some mirrors do not carry chromium; use the official Termux x11 repo.
echo "deb https://packages.termux.dev/apt/termux-x11 x11 main" \
  > "$PREFIX/etc/apt/sources.list.d/x11.list"
rm -f "$PREFIX/etc/apt/sources.list.d/x11.sources"
# Chromium dependencies live in the main repo; old/custom main mirrors
# cannot satisfy them, so use the official main repo too.
echo "deb https://packages.termux.dev/apt/termux-main stable main" \
  > "$PREFIX/etc/apt/sources.list.d/main.list"
rm -f "$PREFIX/etc/apt/sources.list.d/termux.sources" \
      "$PREFIX/etc/apt/sources.list.d/main.sources"
for f in "$PREFIX"/etc/apt/sources.list.d/adybag*.list; do
  [ -e "$f" ] && mv "$f" "$f.bak"
done
mkdir -p "$PREFIX/etc/apt/trusted.gpg.d"
curl -fsSL -o "$PREFIX/etc/apt/trusted.gpg.d/termux-autobuilds.gpg" \
  https://raw.githubusercontent.com/termux/termux-packages/master/packages/termux-keyring/termux-autobuilds.gpg || true
pkg update -y || true
# Old packages from the previous mirror break new dependencies
# (e.g. ffmpeg needs libssl.so.4); upgrade everything first.
pkg upgrade -y || true
# A previous half-finished install can leave packages unconfigured
# (seen live 2026-12-15: ffmpeg/pipewire/chromium stuck because the old
# openssl lacked libssl.so.4). After the upgrade, repair that state
# before asking for chromium, or dpkg fails the same way again.
apt-get install -f -y || true
dpkg --configure -a || true
# Force the libraries that were mismatched on this phone (ffmpeg/libglslang
# need a newer libc++; old openssl lacked libssl.so.4).
apt-get install -y --only-upgrade libc++ openssl libglslang ffmpeg pipewire || true
pkg install -y chromium || true
apt-get install -f -y || true
dpkg --configure -a || true
# pipewire/ffmpeg configure can still fail on some phones while the
# chromium binary itself works fine; that is enough for the panel.
if chromium-browser --version >/dev/null 2>&1; then
  echo "Chromium OK: $(chromium-browser --version)"
elif chromium --version >/dev/null 2>&1; then
  echo "Chromium OK: $(chromium --version)"
else
  echo
  echo "Chromium chala nahi. Ye jaankari bhejo:"
  uname -m
  chromium-browser --version || true
  apt-cache search chromium || true
  exit 1
fi
echo "Packages ready."

# 2. Code (clone or update)
cd "$HOME"
if [ -d Chromium/.git ]; then
  cd Chromium && git pull --ff-only >/dev/null 2>&1 || true
else
  git clone https://github.com/DGsellBOT/Chromium.git
  cd Chromium
fi
echo "Code ready: $HOME/Chromium"

# 3. Python dependency (psutil does not build on Android; app has a fallback)
pip install --quiet "aiohttp>=3.9"
echo "Python dependency ready."

# 4. Config (ask once, read from terminal even when piped)
if [ ! -f config.json ]; then
  echo
  echo "Telegram bot setup (create a bot with @BotFather first)."
  read -rp "Telegram bot token: " BOT_TOKEN < /dev/tty
  read -rp "Your Telegram admin ID (numeric): " ADMIN_ID < /dev/tty
  read -rp "Max Chromium sessions at one time [3]: " MAX_SESSIONS < /dev/tty
  MAX_SESSIONS="${MAX_SESSIONS:-3}"
  CHROME_PATH="$(command -v chromium-browser || command -v chromium)"
  umask 077
  cat > config.json <<JSON
{
  "bot_token": "${BOT_TOKEN}",
  "admin_id": ${ADMIN_ID},
  "api_port": 8080,
  "max_sessions": ${MAX_SESSIONS},
  "pool_size": 1,
  "idle_timeout": 600,
  "chrome_bin": "${CHROME_PATH}",
  "maintenance": false,
  "public_url": "",
  "cloudflare": {}
}
JSON
  chmod 600 config.json
  echo "Config saved."
fi

# 5. Keep phone awake + run
termux-wake-lock 2>/dev/null || true
echo
echo "Starting Browser Panel... send /start to your Telegram bot."
echo "Local API: http://localhost:8080  (Ctrl+C to stop)"
exec python app.py
