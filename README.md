# Browser Panel

Self-hosted Chromium browser sessions on your own machine/VPS, controlled
from an **admin-only Telegram bot**. The bot answers only the configured
admin ID — every other user gets complete silence.

## One-command install

```bash
bash install.sh
```

It will:

1. Create a Python venv and install dependencies (`aiohttp`, `psutil`).
2. Download `chrome-headless-shell` (Chrome for Testing, stable).
3. Ask for your **Telegram bot token** (create one with @BotFather),
   your **admin Telegram ID**, API port (default 8080) and max sessions.
4. Save `config.json` with `chmod 600`.
5. Install and start a systemd service (`browser-panel`) when available.
   Without systemd it prints the manual run command:
   `./venv/bin/python app.py`

Then open your bot in Telegram and send `/start`.

## Admin panel (Telegram buttons)

The panel is a persistent, colourful reply keyboard under the message
box (most-used actions on the top rows, less-used below; `/start` or
`/panel` shows it). Sub-menus still use inline buttons where picking
one item from a list is needed.

- **Status** — browser on/off, sessions active/max, pool ready, RAM
  total/free, CPU, local API address, public URL, requests today.
- **Start / Stop / Restart browser.**
- **Sessions** — list live sessions with URL + RAM, kill one or all.
- **Quantity** — set how many Chromium sessions may run at one time.
- **API keys** — create (shown once, stored hashed), list, revoke.
  Per key: session limit, daily request limit, expiry days.
- **Test page** — send a URL, bot loads it and returns a screenshot.
- **RAM Check** — send a target URL; bot opens it in a fresh session and
  reports load time, RAM used, peak RAM, CPU, page size and a screenshot.
  The session is closed automatically after the check.
- **Smart Suggestion** — send a target URL; bot measures one session's
  peak RAM, reads machine total/free RAM and CPU cores, shows the maths
  and suggests how many sessions to keep, with a one-tap
  "set this quantity" button.
- **Connect Cloudflare** — guided flow (below) that gives the local API a
  public HTTPS base URL. **Disconnect** removes it again.
- **Maintenance mode** — pause new sessions (running ones keep going).
- **Logs** — last error lines.
- **Alerts** — bot messages the admin if the browser is off or RAM is low.
- **Usage report** — per API key: requests, sessions, /api/run by action,
  errors, approx session-minutes and last used, for today, the last
  7 days and all-time. A daily report is sent to the admin at a
  configurable time (default 21:30, can be turned off in the panel).
- **Speed & queue** — warm pool size (pre-launched ready sessions,
  default 2, recycled after 15 min), queue timeout (default 30s;
  0 = no queue, immediate 429) and low-RAM threshold settings.
  When sessions are full, requests wait in a fair FIFO queue instead
  of failing at once. A watchdog replaces dead/hung sessions and
  refills the pool, and a health check every minute closes the
  oldest idle sessions when free RAM falls below the threshold.
  Recovery and low-RAM events alert the admin (rate-limited).

## Local API

Base URL: `http://localhost:8080` (or your public URL after connecting
Cloudflare). Every call needs the `X-API-Key` header.

```bash
# health
curl http://localhost:8080/health

# load a page, get text
curl -X POST http://localhost:8080/api/run \
  -H "X-API-Key: YOUR_API_KEY" -H "Content-Type: application/json" \
  -d '{"action":"text","url":"https://example.com"}'

# actions: "text" | "screenshot" (base64 PNG) | "eval" (with "script")

# create a session (returns a CDP websocket URL)
curl -X POST http://localhost:8080/sessions -H "X-API-Key: YOUR_API_KEY"
# -> {"ok":true,"id":"...","ws_url":"ws://localhost:8080/sessions/<id>/cdp"}

curl http://localhost:8080/sessions -H "X-API-Key: YOUR_API_KEY"
curl -X DELETE http://localhost:8080/sessions/<id> -H "X-API-Key: YOUR_API_KEY"
```

Connect any CDP client (Puppeteer/Playwright `connectOverCDP`-style raw
websocket, or plain websocket messages) to `ws_url` with the same
`X-API-Key` header (or `?api_key=YOUR_API_KEY`).

When the session limit is reached the API returns **429** with a clear
error (no queue). Idle sessions auto-close after `idle_timeout` seconds
(default 600).

## Connect Cloudflare (public URL)

The API runs on localhost. To reach it from outside, use the bot's
**Connect Cloudflare** button:

1. In Cloudflare dashboard → My Profile → API Tokens, create a token with
   **only** these permissions:
   - Account → **Cloudflare Tunnel → Edit**
   - Zone → **DNS → Edit** (only the zone you will use)
2. Tap **Connect Cloudflare** in the bot, send the token, your Cloudflare
   **Account ID**, and the hostname (e.g. `browser.example.com`; the domain
   must be in that Cloudflare account).
3. The bot creates a named tunnel, points it at `http://localhost:<port>`,
   creates the proxied DNS record, downloads and runs `cloudflared`, and
   shows the public base URL in the panel.
4. **Disconnect Cloudflare** stops the tunnel and deletes the DNS record
   and tunnel. Localhost keeps working.

## Safety notes

- Bot token, Cloudflare token and config live in `config.json`
  (`chmod 600`); API keys are stored **hashed** in `keys.json` and shown
  to the admin once at creation. Keep keys in backend code only — never
  in a website or app.
- SSRF protection: target URLs resolving to private/localhost/metadata
  addresses are refused.
- The API binds to `127.0.0.1` only; public access happens solely through
  the Cloudflare Tunnel you connect.
- Sizing: one session typically uses 100–250 MB RAM depending on the site
  (use RAM Check / Smart Suggestion to measure yours). 10 sessions ≈
  2–3 GB RAM headroom recommended.

## Files

- `app.py` — the whole app (API + sessions + Telegram bot + tunnel).
- `install.sh` — one-command install.
- `requirements.txt` — Python dependencies.
- `browser-panel.service` — systemd unit template.
- `config.json`, `keys.json`, `state.json` — created at runtime (secrets
  chmod 600). Do not share these.

## Cookies, device profiles, proxies (v2)

### Cookies — save/load login state
- Bot **Cookies** button: save cookies from a live session under a name,
  list saved profiles (name + cookie count + domains only — values are
  never shown), load a profile into a new session, delete a profile.
- API: `POST /sessions {"cookie_profile":"instagram-login"}` and
  `POST /api/run {..., "cookie_profile":"instagram-login"}` start already
  logged in. `GET /cookie-profiles`, `POST /cookie-profiles
  {"name":"...","session_id":"..."}` (save from a live session),
  `DELETE /cookie-profiles/<name>`.
- Stored in `cookies.json` (chmod 600). Treat it like a password file.

### Device profiles
Built in: `desktop` 1920x1080, `laptop` 1366x768, `tablet` 820x1180
(touch), `mobile` 390x844 (touch, mobile UA), `small_mobile` 360x740.
- Bot **Device** button sets the default profile.
- Per session: `POST /sessions {"device":"mobile"}` or
  `POST /api/run {..., "device":"mobile"}`. Unknown names return 400
  listing the valid ones. `GET /devices` lists profiles + default.

### Proxies — connect your provider
Your proxy provider's API key and base URL live with the provider, so the
bot asks you for them:
1. Bot **Proxies** button → **Connect proxy provider**.
2. Send the provider **base URL** (e.g. `https://api.example-proxies.com`).
3. Send the provider **API key**. It is stored only on this machine in
   `proxies.json` (chmod 600), shown in the panel masked (`...1234`),
   and never echoed back in chat.
4. The bot fetches your proxies. It tries `GET {base}/proxies`,
   `GET {base}/api/proxies`, `GET {base}/list` and the base URL itself,
   with `X-API-Key` and `Authorization: Bearer` headers, and accepts a
   JSON list of `"host:port"` / `"user:pass@host:port"` strings, objects
   with `host`/`port`/`username`/`password` fields, a JSON object wrapping
   such a list (`proxies`/`data`/`list`/`result`/`items`), or plain-text
   lines. If none of that works it tells you exactly what it tried and
   lets you paste proxies manually (one per line) instead.
- Panel also has **Refresh**, **Test proxies** (connects through a sample
  and reports working count + fastest), **Add manually**, **List**
  (passwords masked), per-proxy **Delete**, and **Disconnect** (forgets
  key, base URL and proxies).
- Use in API: `POST /sessions {"proxy":"auto"}` (round-robin over working
  proxies), `{"proxy":"none"}`, or a proxy id/index from the list; same
  field on `POST /api/run`. Authenticated proxies work — credentials are
  handled by a local relay and never appear in Chrome's arguments, logs
  or chat.

## Docker (one command)

```bash
cp .env.example .env   # put BOT_TOKEN and ADMIN_ID inside
docker compose up -d --build
```

Then send /start to your Telegram bot. API: http://localhost:8080
Logs: `docker compose logs -f` · Stop: `docker compose down`
Data (config, keys, cookies, usage) lives in the `panel-data` volume.

## Lite mode — shared Chromium, isolated users

One Chromium process now serves several users at once. Each API session is
an isolated browser context inside a shared Chromium: own tabs, own
cookies/login, own storage, and its own proxy (per-context `proxyServer`;
authenticated proxies still go through the local relay, so credentials
never appear in Chrome's arguments or logs). This cuts RAM per session
without cutting quality or quantity — measured locally with 4 sessions on
example.com: 433 MB PSS total the old one-browser-per-user way vs 261 MB
shared (about 108 MB → 65 MB per session).

- **Cap:** `contexts_per_browser` in config (default **5**), changeable in
  the bot under **Speed & queue → Set contexts per browser**. When a
  Chromium is full, the next session starts another Chromium. Quantity
  (max sessions) is unchanged.
- **Status** in the bot and `GET /health` show browsers + contexts.
- Lite flags cap disk/media cache and disable extensions, GPU, sync and
  background networking. `--single-process` is deliberately NOT used.
- An empty Chromium closes itself after a short grace period (one warm
  browser is kept while the warm pool is on). If a shared Chromium
  crashes, its sessions are marked gone, the watchdog replaces the
  browser, refills the pool and alerts the admin.
- **Shared-crash caveat:** users sharing one Chromium share its fate — if
  that process dies, up to `contexts_per_browser` sessions drop together.
  Lower the cap for more isolation, raise it for more RAM saving.
- **CDP scoping limit:** the `ws_url` you get is the page-target websocket
  for your own tab, proxied through the panel. It controls your context's
  tab; it is not a browser-level connection. CDP itself has no hard
  per-context permission wall, so treat API keys as trusted — a key holder
  with raw CDP should be someone you trust with the browser.
