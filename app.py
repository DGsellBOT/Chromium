#!/usr/bin/env python3
"""Browser Panel — self-hosted Chromium sessions with an admin-only Telegram bot.

One process runs everything:
  * a local HTTP API (default http://localhost:8080) guarded by API keys
  * one chrome-headless-shell process per browser session
  * a Telegram bot that ONLY answers the configured admin ID

Secrets live in config.json / keys.json (chmod 600, keys stored hashed).
Nothing secret is ever logged.
"""
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid

import aiohttp
try:
    import psutil
except Exception:  # Termux/Android: psutil cannot build; use /proc fallback
    class _Mem:
        def __init__(self, total, available):
            self.total = total
            self.available = available

    class _MemInfo:
        def __init__(self, rss):
            self.rss = rss

    class _Proc:
        def __init__(self, pid):
            self.pid = pid

        def memory_info(self):
            try:
                with open(f"/proc/{self.pid}/status") as f:
                    for line in f:
                        if line.startswith("VmRSS:"):
                            return _MemInfo(int(line.split()[1]) * 1024)
            except Exception:
                pass
            return _MemInfo(0)

        def children(self, recursive=True):
            kids = []
            try:
                for name in os.listdir("/proc"):
                    if not name.isdigit():
                        continue
                    try:
                        with open(f"/proc/{name}/stat") as f:
                            ppid = int(f.read().rsplit(")", 1)[1].split()[1])
                        if ppid == self.pid:
                            kids.append(_Proc(int(name)))
                    except Exception:
                        pass
            except Exception:
                pass
            if recursive:
                out = list(kids)
                for k in kids:
                    out.extend(k.children(recursive=True))
                return out
            return kids

        def cpu_percent(self, interval=0):
            return 0.0

    class _PsutilFallback:
        Process = _Proc

        @staticmethod
        def virtual_memory():
            total = available = 0
            try:
                with open("/proc/meminfo") as f:
                    for line in f:
                        if line.startswith("MemTotal:"):
                            total = int(line.split()[1]) * 1024
                        elif line.startswith("MemAvailable:"):
                            available = int(line.split()[1]) * 1024
            except Exception:
                pass
            return _Mem(total, available or total)

        @staticmethod
        def cpu_percent(interval=0):
            try:
                load = os.getloadavg()[0]
                cores = os.cpu_count() or 1
                return round(min(100.0, load / cores * 100), 1)
            except Exception:
                return 0.0

        @staticmethod
        def cpu_count():
            return os.cpu_count() or 1

    psutil = _PsutilFallback()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("BP_CONFIG", os.path.join(BASE_DIR, "config.json"))
KEYS_PATH = os.environ.get("BP_KEYS", os.path.join(BASE_DIR, "keys.json"))
STATE_PATH = os.environ.get("BP_STATE", os.path.join(BASE_DIR, "state.json"))
COOKIES_PATH = os.environ.get("BP_COOKIES", os.path.join(BASE_DIR, "cookies.json"))
PROXIES_PATH = os.environ.get("BP_PROXIES", os.path.join(BASE_DIR, "proxies.json"))
USAGE_PATH = os.environ.get("BP_USAGE", os.path.join(BASE_DIR, "usage.json"))


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def now():
    return int(time.time())


def today_str():
    return time.strftime("%Y-%m-%d", time.localtime())


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data, private=False):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    if private:
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    if private:
        os.chmod(path, 0o600)


def hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def mb(nbytes):
    return round(nbytes / (1024 * 1024), 1)


# --------------------------------------------------------------------------- #
# SSRF protection
# --------------------------------------------------------------------------- #
class Refused(Exception):
    pass


async def check_url_allowed(url):
    """Refuse non-http(s) and any URL resolving to a private/local address."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise Refused("Only http/https URLs are allowed.")
    host = parsed.hostname
    if not host:
        raise Refused("URL has no host.")
    if host.lower() in ("localhost",) or host.lower().endswith(".local"):
        raise Refused("Local addresses are blocked.")
    try:
        infos = await asyncio.get_event_loop().getaddrinfo(host, None)
    except Exception:
        raise Refused("Could not resolve host.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip in ipaddress.ip_network("198.18.0.0/15"):
            continue  # benchmarking range; some proxy DNS uses it as fake-IP
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise Refused("Private/local addresses are blocked.")
    return url


# --------------------------------------------------------------------------- #
# config / keys / state
# --------------------------------------------------------------------------- #
class Store:
    def __init__(self):
        self.config = {
            "bot_token": "",
            "admin_id": 0,
            "api_port": 8080,
            "max_sessions": 10,
            "pool_size": 2,
            "idle_timeout": 600,
            "chrome_bin": os.path.join(BASE_DIR, "chrome", "chrome-headless-shell"),
            "maintenance": False,
            "public_url": "",
            "cloudflare": {},
            "default_device": "desktop",
            "queue_timeout": 30,
            "pool_max_age": 900,
            "low_ram_mb": 512,
            "usage_report_time": "21:30",
            "usage_report_enabled": True,
            "contexts_per_browser": 5,
        }
        self.config.update(load_json(CONFIG_PATH, {}))
        if not self.config.get("chrome_bin"):
            self.config["chrome_bin"] = os.path.join(
                BASE_DIR, "chrome", "chrome-headless-shell")
        # environment overrides (used for testing / containers)
        if os.environ.get("BP_BOT_TOKEN"):
            self.config["bot_token"] = os.environ["BP_BOT_TOKEN"]
        if os.environ.get("BP_ADMIN_ID"):
            self.config["admin_id"] = int(os.environ["BP_ADMIN_ID"])
        if os.environ.get("BP_PORT"):
            self.config["api_port"] = int(os.environ["BP_PORT"])
        if os.environ.get("CHROME_BIN"):
            self.config["chrome_bin"] = os.environ["CHROME_BIN"]
        if os.environ.get("BP_MAX_SESSIONS"):
            self.config["max_sessions"] = int(os.environ["BP_MAX_SESSIONS"])
        if os.environ.get("BP_POOL_SIZE"):
            self.config["pool_size"] = int(os.environ["BP_POOL_SIZE"])
        if os.environ.get("BP_CONTEXTS_PER_BROWSER"):
            self.config["contexts_per_browser"] = int(
                os.environ["BP_CONTEXTS_PER_BROWSER"])
        if os.environ.get("BP_QUEUE_TIMEOUT"):
            self.config["queue_timeout"] = float(os.environ["BP_QUEUE_TIMEOUT"])
        self.keys = load_json(KEYS_PATH, [])
        self.cookie_profiles = load_json(COOKIES_PATH, {})
        self.proxy_data = load_json(PROXIES_PATH,
                                    {"provider": {}, "proxies": []})
        self.state = load_json(STATE_PATH, {"requests_day": today_str(),
                                            "requests_today": 0})
        self.usage = load_json(USAGE_PATH, {"days": {}, "totals": {},
                                            "last_daily_report": ""})
        self.usage.setdefault("days", {})
        self.usage.setdefault("totals", {})
        self._prune_usage()

    def save_config(self):
        save_json(CONFIG_PATH, self.config, private=True)

    def save_keys(self):
        save_json(KEYS_PATH, self.keys, private=True)

    def save_state(self):
        save_json(STATE_PATH, self.state)

    def count_request(self):
        if self.state.get("requests_day") != today_str():
            self.state = {"requests_day": today_str(), "requests_today": 0}
        self.state["requests_today"] += 1
        self.save_state()

    # -- usage tracking (per API key, persisted, 7 days kept) ------------- #
    def _prune_usage(self):
        days = sorted(self.usage.get("days", {}))
        for d in days[:-7]:
            del self.usage["days"][d]

    def save_usage(self):
        self._prune_usage()
        save_json(USAGE_PATH, self.usage, private=True)

    @staticmethod
    def _blank_usage():
        return {"requests": 0, "sessions": 0, "run": {}, "errors": 0,
                "last_used": None, "session_minutes": 0.0}

    def usage_record(self, rec, kind="request", action=None, error=False,
                     session_minutes=0.0):
        if not rec:
            return
        kid = rec["id"] if isinstance(rec, dict) else str(rec)
        day = self.usage["days"].setdefault(today_str(), {})
        for bucket in (day.setdefault(kid, self._blank_usage()),
                       self.usage["totals"].setdefault(kid,
                                                        self._blank_usage())):
            if kind == "request":
                bucket["requests"] += 1
            elif kind == "session":
                bucket["sessions"] += 1
            elif kind == "run":
                act = action or "text"
                bucket["run"][act] = bucket["run"].get(act, 0) + 1
            if error:
                bucket["errors"] += 1
            if session_minutes:
                bucket["session_minutes"] = round(
                    bucket.get("session_minutes", 0) + session_minutes, 3)
            bucket["last_used"] = now()
        self.save_usage()

    def usage_add_minutes(self, key_id, minutes):
        if not key_id or minutes <= 0:
            return
        if not any(k["id"] == key_id for k in self.keys):
            return
        self.usage_record(key_id, kind="minutes",
                          session_minutes=minutes)

    def _key_label(self, key_id):
        for rec in self.keys:
            if rec["id"] == key_id:
                return f"{rec['name']} ({rec['prefix']}...)"
        return key_id[:8]

    @staticmethod
    def _usage_line(label, u):
        run = u.get("run", {})
        run_txt = ", ".join(f"{k}:{v}" for k, v in sorted(run.items())) or "-"
        last = (time.strftime("%d %b %H:%M",
                              time.localtime(u["last_used"]))
                if u.get("last_used") else "never")
        return (f"{label}: requests {u.get('requests',0)}, "
                f"sessions {u.get('sessions',0)}, run [{run_txt}], "
                f"errors {u.get('errors',0)}, "
                f"session-min {round(u.get('session_minutes',0),1)}, "
                f"last {last}")

    def usage_report_text(self):
        today = today_str()
        day = self.usage.get("days", {}).get(today, {})
        lines = [f"Usage report — today ({today})"]
        if day:
            for kid, u in sorted(day.items()):
                lines.append(self._usage_line(self._key_label(kid), u))
        else:
            lines.append("No API usage today.")
        tot_req = sum(u.get("requests", 0) for u in day.values())
        tot_sess = sum(u.get("sessions", 0) for u in day.values())
        tot_err = sum(u.get("errors", 0) for u in day.values())
        lines.append(f"Today total: requests {tot_req}, sessions {tot_sess}, "
                     f"errors {tot_err}")
        lines.append("")
        lines.append("Last 7 days:")
        for d in sorted(self.usage.get("days", {}))[-7:]:
            du = self.usage["days"][d]
            lines.append(
                f"{d}: requests {sum(u.get('requests',0) for u in du.values())}, "
                f"sessions {sum(u.get('sessions',0) for u in du.values())}, "
                f"errors {sum(u.get('errors',0) for u in du.values())}, "
                f"session-min {round(sum(u.get('session_minutes',0) for u in du.values()),1)}")
        lines.append("")
        lines.append("All-time totals:")
        totals = self.usage.get("totals", {})
        if totals:
            for kid, u in sorted(totals.items()):
                lines.append(self._usage_line(self._key_label(kid), u))
        else:
            lines.append("None yet.")
        return "\n".join(lines)


    # -- cookie profiles (values never logged or shown) ------------------- #
    def save_cookie_profiles(self):
        save_json(COOKIES_PATH, self.cookie_profiles, private=True)

    def cookie_profile_info(self):
        out = []
        for name, rec in sorted(self.cookie_profiles.items()):
            cookies = rec.get("cookies", [])
            out.append({"name": name, "cookies": len(cookies),
                        "domains": len({c.get("domain", "") for c in cookies}),
                        "created": rec.get("created")})
        return out

    # -- proxies (credentials never logged or shown in full) --------------- #
    def save_proxies(self):
        save_json(PROXIES_PATH, self.proxy_data, private=True)

    def proxy_list(self):
        return self.proxy_data.get("proxies", [])

    def masked_proxy(self, p):
        auth = ""
        if p.get("username"):
            auth = p["username"][:2] + "***@"
        return f"{p.get('scheme','http')}://{auth}{p['host']}:{p['port']}"

    # -- API keys ---------------------------------------------------------- #
    def create_key(self, name="key", session_limit=None, daily_limit=None,
                   expiry_days=None):
        plain = "bp_" + secrets.token_urlsafe(32)
        rec = {
            "id": uuid.uuid4().hex[:8],
            "name": name,
            "hash": hash_key(plain),
            "prefix": plain[:10],
            "created": now(),
            "expires": now() + expiry_days * 86400 if expiry_days else None,
            "session_limit": session_limit,
            "daily_limit": daily_limit,
            "used_day": today_str(),
            "used_today": 0,
            "revoked": False,
        }
        self.keys.append(rec)
        self.save_keys()
        return plain, rec

    def find_key(self, plain):
        if not plain:
            return None
        h = hash_key(plain)
        for rec in self.keys:
            if rec["hash"] == h and not rec.get("revoked"):
                if rec.get("expires") and now() > rec["expires"]:
                    return None
                return rec
        return None

    def key_daily_ok(self, rec):
        if rec.get("used_day") != today_str():
            rec["used_day"] = today_str()
            rec["used_today"] = 0
        if rec.get("daily_limit") and rec["used_today"] >= rec["daily_limit"]:
            return False
        rec["used_today"] += 1
        self.save_keys()
        return True

    def revoke_key(self, key_id):
        for rec in self.keys:
            if rec["id"] == key_id:
                rec["revoked"] = True
                self.save_keys()
                return True
        return False


# --------------------------------------------------------------------------- #
# device profiles
# --------------------------------------------------------------------------- #
MOBILE_UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
             "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
             "Mobile/15E148 Safari/604.1")
TABLET_UA = ("Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) "
             "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
             "Mobile/15E148 Safari/604.1")
DESKTOP_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0.0.0 Safari/537.36")

DEVICE_PROFILES = {
    "desktop":      {"width": 1920, "height": 1080, "mobile": False,
                     "touch": False, "ua": DESKTOP_UA, "scale": 1},
    "laptop":       {"width": 1366, "height": 768, "mobile": False,
                     "touch": False, "ua": DESKTOP_UA, "scale": 1},
    "tablet":       {"width": 820, "height": 1180, "mobile": True,
                     "touch": True, "ua": TABLET_UA, "scale": 2},
    "mobile":       {"width": 390, "height": 844, "mobile": True,
                     "touch": True, "ua": MOBILE_UA, "scale": 3},
    "small_mobile": {"width": 360, "height": 740, "mobile": True,
                     "touch": True, "ua": MOBILE_UA, "scale": 3},
}


def resolve_device(name, store=None):
    if not name:
        name = (store.config.get("default_device") if store else None) \
            or "desktop"
    key = str(name).strip().lower().replace(" ", "_").replace("-", "_")
    if key not in DEVICE_PROFILES:
        raise Refused("Unknown device '" + str(name) + "'. Valid devices: "
                      + ", ".join(DEVICE_PROFILES))
    return key, DEVICE_PROFILES[key]


async def apply_device(cdp, profile):
    await cdp.call("Emulation.setDeviceMetricsOverride", {
        "width": profile["width"], "height": profile["height"],
        "screenWidth": profile["width"], "screenHeight": profile["height"],
        "deviceScaleFactor": profile["scale"], "mobile": profile["mobile"]})
    await cdp.call("Emulation.setTouchEmulationEnabled",
                   {"enabled": bool(profile["touch"])})
    await cdp.call("Emulation.setUserAgentOverride", {
        "userAgent": profile["ua"],
        "platform": "iPhone" if profile["mobile"] else "Win32",
        "userAgentMetadata": {
            "brands": [{"brand": "Chromium", "version": "131"}],
            "fullVersion": "131.0.0.0",
            "platform": "iOS" if profile["mobile"] else "Windows",
            "platformVersion": "17.0" if profile["mobile"] else "15.0.0",
            "architecture": "", "model": "iPhone" if profile["mobile"] else "",
            "mobile": bool(profile["mobile"])}})


# --------------------------------------------------------------------------- #
# proxies: parsing, provider fetch, testing, auth relay
# --------------------------------------------------------------------------- #
def parse_proxy_entry(entry):
    """Accept 'host:port', 'user:pass@host:port', 'scheme://...',
    'host:port:user:pass', or dicts with host/port/username/password."""
    if isinstance(entry, dict):
        host = entry.get("host") or entry.get("ip") or entry.get("address")
        port = entry.get("port")
        if not host or not port:
            # maybe a url field
            for field in ("url", "proxy", "endpoint"):
                if entry.get(field):
                    return parse_proxy_entry(str(entry[field]))
            return None
        return {"id": uuid.uuid4().hex[:8],
                "scheme": entry.get("scheme") or entry.get("protocol") or "http",
                "host": str(host), "port": int(port),
                "username": entry.get("username") or entry.get("user") or "",
                "password": entry.get("password") or entry.get("pass") or "",
                "source": "provider", "working": None, "latency_ms": None}
    text = str(entry).strip()
    if not text:
        return None
    scheme = "http"
    if "://" in text:
        scheme, text = text.split("://", 1)
    username = password = ""
    if "@" in text:
        creds, text = text.rsplit("@", 1)
        if ":" in creds:
            username, password = creds.split(":", 1)
        else:
            username = creds
        username = urllib.parse.unquote(username)
        password = urllib.parse.unquote(password)
    parts = text.split(":")
    if len(parts) == 2:
        host, port = parts
    elif len(parts) == 4 and not username:
        host, port, username, password = parts
    else:
        return None
    try:
        port = int(port)
    except ValueError:
        return None
    return {"id": uuid.uuid4().hex[:8], "scheme": scheme, "host": host,
            "port": port, "username": username, "password": password,
            "source": "provider", "working": None, "latency_ms": None}


def parse_proxy_payload(data):
    """Tolerant parse of provider responses: JSON list, JSON object with a
    list inside, or plain-text lines."""
    entries = []
    if isinstance(data, dict):
        for field in ("proxies", "data", "list", "result", "items"):
            if isinstance(data.get(field), list):
                entries = data[field]
                break
        else:
            entries = [data]
    elif isinstance(data, list):
        entries = data
    elif isinstance(data, str):
        entries = [ln for ln in data.splitlines() if ln.strip()]
    out = []
    for e in entries:
        p = parse_proxy_entry(e)
        if p:
            out.append(p)
    return out


async def fetch_provider_proxies(base_url, api_key, http=None):
    """Try common provider endpoints/shapes. Returns (proxies, tried_list)."""
    base = base_url.strip().rstrip("/")
    if not base.startswith("http"):
        base = "https://" + base
    own = http is None
    http = http or aiohttp.ClientSession(trust_env=True)
    tried = []
    paths = ["/proxies", "/api/proxies", "/list", ""]
    header_sets = [{"X-API-Key": api_key},
                   {"Authorization": f"Bearer {api_key}"}]
    try:
        for path in paths:
            for headers in header_sets:
                url = base + path
                label = f"GET {url} ({list(headers)[0]})"
                tried.append(label)
                try:
                    async with http.get(
                            url, headers=headers,
                            timeout=aiohttp.ClientTimeout(total=20)) as r:
                        if r.status != 200:
                            continue
                        ctype = r.headers.get("Content-Type", "")
                        if "json" in ctype:
                            data = await r.json(content_type=None)
                        else:
                            text = await r.text()
                            try:
                                data = json.loads(text)
                            except Exception:
                                data = text
                    proxies = parse_proxy_payload(data)
                    if proxies:
                        return proxies, tried
                except Exception:
                    continue
        return [], tried
    finally:
        if own:
            await http.close()


async def test_one_proxy(p, timeout=8):
    """CONNECT through the proxy to example.com:443; measure latency."""
    started = time.time()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(p["host"], int(p["port"])), timeout)
        req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
        if p.get("username"):
            cred = base64.b64encode(
                f"{p['username']}:{p.get('password','')}".encode()).decode()
            req += f"Proxy-Authorization: Basic {cred}\r\n"
        req += "\r\n"
        writer.write(req.encode())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout)
        writer.close()
        ok = b" 200" in line
        return ok, int((time.time() - started) * 1000)
    except Exception:
        return False, None


async def test_proxies(proxies, sample=10):
    subset = proxies[:sample]
    results = await asyncio.gather(
        *[test_one_proxy(p) for p in subset], return_exceptions=True)
    working = 0
    fastest = None
    for p, res in zip(subset, results):
        if isinstance(res, tuple) and res[0]:
            p["working"] = True
            p["latency_ms"] = res[1]
            working += 1
            fastest = res[1] if fastest is None else min(fastest, res[1])
        else:
            p["working"] = False
            p["latency_ms"] = None
    return working, len(subset), fastest


class ProxyAuthRelay:
    """Local no-auth proxy that forwards to an authenticated upstream proxy.

    Chrome's --proxy-server does not reliably take credentials, so Chrome
    points at this relay on 127.0.0.1 and the relay adds
    Proxy-Authorization when talking to the real proxy. Supports CONNECT
    (https) and plain absolute-URI http requests.
    """

    def __init__(self, upstream):
        self.upstream = upstream
        self.server = None
        self.port = None

    async def start(self):
        self.server = await asyncio.start_server(
            self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self):
        if self.server:
            self.server.close()
            self.server = None

    def _auth_header(self):
        u = self.upstream
        if not u.get("username"):
            return ""
        cred = base64.b64encode(
            f"{u['username']}:{u.get('password','')}".encode()).decode()
        return f"Proxy-Authorization: Basic {cred}\r\n"

    async def _handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        except Exception:
            writer.close()
            return
        lines = head.decode("latin-1").split("\r\n")
        request_line = lines[0]
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(self.upstream["host"],
                                        int(self.upstream["port"])), 15)
        except Exception:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        # forward request head, injecting proxy auth, dropping hop headers
        out = [request_line]
        for ln in lines[1:]:
            if ln and not ln.lower().startswith(
                    ("proxy-authorization:", "proxy-connection:")):
                out.append(ln)
        auth = self._auth_header().strip()
        if auth:
            out.append(auth)
        up_writer.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
        await up_writer.drain()

        async def pipe(src, dst):
            try:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            try:
                dst.close()
            except Exception:
                pass

        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))


# --------------------------------------------------------------------------- #
# Chromium sessions
# --------------------------------------------------------------------------- #
class Shard:
    """One shared Chromium process serving several isolated contexts.

    Lite mode: instead of one Chromium per user, up to
    contexts_per_browser users share one process, each in its own
    Target browser context (own tabs, cookies, storage and proxy).
    """
    _seq = 0

    def __init__(self, manager):
        Shard._seq += 1
        self.id = f"browser-{Shard._seq}"
        self.manager = manager
        self.proc = None
        self.port = free_port()
        self.profile = tempfile.mkdtemp(prefix="bp-shard-")
        self.browser_ws = None
        self.browser_cdp = None
        self.contexts = set()       # Session objects living here
        self.created = now()
        self.last_used = now()
        self._close_task = None

    async def start(self):
        chrome = self.manager.store.config["chrome_bin"]
        if not os.path.exists(chrome):
            raise RuntimeError(f"Chrome binary not found at {chrome}. "
                               "Run install.sh first.")
        args = [
            chrome, "--headless", "--disable-gpu", "--no-sandbox",
            "--disable-dev-shm-usage", "--disable-extensions",
            "--mute-audio", "--no-first-run",
            # lite flags: cap caches, kill background noise (no
            # --single-process: one hung page must not kill everyone)
            "--disk-cache-size=67108864",
            "--media-cache-size=33554432",
            "--disable-background-networking",
            "--disable-sync", "--disable-translate",
            "--disable-default-apps", "--disable-component-update",
            "--disable-domain-reliability",
            "--renderer-process-limit=20",
            f"--remote-debugging-port={self.port}",
            "--remote-debugging-address=127.0.0.1",
            f"--user-data-dir={self.profile}",
            "--window-size=1280,900",
            "about:blank",
        ]
        if os.environ.get("BP_IGNORE_CERT_ERRORS"):
            args.insert(-1, "--ignore-certificate-errors")
        self.proc = await asyncio.create_subprocess_exec(
            *args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 20
        async with aiohttp.ClientSession(trust_env=True) as http:
            while time.time() < deadline:
                if self.proc.returncode is not None:
                    raise RuntimeError("Chrome exited during startup.")
                try:
                    async with http.get(
                            f"http://127.0.0.1:{self.port}/json/version",
                            timeout=aiohttp.ClientTimeout(total=2)) as r:
                        data = await r.json()
                    if data.get("webSocketDebuggerUrl"):
                        self.browser_ws = data["webSocketDebuggerUrl"]
                        break
                except Exception:
                    pass
                await asyncio.sleep(0.2)
            else:
                raise RuntimeError("Chrome did not become ready in time.")
        self.browser_cdp = CDP(self.browser_ws)
        await self.browser_cdp.__aenter__()
        return self

    def alive(self):
        return self.proc is not None and self.proc.returncode is None

    def rss(self):
        if not self.alive():
            return 0
        try:
            p = psutil.Process(self.proc.pid)
            total = p.memory_info().rss
            for child in p.children(recursive=True):
                try:
                    total += child.memory_info().rss
                except Exception:
                    pass
            return total
        except Exception:
            return 0

    def pss(self):
        """Proportional set size of the process tree (Linux), else None."""
        if not self.alive():
            return None
        try:
            pids = [self.proc.pid]
            try:
                pids += [c.pid for c in
                         psutil.Process(self.proc.pid).children(recursive=True)]
            except Exception:
                pass
            total = 0
            found = False
            for pid in pids:
                try:
                    with open(f"/proc/{pid}/smaps_rollup") as f:
                        for line in f:
                            if line.startswith("Pss:"):
                                total += int(line.split()[1]) * 1024
                                found = True
                                break
                except Exception:
                    pass
            return total if found else None
        except Exception:
            return None

    def cpu_percent(self):
        try:
            p = psutil.Process(self.proc.pid)
            total = p.cpu_percent(interval=0.1)
            for child in p.children(recursive=True):
                try:
                    total += child.cpu_percent(interval=0)
                except Exception:
                    pass
            return round(total, 1)
        except Exception:
            return 0.0

    async def stop(self):
        if self._close_task:
            self._close_task.cancel()
            self._close_task = None
        if self.browser_cdp:
            try:
                await self.browser_cdp.close()
            except Exception:
                pass
            self.browser_cdp = None
        if self.proc and self.proc.returncode is None:
            try:
                self.proc.terminate()
                await asyncio.wait_for(self.proc.wait(), timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        shutil.rmtree(self.profile, ignore_errors=True)


class Session:
    """One user's isolated browser context inside a shared Shard."""

    def __init__(self, manager, owner_key_id=None, pool=False):
        self.id = uuid.uuid4().hex[:12]
        self.manager = manager
        self.owner_key_id = owner_key_id
        self.pool = pool
        self.shard = None
        self.context_id = None
        self.target_id = None
        self.created = now()
        self.last_used = now()
        self.page_ws = None
        self.current_url = "about:blank"
        self.device = "desktop"
        self.proxy_id = None
        self.relay = None
        self._hold_cdp = None
        self.handed_at = None
        self.pool_since = None
        self._ping_fails = 0
        self._closed = False

    # backwards-compat views used by watchdog / status code
    @property
    def proc(self):
        return self.shard.proc if self.shard else None

    @property
    def port(self):
        return self.shard.port if self.shard else 0

    async def start(self, proxy=None, device_profile=None):
        proxy_server = None
        if proxy:
            # authenticated upstream goes through a local relay; the
            # context only ever sees 127.0.0.1 with no credentials
            self.relay = ProxyAuthRelay(proxy)
            relay_port = await self.relay.start()
            self.proxy_id = proxy.get("id")
            proxy_server = f"http://127.0.0.1:{relay_port}"
        else:
            env_proxy = os.environ.get("BP_PROXY") or \
                os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
            if env_proxy:
                proxy_server = env_proxy
        self.shard = await self.manager.acquire_shard()
        self.shard.contexts.add(self)
        self.shard.last_used = now()
        try:
            params = {}
            if proxy_server:
                params["proxyServer"] = proxy_server
                params["proxyBypassList"] = "<-loopback>"
            ctx = await self.shard.browser_cdp.call(
                "Target.createBrowserContext", params)
            self.context_id = ctx["browserContextId"]
            tgt = await self.shard.browser_cdp.call(
                "Target.createTarget",
                {"url": "about:blank", "browserContextId": self.context_id})
            self.target_id = tgt["targetId"]
            # find this target's page websocket
            deadline = time.time() + 10
            async with aiohttp.ClientSession(trust_env=True) as http:
                while time.time() < deadline:
                    async with http.get(
                            f"http://127.0.0.1:{self.shard.port}/json/list",
                            timeout=aiohttp.ClientTimeout(total=2)) as r:
                        targets = await r.json()
                    for t in targets:
                        if t.get("id") == self.target_id and \
                                t.get("webSocketDebuggerUrl"):
                            self.page_ws = t["webSocketDebuggerUrl"]
                            return self
                    await asyncio.sleep(0.15)
            raise RuntimeError("Session tab did not become ready in time.")
        except Exception:
            await self.stop()
            raise

    def alive(self):
        return (not self._closed and self.shard is not None
                and self.shard.alive())

    def rss(self):
        """This session's share of its Chromium's RSS."""
        if not self.alive():
            return 0
        n = max(1, len(self.shard.contexts))
        return self.shard.rss() // n

    def cpu_percent(self):
        if not self.alive():
            return 0.0
        n = max(1, len(self.shard.contexts))
        return round(self.shard.cpu_percent() / n, 1)

    async def stop(self):
        if self._closed:
            return
        self._closed = True
        if self._hold_cdp:
            try:
                await self._hold_cdp.close()
            except Exception:
                pass
            self._hold_cdp = None
        shard = self.shard
        if shard is not None:
            shard.contexts.discard(self)
            shard.last_used = now()
            if self.context_id and shard.alive() and shard.browser_cdp:
                try:
                    await shard.browser_cdp.call(
                        "Target.disposeBrowserContext",
                        {"browserContextId": self.context_id}, timeout=5)
                except Exception:
                    pass
            self.manager._maybe_close_shard(shard)
        if self.relay:
            await self.relay.stop()
            self.relay = None


class CDP:
    """Tiny Chrome DevTools Protocol client over the page websocket."""

    def __init__(self, ws_url):
        self.ws_url = ws_url
        self.ws = None
        self._id = 0
        self._pending = {}
        self._reader = None
        self.http = None

    async def __aenter__(self):
        self.http = aiohttp.ClientSession()
        self.ws = await self.http.ws_connect(self.ws_url, max_msg_size=64 * 1024 * 1024)
        self._reader = asyncio.create_task(self._read())
        return self

    async def close(self):
        await self.__aexit__()

    async def __aexit__(self, *exc):
        if self._reader:
            self._reader.cancel()
        if self.ws:
            await self.ws.close()
        if self.http:
            await self.http.close()

    async def _read(self):
        try:
            async for msg in self.ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    data = json.loads(msg.data)
                    fut = self._pending.pop(data.get("id"), None)
                    if fut and not fut.done():
                        fut.set_result(data)
        except Exception:
            pass

    async def call(self, method, params=None, timeout=30):
        self._id += 1
        mid = self._id
        fut = asyncio.get_event_loop().create_future()
        self._pending[mid] = fut
        await self.ws.send_json({"id": mid, "method": method,
                                 "params": params or {}})
        data = await asyncio.wait_for(fut, timeout=timeout)
        if "error" in data:
            raise RuntimeError(f"CDP {method}: {data['error']}")
        return data.get("result", {})

    async def evaluate(self, expression):
        r = await self.call("Runtime.evaluate", {
            "expression": expression, "returnByValue": True,
            "awaitPromise": True})
        result = r.get("result", {})
        if r.get("exceptionDetails"):
            raise RuntimeError(str(r["exceptionDetails"])[:300])
        return result.get("value")

    async def navigate_and_wait(self, url, timeout=45):
        await self.call("Page.enable")
        await self.call("Runtime.enable")
        await self.call("Page.navigate", {"url": url})
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                state = await self.evaluate(
                    "document.readyState + '|' + location.href")
                ready, _, href = (state or "").partition("|")
                if ready in ("interactive", "complete") and href != "about:blank":
                    # give scripts a moment to settle
                    await asyncio.sleep(0.6)
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.25)
        return False

    async def screenshot(self):
        r = await self.call("Page.captureScreenshot", {"format": "png"})
        return base64.b64decode(r["data"])



# --------------------------------------------------------------------------- #
# cookie profiles via CDP (values stored chmod 600, never shown/logged)
# --------------------------------------------------------------------------- #
def _clean_cookie(c):
    out = {"name": c.get("name", ""), "value": c.get("value", ""),
           "domain": c.get("domain", ""), "path": c.get("path", "/"),
           "secure": bool(c.get("secure")), "httpOnly": bool(c.get("httpOnly"))}
    if c.get("expires") and c["expires"] > 0:
        out["expires"] = c["expires"]
    if c.get("sameSite") in ("Strict", "Lax", "None"):
        out["sameSite"] = c["sameSite"]
    return out


async def save_cookies_from_session(store, session, name):
    async with CDP(session.page_ws) as cdp:
        await cdp.call("Network.enable")
        result = await cdp.call("Network.getAllCookies")
    cookies = [_clean_cookie(c) for c in result.get("cookies", [])]
    store.cookie_profiles[name] = {"created": now(), "cookies": cookies}
    store.save_cookie_profiles()
    return {"name": name, "cookies": len(cookies),
            "domains": len({c["domain"] for c in cookies})}


async def load_cookies_into_session(store, session, name):
    rec = store.cookie_profiles.get(name)
    if not rec:
        raise Refused(f"No cookie profile named '{name}'.")
    cookies = [_clean_cookie(c) for c in rec.get("cookies", [])]
    if cookies:
        async with CDP(session.page_ws) as cdp:
            await cdp.call("Network.enable")
            await cdp.call("Network.setCookies", {"cookies": cookies})
    return len(cookies)


class SessionManager:
    def __init__(self, store):
        self.store = store
        self.sessions = {}          # id -> Session (active, user-owned)
        self.pool = []              # warm Session list
        self.shards = []            # shared Chromium processes (lite mode)
        self._shard_lock = asyncio.Lock()
        self.browser_on = True
        self._lock = asyncio.Lock()
        self._pool_lock = asyncio.Lock()
        self._proxy_rr = 0
        self._queue = []            # FIFO tickets (dicts)
        self._slot_cond = asyncio.Condition()
        self._reserved = 0
        self.alert_cb = None        # async callable(text), set by Bot
        self.log_lines = []
        self._alert_last = {}
        self.watchdog_interval = 15
        self.health_interval = 60

    @property
    def max_sessions(self):
        return int(self.store.config.get("max_sessions", 10))

    @property
    def contexts_per_browser(self):
        return max(1, int(self.store.config.get("contexts_per_browser", 5)))

    def browser_count(self):
        return len([sh for sh in self.shards if sh.alive()])

    def context_count(self):
        return sum(len(sh.contexts) for sh in self.shards if sh.alive())

    async def acquire_shard(self):
        """A shared Chromium with a free context slot, or a new one."""
        async with self._shard_lock:
            self.shards = [sh for sh in self.shards if sh.alive()]
            for sh in self.shards:
                if len(sh.contexts) < self.contexts_per_browser:
                    if sh._close_task:
                        sh._close_task.cancel()
                        sh._close_task = None
                    return sh
            shard = Shard(self)
            await shard.start()
            self.shards.append(shard)
            self.log(f"shared browser {shard.id} started "
                     f"({len(self.shards)} browsers)")
            return shard

    def _maybe_close_shard(self, shard):
        """Close a shard that has no contexts left, after a grace period
        (a warm-pool shard is kept while the pool needs it)."""
        if shard.contexts or not shard.alive():
            return
        if shard._close_task and not shard._close_task.done():
            return

        async def _close_later():
            try:
                await asyncio.sleep(30)
                if not shard.contexts and shard.alive():
                    # keep one warm browser while pool is enabled
                    if self.browser_on and self.pool_target > 0 and                             self.browser_count() <= 1:
                        return
                    self.shards = [sh for sh in self.shards
                                   if sh is not shard]
                    await shard.stop()
                    self.log(f"shared browser {shard.id} closed (idle)")
            except asyncio.CancelledError:
                pass
        try:
            shard._close_task = asyncio.create_task(_close_later())
        except RuntimeError:
            pass

    @property
    def pool_target(self):
        return max(0, min(int(self.store.config.get("pool_size", 2)),
                          self.max_sessions))

    def active_count(self):
        return len([s for s in self.sessions.values() if s.alive()])

    def pool_ready(self):
        return len([s for s in self.pool if s.alive()])

    def queue_length(self):
        return len(self._queue)

    def owner_count(self, key_id):
        return len([s for s in self.sessions.values()
                    if s.owner_key_id == key_id and s.alive()])

    def log(self, line):
        self.log_lines.append(f"{time.strftime('%H:%M:%S')} {line}")
        self.log_lines = self.log_lines[-100:]

    async def alert(self, text, category="general", min_gap=300):
        self.log(text)
        last = self._alert_last.get(category, 0)
        if now() - last < min_gap:
            return
        self._alert_last[category] = now()
        if self.alert_cb:
            try:
                await self.alert_cb(text)
            except Exception:
                pass

    async def _notify_slots(self):
        async with self._slot_cond:
            self._slot_cond.notify_all()

    def _schedule_pool_refill(self):
        try:
            asyncio.get_event_loop()
        except RuntimeError:
            return
        task = getattr(self, "_pool_task", None)
        if task and not task.done():
            return
        self._pool_task = asyncio.create_task(self.ensure_pool())

    async def ensure_pool(self):
        if not self.browser_on:
            return
        async with self._pool_lock:
            max_age = int(self.store.config.get("pool_max_age", 900))
            keep = []
            for s in self.pool:
                too_old = s.pool_since and now() - s.pool_since > max_age
                if s.alive() and not too_old and len(keep) < self.pool_target:
                    keep.append(s)
                else:
                    if s.alive() and too_old:
                        self.log(f"pool session {s.id} recycled (age)")
                    await s.stop()
            self.pool = keep
            default_device = self.store.config.get("default_device",
                                                   "desktop")
            _name, profile = resolve_device(None, self.store)
            while len(self.pool) < self.pool_target:
                s = Session(self, pool=True)
                try:
                    await s.start(device_profile=profile)
                    s.device = default_device
                    s.pool_since = now()
                    s._hold_cdp = CDP(s.page_ws)
                    await s._hold_cdp.__aenter__()
                    await apply_device(s._hold_cdp, profile)
                    self.pool.append(s)
                except Exception as e:
                    self.log(f"pool launch failed: {e}")
                    try:
                        await s.stop()
                    except Exception:
                        pass
                    break

    def resolve_proxy(self, spec):
        """spec: None/'none' -> no proxy; 'auto' -> round-robin working
        pool; otherwise a proxy id or index."""
        if spec is None or spec == "" or spec == "none":
            return None
        proxies = self.store.proxy_list()
        if not proxies:
            raise Refused("No proxies configured. Admin: add proxies in "
                          "the bot panel first.")
        if spec == "auto":
            working = [p for p in proxies if p.get("working")] or proxies
            p = working[self._proxy_rr % len(working)]
            self._proxy_rr += 1
            return p
        for p in proxies:
            if p.get("id") == str(spec):
                return p
        try:
            return proxies[int(spec)]
        except Exception:
            raise Refused(f"No proxy '{spec}'. Use 'auto', 'none', "
                          "a proxy id or index.")

    def _slot_available(self, owner_key_id, session_limit):
        if not self.browser_on or self.store.config.get("maintenance"):
            return False
        if self.active_count() + self._reserved >= self.max_sessions:
            return False
        if session_limit and \
                self.owner_count(owner_key_id) >= session_limit:
            return False
        return True

    async def create(self, owner_key_id=None, session_limit=None,
                     device=None, proxy=None, cookie_profile=None):
        device_name, profile = resolve_device(device, self.store)
        proxy_rec = self.resolve_proxy(proxy)
        if cookie_profile and cookie_profile not in \
                self.store.cookie_profiles:
            raise Refused(f"No cookie profile named '{cookie_profile}'.")
        if not self.browser_on:
            raise Refused("Browser is stopped by admin.")
        if self.store.config.get("maintenance"):
            raise Refused("Maintenance mode: new sessions are paused.")
        queue_timeout = float(self.store.config.get("queue_timeout", 30))
        ticket = {"owner": owner_key_id, "since": time.time()}
        # FIFO: join queue if full or others already waiting
        if self._queue or not self._slot_available(owner_key_id,
                                                   session_limit):
            if queue_timeout <= 0:
                raise Refused(
                    f"Session limit reached ({self.max_sessions}). "
                    "Try again when a session closes.")
            self._queue.append(ticket)
            deadline = time.time() + queue_timeout
            try:
                async with self._slot_cond:
                    while True:
                        pos = self._queue.index(ticket) + 1 \
                            if ticket in self._queue else 0
                        if pos == 1 and self._slot_available(
                                owner_key_id, session_limit):
                            self._queue.pop(0)
                            self._reserved += 1
                            self._slot_cond.notify_all()
                            break
                        remaining = deadline - time.time()
                        if remaining <= 0:
                            if ticket in self._queue:
                                self._queue.remove(ticket)
                            self._slot_cond.notify_all()
                            raise Refused(
                                f"Queue timeout after {queue_timeout:g}s "
                                f"(waited at position {pos}). Session "
                                f"limit reached ({self.max_sessions}).")
                        try:
                            await asyncio.wait_for(
                                self._slot_cond.wait(),
                                timeout=min(remaining, 1.0))
                        except asyncio.TimeoutError:
                            pass
                        if not self.browser_on or \
                                self.store.config.get("maintenance"):
                            if ticket in self._queue:
                                self._queue.remove(ticket)
                            raise Refused(
                                "Browser stopped / maintenance while queued.")
            except asyncio.CancelledError:
                if ticket in self._queue:
                    self._queue.remove(ticket)
                await self._notify_slots()
                raise
        else:
            self._reserved += 1
        try:
            return await self._create_reserved(
                owner_key_id, device_name, profile, proxy_rec,
                cookie_profile)
        finally:
            self._reserved -= 1
            await self._notify_slots()

    async def _create_reserved(self, owner_key_id, device_name, profile,
                               proxy_rec, cookie_profile):
        default_device = self.store.config.get("default_device", "desktop")
        pool_eligible = (not proxy_rec and not cookie_profile
                         and device_name == default_device)
        async with self._lock:
            # drop dead / stale pool entries before handing one out
            max_age = int(self.store.config.get("pool_max_age", 900))
            fresh = []
            for ps in self.pool:
                if ps.alive() and not (ps.pool_since
                                       and now() - ps.pool_since > max_age):
                    fresh.append(ps)
                else:
                    asyncio.create_task(ps.stop())
            self.pool = fresh
            if pool_eligible and self.pool:
                s = self.pool.pop(0)
                s.pool = False
                s.owner_key_id = owner_key_id
                s.last_used = now()
                s.handed_at = now()
                s.device = device_name
                self.sessions[s.id] = s
                self._schedule_pool_refill()
                return s
            s = Session(self, owner_key_id=owner_key_id)
            await s.start(proxy=proxy_rec, device_profile=profile)
            s.device = device_name
            s.handed_at = now()
            self.sessions[s.id] = s
        try:
            s._hold_cdp = CDP(s.page_ws)
            await s._hold_cdp.__aenter__()
            await apply_device(s._hold_cdp, profile)
            if cookie_profile:
                await load_cookies_into_session(self.store, s, cookie_profile)
        except Exception:
            await self.close(s.id)
            raise
        return s

    async def close(self, session_id):
        s = self.sessions.pop(session_id, None)
        if s:
            started = s.handed_at or s.created
            self.store.usage_add_minutes(
                s.owner_key_id, max(0, now() - started) / 60.0)
            await s.stop()
            await self._notify_slots()
            self._schedule_pool_refill()
            return True
        return False

    async def close_all(self):
        for sid in list(self.sessions):
            await self.close(sid)

    async def stop_browser(self):
        self.browser_on = False
        await self.close_all()
        for s in self.pool:
            await s.stop()
        self.pool = []
        for sh in list(self.shards):
            await sh.stop()
        self.shards = []
        await self._notify_slots()

    async def start_browser(self):
        self.browser_on = True
        await self.ensure_pool()
        await self._notify_slots()

    async def _ping_session(self, s):
        try:
            async with aiohttp.ClientSession(trust_env=True) as http:
                async with http.get(
                        f"http://127.0.0.1:{s.port}/json/version",
                        timeout=aiohttp.ClientTimeout(total=2)) as r:
                    return r.status == 200
        except Exception:
            return False

    async def watchdog_once(self):
        recovered = []
        # crashed shared browsers: their sessions are gone, replace shard
        for sh in list(self.shards):
            if not sh.alive():
                self.shards.remove(sh)
                lost = [s.id for s in sh.contexts]
                for s in list(sh.contexts):
                    s._closed = True
                    self.sessions.pop(s.id, None)
                    if s in self.pool:
                        self.pool.remove(s)
                sh.contexts.clear()
                recovered.append(
                    f"shared browser {sh.id} crashed, "
                    f"{len(lost)} session(s) lost")
                await self._notify_slots()
        # dead active sessions
        for sid, s in list(self.sessions.items()):
            if not s.alive():
                self.sessions.pop(sid, None)
                recovered.append(f"dead session {sid} cleaned")
                await self._notify_slots()
        # dead / hung pool sessions
        for s in list(self.pool):
            if not s.alive():
                self.pool.remove(s)
                recovered.append(f"dead pool session {s.id} replaced")
                continue
            if await self._ping_session(s):
                s._ping_fails = 0
            else:
                s._ping_fails += 1
                if s._ping_fails >= 2:
                    self.pool.remove(s)
                    await s.stop()
                    recovered.append(f"hung pool session {s.id} killed")
        # hung active sessions (CDP unresponsive twice in a row)
        for sid, s in list(self.sessions.items()):
            if s.alive() and now() - s.last_used > 60:
                if await self._ping_session(s):
                    s._ping_fails = 0
                else:
                    s._ping_fails += 1
                    if s._ping_fails >= 2:
                        await self.close(sid)
                        recovered.append(f"hung session {sid} killed")
        if self.browser_on:
            await self.ensure_pool()
        if recovered:
            await self.alert(
                "Auto-recovery: " + "; ".join(recovered)
                + f". Pool ready {self.pool_ready()}/{self.pool_target}.",
                category="recovery", min_gap=60)
        return recovered

    async def health_once(self):
        vm = psutil.virtual_memory()
        free_mb = mb(vm.available)
        cpu = psutil.cpu_percent(interval=0.1)
        threshold = float(self.store.config.get("low_ram_mb", 512))
        actions = []
        if free_mb < threshold:
            critical = free_mb < threshold / 2
            # pool sessions are idle by definition: close them first
            while self.pool and mb(psutil.virtual_memory().available) \
                    < threshold:
                s = self.pool.pop()
                await s.stop()
                actions.append(f"closed pool session {s.id}")
            idle = sorted(
                [s for s in self.sessions.values() if s.alive()
                 and (critical or now() - s.last_used > 60)],
                key=lambda x: x.last_used)
            for s in idle:
                if mb(psutil.virtual_memory().available) >= threshold \
                        and not critical:
                    break
                await self.close(s.id)
                actions.append(f"closed idle session {s.id}")
                if not critical:
                    break
            await self.alert(
                f"Low RAM: {free_mb} MB free (threshold {threshold:g} MB), "
                f"CPU {cpu}%. Actions: "
                + ("; ".join(actions) if actions else "none available"),
                category="low_ram", min_gap=300)
        return {"free_mb": free_mb, "cpu": cpu, "actions": actions}

    async def watchdog(self):
        while True:
            await asyncio.sleep(self.watchdog_interval)
            try:
                await self.watchdog_once()
            except Exception as e:
                self.log(f"watchdog error: {e}")

    async def health_loop(self):
        while True:
            await asyncio.sleep(self.health_interval)
            try:
                await self.health_once()
            except Exception as e:
                self.log(f"health error: {e}")

    async def reaper(self):
        while True:
            await asyncio.sleep(30)
            idle = int(self.store.config.get("idle_timeout", 600))
            for sid, s in list(self.sessions.items()):
                if not s.alive() or now() - s.last_used > idle:
                    await self.close(sid)
            await self.ensure_pool()


# --------------------------------------------------------------------------- #
# page measurement (RAM check / smart suggestion / test)
# --------------------------------------------------------------------------- #
async def measure_url(manager, url):
    """Open url in a fresh session, sample process-tree RSS, report numbers."""
    await check_url_allowed(url)
    session = await manager.create(owner_key_id="__measure__")
    peak = [session.rss()]
    sampling = [True]

    async def sampler():
        while sampling[0]:
            peak[0] = max(peak[0], session.rss())
            await asyncio.sleep(0.1)

    task = asyncio.create_task(sampler())
    started = time.time()
    try:
        async with CDP(session.page_ws) as cdp:
            await cdp.navigate_and_wait(url)
            load_secs = round(time.time() - started, 2)
            title = await cdp.evaluate("document.title") or ""
            text = await cdp.evaluate(
                "document.body ? document.body.innerText.slice(0, 8000) : ''") or ""
            page_bytes = await cdp.evaluate(
                "performance.getEntriesByType('resource')"
                ".reduce((a,r)=>a+(r.transferSize||0),0)") or 0
            shot = await cdp.screenshot()
        cpu = session.cpu_percent()
        final_rss = session.rss()
        return {
            "url": url, "title": title, "text": text,
            "load_seconds": load_secs,
            "ram_mb": mb(final_rss), "peak_ram_mb": mb(max(peak[0], final_rss)),
            "cpu_percent": cpu, "page_kb": round(page_bytes / 1024),
            "screenshot": shot,
        }
    finally:
        sampling[0] = False
        task.cancel()
        await manager.close(session.id)


def smart_suggestion(peak_ram_mb):
    vm = psutil.virtual_memory()
    cores = psutil.cpu_count() or 1
    total_mb, free_mb = mb(vm.total), mb(vm.available)
    reserve_mb = max(512, total_mb * 0.2)      # keep room for the system
    usable_mb = max(0, free_mb - reserve_mb)
    by_ram = int(usable_mb // max(peak_ram_mb, 1))
    by_cpu = cores * 4                          # ~4 sessions per core
    suggested = max(1, min(by_ram, by_cpu))
    hard_max = max(1, min(int(free_mb // max(peak_ram_mb, 1)), cores * 6))
    return {
        "total_ram_mb": total_mb, "free_ram_mb": free_mb, "cores": cores,
        "reserve_mb": round(reserve_mb), "usable_mb": round(usable_mb),
        "by_ram": by_ram, "by_cpu": by_cpu,
        "suggested": suggested, "hard_max": hard_max,
    }


# --------------------------------------------------------------------------- #
# Cloudflare Tunnel connect (named tunnel via API + cloudflared)
# --------------------------------------------------------------------------- #
CF_API = "https://api.cloudflare.com/client/v4"


async def cf_request(http, token, method, path, body=None):
    async with http.request(
            method, CF_API + path,
            headers={"Authorization": f"Bearer {token}",
                     "Content-Type": "application/json"},
            json=body, timeout=aiohttp.ClientTimeout(total=30)) as r:
        data = await r.json()
    if not data.get("success"):
        errs = data.get("errors") or [{"message": "unknown error"}]
        raise RuntimeError("Cloudflare: " + "; ".join(
            str(e.get("message")) for e in errs))
    return data["result"]


async def cloudflare_connect(store, token, account_id, hostname,
                             http=None, run_cloudflared=True):
    """Create named tunnel + ingress + DNS, run cloudflared, return public URL.

    Token needs ONLY: Account > Cloudflare Tunnel > Edit and
    Zone > DNS > Edit (for the hostname's zone).
    """
    own_http = http is None
    http = http or aiohttp.ClientSession(trust_env=True)
    port = int(store.config["api_port"])
    try:
        tunnel = await cf_request(
            http, token, "POST", f"/accounts/{account_id}/cfd_tunnel",
            {"name": "browser-panel", "config_src": "cloudflare"})
        tunnel_id = tunnel["id"]
        tunnel_token = await cf_request(
            http, token, "GET",
            f"/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token")
        await cf_request(
            http, token, "PUT",
            f"/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations",
            {"config": {"ingress": [
                {"hostname": hostname,
                 "service": f"http://localhost:{port}"},
                {"service": "http_status:404"},
            ]}})
        root = ".".join(hostname.split(".")[-2:])
        zones = await cf_request(http, token, "GET", f"/zones?name={root}")
        if not zones:
            raise RuntimeError(f"Zone {root} not found in this account.")
        zone_id = zones[0]["id"]
        record = await cf_request(
            http, token, "POST", f"/zones/{zone_id}/dns_records",
            {"type": "CNAME", "name": hostname,
             "content": f"{tunnel_id}.cfargotunnel.com", "proxied": True})
        store.config["cloudflare"] = {
            "token": token, "account_id": account_id, "hostname": hostname,
            "tunnel_id": tunnel_id, "zone_id": zone_id,
            "record_id": record["id"],
        }
        store.config["public_url"] = f"https://{hostname}"
        store.save_config()
        if run_cloudflared:
            await start_cloudflared(store, tunnel_token)
        return store.config["public_url"]
    finally:
        if own_http:
            await http.close()


async def cloudflare_disconnect(store, http=None):
    stop_cloudflared()
    cf = store.config.get("cloudflare") or {}
    if cf.get("token"):
        own_http = http is None
        http = http or aiohttp.ClientSession(trust_env=True)
        try:
            if cf.get("zone_id") and cf.get("record_id"):
                await cf_request(
                    http, cf["token"], "DELETE",
                    f"/zones/{cf['zone_id']}/dns_records/{cf['record_id']}")
            if cf.get("account_id") and cf.get("tunnel_id"):
                await cf_request(
                    http, cf["token"], "DELETE",
                    f"/accounts/{cf['account_id']}/cfd_tunnel/{cf['tunnel_id']}")
        except Exception:
            pass
        finally:
            if own_http:
                await http.close()
    store.config["cloudflare"] = {}
    store.config["public_url"] = ""
    store.save_config()


_cloudflared_proc = None


async def ensure_cloudflared_binary():
    found = shutil.which("cloudflared")
    if found:
        return found
    path = os.path.join(BASE_DIR, "cloudflared")
    if os.path.exists(path):
        return path
    if os.environ.get("TERMUX_VERSION") or "com.termux" in os.environ.get("PREFIX", ""):
        # Termux par Linux binary nahi chalta, package wala chahiye
        proc = await asyncio.create_subprocess_exec(
            "pkg", "install", "-y", "cloudflared",
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        await proc.wait()
        found = shutil.which("cloudflared")
        if found:
            return found
        raise RuntimeError("Termux me cloudflared install nahi hua, "
                           "khud chalao: pkg install cloudflared")
    arch = "amd64" if os.uname().machine in ("x86_64", "AMD64") else "arm64"
    url = ("https://github.com/cloudflare/cloudflared/releases/latest/"
           f"download/cloudflared-linux-{arch}")
    async with aiohttp.ClientSession(trust_env=True) as http:
        async with http.get(url, timeout=aiohttp.ClientTimeout(total=180)) as r:
            data = await r.read()
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, 0o755)
    return path


async def start_cloudflared(store, tunnel_token):
    global _cloudflared_proc
    stop_cloudflared()
    binary = await ensure_cloudflared_binary()
    _cloudflared_proc = await asyncio.create_subprocess_exec(
        binary, "tunnel", "run", "--token", tunnel_token,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    await asyncio.sleep(4)
    if _cloudflared_proc.returncode is not None:
        err = (await _cloudflared_proc.stderr.read()).decode(errors="ignore")
        raise RuntimeError("cloudflared start nahi hua: " + err.strip()[-300:])


def stop_cloudflared():
    global _cloudflared_proc
    if _cloudflared_proc and _cloudflared_proc.returncode is None:
        try:
            _cloudflared_proc.terminate()
        except Exception:
            pass
    _cloudflared_proc = None


# --------------------------------------------------------------------------- #
# HTTP API
# --------------------------------------------------------------------------- #
def make_api(store, manager):
    from aiohttp import web

    def auth(request):
        key = request.headers.get("X-API-Key") or request.query.get("api_key")
        rec = store.find_key(key or "")
        if not rec:
            raise web.HTTPUnauthorized(
                text=json.dumps({"ok": False, "error": "invalid_api_key"}),
                content_type="application/json")
        return rec

    def err(status, message):
        return web.json_response({"ok": False, "error": message}, status=status)

    async def health(request):
        vm = psutil.virtual_memory()
        return web.json_response({
            "ok": True, "browser_on": manager.browser_on,
            "active": manager.active_count(), "max": manager.max_sessions,
            "pool": manager.pool_ready(),
            "pool_target": manager.pool_target,
            "queue": manager.queue_length(),
            "browsers": manager.browser_count(),
            "contexts": manager.context_count(),
            "contexts_per_browser": manager.contexts_per_browser,
            "queue_timeout": store.config.get("queue_timeout", 30),
            "ram_total_mb": mb(vm.total), "ram_free_mb": mb(vm.available),
            "maintenance": bool(store.config.get("maintenance")),
            "public_url": store.config.get("public_url") or None,
        })

    async def run(request):
        rec = auth(request)
        body = await request.json()
        action = body.get("action", "text")
        store.usage_record(rec, "request")
        store.usage_record(rec, "run", action=action)
        if not store.key_daily_ok(rec):
            store.usage_record(rec, "error", error=True)
            return err(429, "Daily request limit for this key is over.")
        store.count_request()
        url = body.get("url", "")
        try:
            await check_url_allowed(url)
            session = await manager.create(
                owner_key_id=rec["id"], session_limit=rec.get("session_limit"),
                device=body.get("device"), proxy=body.get("proxy"),
                cookie_profile=body.get("cookie_profile"))
        except Refused as e:
            store.usage_record(rec, "error", error=True)
            return err(429 if ("limit" in str(e) or "Queue" in str(e))
                       else 400, str(e))
        store.usage_record(rec, "session")
        try:
            async with CDP(session.page_ws) as cdp:
                await cdp.navigate_and_wait(url)
                session.current_url = url
                session.last_used = now()
                title = await cdp.evaluate("document.title") or ""
                if action == "screenshot":
                    shot = await cdp.screenshot()
                    return web.json_response({
                        "ok": True, "title": title, "url": url,
                        "screenshot_base64": base64.b64encode(shot).decode()})
                if action == "eval":
                    value = await cdp.evaluate(body.get("script", ""))
                    return web.json_response({"ok": True, "title": title,
                                              "url": url, "result": value})
                text = await cdp.evaluate(
                    "document.body ? document.body.innerText.slice(0, 20000) : ''") or ""
                return web.json_response({"ok": True, "title": title,
                                          "url": url, "text": text})
        except Exception as e:
            store.usage_record(rec, "error", error=True)
            return err(502, f"Page load failed: {e}")
        finally:
            await manager.close(session.id)

    async def create_session(request):
        rec = auth(request)
        store.usage_record(rec, "request")
        if not store.key_daily_ok(rec):
            store.usage_record(rec, "error", error=True)
            return err(429, "Daily request limit for this key is over.")
        store.count_request()
        try:
            body = await request.json()
        except Exception:
            body = {}
        try:
            s = await manager.create(
                owner_key_id=rec["id"], session_limit=rec.get("session_limit"),
                device=body.get("device"), proxy=body.get("proxy"),
                cookie_profile=body.get("cookie_profile"))
        except Refused as e:
            store.usage_record(rec, "error", error=True)
            return err(429 if ("limit" in str(e) or "Queue" in str(e))
                       else 400, str(e))
        store.usage_record(rec, "session")
        host = request.headers.get("Host", f"localhost:{store.config['api_port']}")
        scheme = "wss" if request.headers.get("X-Forwarded-Proto") == "https" else "ws"
        return web.json_response({
            "ok": True, "id": s.id,
            "ws_url": f"{scheme}://{host}/sessions/{s.id}/cdp",
            "device": s.device, "proxy_id": s.proxy_id,
        }, status=201)

    async def list_sessions(request):
        auth(request)
        return web.json_response({"ok": True, "sessions": [
            {"id": s.id, "url": s.current_url, "created": s.created,
             "device": s.device, "proxy_id": s.proxy_id,
             "ram_mb": mb(s.rss())}
            for s in manager.sessions.values() if s.alive()]})

    async def delete_session(request):
        auth(request)
        ok = await manager.close(request.match_info["id"])
        return web.json_response({"ok": ok}, status=200 if ok else 404)

    async def cdp_proxy(request):
        auth(request)
        s = manager.sessions.get(request.match_info["id"])
        if not s or not s.alive():
            return err(404, "session not found")
        s.last_used = now()
        ws_server = web.WebSocketResponse(max_msg_size=64 * 1024 * 1024)
        await ws_server.prepare(request)
        async with aiohttp.ClientSession(trust_env=True) as http:
            async with http.ws_connect(s.page_ws,
                                       max_msg_size=64 * 1024 * 1024) as upstream:
                async def pump(src, dst):
                    try:
                        async for msg in src:
                            if msg.type == aiohttp.WSMsgType.TEXT:
                                await dst.send_str(msg.data)
                            elif msg.type == aiohttp.WSMsgType.BINARY:
                                await dst.send_bytes(msg.data)
                    except Exception:
                        pass
                await asyncio.gather(pump(ws_server, upstream),
                                     pump(upstream, ws_server))
        return ws_server


    async def list_cookie_profiles(request):
        auth(request)
        return web.json_response(
            {"ok": True, "profiles": store.cookie_profile_info()})

    async def save_cookie_profile(request):
        auth(request)
        body = await request.json()
        name = (body.get("name") or "").strip()
        session = manager.sessions.get(body.get("session_id") or "")
        if not name:
            return err(400, "name is required")
        if not session or not session.alive():
            return err(404, "session not found")
        info = await save_cookies_from_session(store, session, name)
        return web.json_response({"ok": True, **info})

    async def delete_cookie_profile(request):
        auth(request)
        name = request.match_info["name"]
        if name in store.cookie_profiles:
            del store.cookie_profiles[name]
            store.save_cookie_profiles()
            return web.json_response({"ok": True})
        return err(404, "cookie profile not found")

    async def list_devices(request):
        auth(request)
        return web.json_response({"ok": True, "devices": {
            k: {"width": v["width"], "height": v["height"],
                "mobile": v["mobile"], "touch": v["touch"]}
            for k, v in DEVICE_PROFILES.items()},
            "default": store.config.get("default_device", "desktop")})

    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_post("/api/run", run)
    app.router.add_post("/sessions", create_session)
    app.router.add_get("/sessions", list_sessions)
    app.router.add_delete("/sessions/{id}", delete_session)
    app.router.add_get("/sessions/{id}/cdp", cdp_proxy)
    app.router.add_get("/cookie-profiles", list_cookie_profiles)
    app.router.add_post("/cookie-profiles", save_cookie_profile)
    app.router.add_delete("/cookie-profiles/{name}", delete_cookie_profile)
    app.router.add_get("/devices", list_devices)
    return app


# --------------------------------------------------------------------------- #
# Telegram bot (admin only — everyone else gets complete silence)
# --------------------------------------------------------------------------- #
def _has_style(obj):
    if isinstance(obj, dict):
        return "style" in obj or any(_has_style(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_style(v) for v in obj)
    return False


def _strip_style(obj):
    if isinstance(obj, dict):
        return {k: _strip_style(v) for k, v in obj.items() if k != "style"}
    if isinstance(obj, list):
        return [_strip_style(v) for v in obj]
    return obj


class Telegram:
    def __init__(self, token, http=None):
        self.token = token
        self.http = http
        self.own_http = http is None
        self.base = f"https://api.telegram.org/bot{token}"

    async def _session(self):
        if self.http is None:
            self.http = aiohttp.ClientSession(trust_env=True)
        return self.http

    async def call(self, method, payload=None, files=None):
        http = await self._session()
        if files:
            form = aiohttp.FormData()
            for k, v in (payload or {}).items():
                form.add_field(k, str(v))
            for k, (fname, data) in files.items():
                form.add_field(k, data, filename=fname,
                               content_type="image/png")
            async with http.post(f"{self.base}/{method}", data=form,
                                 timeout=aiohttp.ClientTimeout(total=60)) as r:
                return await r.json()
        async with http.post(f"{self.base}/{method}", json=payload or {},
                             timeout=aiohttp.ClientTimeout(total=70)) as r:
            result = await r.json()
        # Older Telegram clients/servers may reject the button "style"
        # field; never let colours break the panel — retry without it.
        if (isinstance(result, dict) and not result.get("ok")
                and payload and _has_style(payload)):
            stripped = _strip_style(payload)
            async with http.post(f"{self.base}/{method}", json=stripped,
                                 timeout=aiohttp.ClientTimeout(total=70)) as r:
                return await r.json()
        return result

    async def send(self, chat_id, text, keyboard=None, reply_keyboard=None):
        payload = {"chat_id": chat_id, "text": text}
        if reply_keyboard:
            payload["reply_markup"] = {
                "keyboard": reply_keyboard,
                "resize_keyboard": True,
                "is_persistent": True,
            }
        elif keyboard:
            payload["reply_markup"] = {"inline_keyboard": keyboard}
        return await self.call("sendMessage", payload)

    async def send_photo(self, chat_id, photo_bytes, caption=""):
        return await self.call(
            "sendPhoto", {"chat_id": chat_id, "caption": caption[:1000]},
            files={"photo": ("screenshot.png", photo_bytes)})

    async def answer_callback(self, callback_id):
        return await self.call("answerCallbackQuery",
                               {"callback_query_id": callback_id})


def btn(text, data):
    return {"text": text, "callback_data": data}


def rbtn(text, style=None):
    """Reply-markup button; style is primary/success/danger where the
    Telegram client supports coloured buttons (fallback strips it)."""
    button = {"text": text}
    if style:
        button["style"] = style
    return button


def panel_keyboard(store, manager):
    """Persistent reply keyboard, most-used actions on top rows,
    less-used below. Tapping sends the label as a message, which
    handle_text routes to the same handlers as the old inline buttons."""
    maint = "ON" if store.config.get("maintenance") else "OFF"
    if store.config.get("public_url"):
        cf = rbtn("🔴 Disconnect Cloudflare", "danger")
    else:
        cf = rbtn("🔵 Connect Cloudflare", "primary")
    return [
        [rbtn("🟢 Status", "success"), rbtn("🔵 Sessions", "primary")],
        [rbtn("🟣 API Keys", "primary"), rbtn("🟠 Test", "success")],
        [rbtn("🟡 RAM Check", "primary"),
         rbtn("🟣 Smart Suggestion", "primary")],
        [rbtn("🟠 Quantity", "primary"), rbtn("🔵 Proxies", "primary")],
        [rbtn("🟤 Cookies", "primary"), rbtn("🟢 Device", "success")],
        [cf, rbtn("🟡 Usage", "primary")],
        [rbtn("🟠 Speed & Queue", "primary"),
         rbtn(f"🟡 Maintenance: {maint}",
              "danger" if maint == "ON" else "primary")],
        [rbtn("🟢 Start", "success"), rbtn("🔴 Stop", "danger"),
         rbtn("🟠 Restart", "primary")],
        [rbtn("⚪ Logs", "primary"), rbtn("🏠 Panel", "success")],
    ]


# Reply-button label (emoji stripped) -> old inline callback data.
PANEL_LABELS = {
    "status": "status",
    "sessions": "sessions",
    "api keys": "keys",
    "test": "test",
    "ram check": "ramcheck",
    "smart suggestion": "smart",
    "quantity": "quantity",
    "proxies": "proxies",
    "cookies": "cookies",
    "device": "device",
    "connect cloudflare": "cf_connect",
    "disconnect cloudflare": "cf_disconnect",
    "usage": "usage",
    "speed & queue": "speed",
    "start": "browser_start",
    "stop": "browser_stop",
    "restart": "browser_restart",
    "logs": "logs",
    "panel": "status",
}


def panel_action_for_label(text):
    """Map a tapped reply-button label to a panel action, or None."""
    cleaned = "".join(ch for ch in text
                      if ch.isalnum() or ch in " &:\u00a0")
    cleaned = " ".join(cleaned.split()).strip().lower()
    if cleaned.startswith("maintenance"):
        return "maintenance"
    return PANEL_LABELS.get(cleaned)


class Bot:
    def __init__(self, store, manager, tg):
        self.store = store
        self.manager = manager
        self.tg = tg
        self.awaiting = None        # (kind, data dict)
        self.log_lines = []

    def log(self, line):
        self.log_lines.append(f"{time.strftime('%H:%M:%S')} {line}")
        self.log_lines = self.log_lines[-50:]

    def is_admin(self, user_id):
        return int(user_id or 0) == int(self.store.config.get("admin_id") or 0) \
            and int(self.store.config.get("admin_id") or 0) != 0

    def status_text(self):
        vm = psutil.virtual_memory()
        cpu = psutil.cpu_percent(interval=0.2)
        public = self.store.config.get("public_url") or "not connected"
        return (
            "Browser Panel\n"
            f"Browser: {'ON' if self.manager.browser_on else 'OFF'}\n"
            f"Sessions: {self.manager.active_count()}/{self.manager.max_sessions}"
            f" (pool ready: {self.manager.pool_ready()}"
            f"/{self.manager.pool_target}, queue: "
            f"{self.manager.queue_length()})\n"
            f"Browsers: {self.manager.browser_count()} shared Chromium, "
            f"{self.manager.context_count()} contexts "
            f"(max {self.manager.contexts_per_browser} per browser)\n"
            f"RAM: {mb(vm.available)} MB free of {mb(vm.total)} MB\n"
            f"CPU: {cpu}% ({psutil.cpu_count()} cores)\n"
            f"Local API: http://localhost:{self.store.config['api_port']}\n"
            f"Public URL: {public}\n"
            f"Base URL: {self.store.config.get('public_url') or 'http://localhost:' + str(self.store.config['api_port'])}\n"
            f"Requests today: {self.store.state.get('requests_today', 0)}\n"
            f"Maintenance: {'ON' if self.store.config.get('maintenance') else 'OFF'}"
        )

    async def show_panel(self, chat_id, text=None):
        await self.tg.send(
            chat_id, text or self.status_text(),
            reply_keyboard=panel_keyboard(self.store, self.manager))

    async def send_alert(self, text):
        admin = int(self.store.config.get("admin_id") or 0)
        if admin:
            await self.tg.send(admin, "⚠️ " + text)

    async def usage_menu(self, chat_id):
        enabled = self.store.config.get("usage_report_enabled", True)
        when = self.store.config.get("usage_report_time", "21:30")
        rows = [
            [btn("Set daily report time", "usage_time"),
             btn(f"Daily report: {'ON' if enabled else 'OFF'}",
                 "usage_toggle")],
            [btn("Back", "status")],
        ]
        await self.tg.send(
            chat_id,
            self.store.usage_report_text()
            + f"\n\nDaily report: {'ON' if enabled else 'OFF'} at {when}",
            rows)

    async def speed_menu(self, chat_id, note=None):
        cfg = self.store.config
        lines = []
        if note:
            lines.append(note)
        lines += [
            "Speed & reliability settings:",
            f"Warm pool size: {cfg.get('pool_size', 2)} "
            f"(ready now: {self.manager.pool_ready()})",
            f"Queue timeout: {cfg.get('queue_timeout', 30)}s "
            "(0 = no queue, immediate 429)",
            f"Queue waiting now: {self.manager.queue_length()}",
            f"Low-RAM threshold: {cfg.get('low_ram_mb', 512)} MB free",
            f"Pool recycle age: {cfg.get('pool_max_age', 900)}s",
            f"Contexts per browser (lite mode): "
            f"{cfg.get('contexts_per_browser', 5)} "
            f"(browsers now: {self.manager.browser_count()}, "
            f"contexts: {self.manager.context_count()})",
        ]
        rows = [
            [btn("Set pool size", "set_pool"),
             btn("Set queue timeout", "set_queue")],
            [btn("Set low-RAM threshold", "set_lowram"),
             btn("Set contexts per browser", "set_contexts")],
            [btn("Back", "status")],
        ]
        await self.tg.send(chat_id, "\n".join(lines), rows)

    async def daily_usage_once(self):
        if not self.store.config.get("usage_report_enabled", True):
            return False
        when = str(self.store.config.get("usage_report_time", "21:30"))
        if time.strftime("%H:%M") != when:
            return False
        if self.store.usage.get("last_daily_report") == today_str():
            return False
        self.store.usage["last_daily_report"] = today_str()
        self.store.save_usage()
        admin = int(self.store.config.get("admin_id") or 0)
        if admin:
            await self.tg.send(admin, "Daily usage report\n"
                               + self.store.usage_report_text())
        return True

    async def daily_usage_loop(self):
        while True:
            await asyncio.sleep(30)
            try:
                await self.daily_usage_once()
            except Exception as e:
                self.log(f"daily usage error: {e}")

    async def cookies_menu(self, chat_id):
        store = self.store
        rows = []
        lines = ["Cookie profiles (login state):"]
        for info in store.cookie_profile_info():
            lines.append(f"{info['name']} · {info['cookies']} cookies · "
                         f"{info['domains']} domains")
            rows.append([
                btn(f"Load {info['name']}", f"cookie_load:{info['name']}"),
                btn(f"Delete {info['name']}", f"cookie_del:{info['name']}")])
        if len(lines) == 1:
            lines.append("None saved yet.")
        rows.append([btn("Save from a live session", "cookie_save")])
        rows.append([btn("Back", "status")])
        await self.tg.send(chat_id, "\n".join(lines), rows)

    async def device_menu(self, chat_id):
        current = self.store.config.get("default_device", "desktop")
        rows = []
        lines = [f"Default device: {current}", "Tap to change default:"]
        for name, p in DEVICE_PROFILES.items():
            mark = " ✓" if name == current else ""
            lines.append(f"{name}: {p['width']}x{p['height']}"
                         f"{' touch' if p['touch'] else ''}{mark}")
            rows.append([btn(f"{name}{mark}", f"device_set:{name}")])
        lines.append("Per-session choice also works in the API: "
                     "{\"device\": \"mobile\"}")
        rows.append([btn("Back", "status")])
        await self.tg.send(chat_id, "\n".join(lines), rows)

    async def proxies_menu(self, chat_id, note=None):
        store = self.store
        provider = store.proxy_data.get("provider") or {}
        proxies = store.proxy_list()
        working = len([p for p in proxies if p.get("working")])
        lines = []
        if note:
            lines.append(note)
        if provider.get("base_url"):
            key = provider.get("api_key", "")
            masked = ("..." + key[-4:]) if len(key) >= 4 else "set"
            lines.append(f"Proxies: connected to {provider['base_url']}")
            lines.append(f"Provider API key: {masked}")
        else:
            lines.append("Proxies: not connected")
        lines.append(f"Proxy count: {len(proxies)} "
                     f"(working: {working})")
        rows = []
        if provider.get("base_url"):
            rows.append([btn("Refresh from provider", "proxy_refresh"),
                         btn("Disconnect", "proxy_disconnect")])
        else:
            rows.append([btn("Connect proxy provider", "proxy_connect")])
        rows.append([btn("Test proxies", "proxy_test"),
                     btn("Add manually", "proxy_manual")])
        rows.append([btn("List proxies", "proxy_list"),
                     btn("Back", "status")])
        await self.tg.send(chat_id, "\n".join(lines), rows)

    async def proxy_fetch_and_store(self, chat_id, base_url, api_key):
        proxies, tried = await fetch_provider_proxies(base_url, api_key)
        if not proxies:
            await self.tg.send(
                chat_id,
                "Provider se proxies nahi mile. Ye try kiya:\n"
                + "\n".join(tried)
                + "\n\nBase URL / API key check karo, ya proxies manually "
                  "paste kar do (ek line me ek).")
            self.awaiting = ("proxy_manual", {})
            return
        for p in proxies:
            p["source"] = "provider"
        self.store.proxy_data = {
            "provider": {"base_url": base_url, "api_key": api_key},
            "proxies": proxies}
        self.store.save_proxies()
        await self.proxies_menu(
            chat_id, note=f"Connected. {len(proxies)} proxies mile.")

    async def handle_update(self, update):
        """Admin gate first: non-admin updates get NO reply at all."""
        msg = update.get("message") or {}
        cb = update.get("callback_query") or {}
        user = (msg.get("from") or cb.get("from") or {})
        if not self.is_admin(user.get("id")):
            return False
        chat_id = (msg.get("chat") or (cb.get("message") or {}).get("chat")
                   or {}).get("id")
        if cb:
            await self.tg.answer_callback(cb["id"])
            await self.handle_callback(chat_id, cb.get("data", ""))
        elif msg.get("text") is not None:
            await self.handle_text(chat_id, msg["text"].strip())
        return True

    async def handle_text(self, chat_id, text):
        # Reply-keyboard taps arrive as plain messages with the button
        # label; route them (also cancels any half-finished input flow).
        action = panel_action_for_label(text)
        if action or text in ("/start", "/panel"):
            self.awaiting = None
            await self.handle_callback(chat_id, action or "status")
            return
        if self.awaiting:
            kind, data = self.awaiting
            self.awaiting = None
            try:
                await self.handle_input(chat_id, kind, data, text)
            except Exception as e:
                await self.tg.send(chat_id, f"Failed: {e}")
                await self.show_panel(chat_id)
            return
        await self.show_panel(chat_id)

    async def handle_input(self, chat_id, kind, data, text):
        store, manager = self.store, self.manager
        if kind == "quantity":
            qty = int(text)
            if qty < 1 or qty > 200:
                raise ValueError("Quantity must be 1-200.")
            store.config["max_sessions"] = qty
            store.save_config()
            await manager.ensure_pool()
            await self.show_panel(chat_id, f"Max sessions set to {qty}.")
        elif kind in ("test", "ramcheck", "smart"):
            url = text if text.startswith("http") else "https://" + text
            await self.tg.send(chat_id, f"Opening {url} ...")
            result = await measure_url(manager, url)
            if kind == "test":
                await self.tg.send_photo(
                    chat_id, result["screenshot"],
                    f"{result['title']}\n{url}\nLoaded in "
                    f"{result['load_seconds']}s")
            elif kind == "ramcheck":
                await self.tg.send_photo(
                    chat_id, result["screenshot"],
                    f"RAM Check — {url}\n"
                    f"Load time: {result['load_seconds']}s\n"
                    f"RAM: {result['ram_mb']} MB "
                    f"(peak {result['peak_ram_mb']} MB)\n"
                    f"CPU: {result['cpu_percent']}%\n"
                    f"Page size: {result['page_kb']} KB")
            else:
                s = smart_suggestion(result["peak_ram_mb"])
                text_out = (
                    f"Smart Suggestion — {url}\n"
                    f"One session RAM: {result['ram_mb']} MB "
                    f"(peak {result['peak_ram_mb']} MB)\n"
                    f"Machine RAM: {s['total_ram_mb']} MB total, "
                    f"{s['free_ram_mb']} MB free\n"
                    f"CPU: {s['cores']} cores\n"
                    f"Maths: free {s['free_ram_mb']} - reserve "
                    f"{s['reserve_mb']} = usable {s['usable_mb']} MB; "
                    f"{s['usable_mb']} / {result['peak_ram_mb']} = "
                    f"{s['by_ram']} by RAM, {s['by_cpu']} by CPU\n"
                    f"Suggested: keep {s['suggested']} Chromium sessions\n"
                    f"Do not go above {s['hard_max']}.")
                await self.tg.send(chat_id, text_out, [[
                    btn(f"Set quantity to {s['suggested']}",
                        f"setqty:{s['suggested']}")]])
            await self.show_panel(chat_id)
        elif kind == "key_name":
            self.awaiting = ("key_limits", {"name": text[:40]})
            await self.tg.send(
                chat_id,
                "Send limits as: sessions daily expiry_days\n"
                "Example: 3 500 30  (use 0 for no limit)\n"
                "Or send 'default' for no limits.")
        elif kind == "key_limits":
            if text.lower() == "default":
                sl = dl = ex = None
            else:
                parts = [int(p) for p in text.split()]
                while len(parts) < 3:
                    parts.append(0)
                sl, dl, ex = [p or None for p in parts[:3]]
            plain, rec = store.create_key(data["name"], sl, dl, ex)
            base = (store.config.get("public_url")
                    or f"http://localhost:{store.config['api_port']}")
            await self.tg.send(
                chat_id,
                f"🔑 API key created ({rec['name']}). Shown ONCE, save it now:\n\n"
                f"Base URL:\n{base}\n\n"
                f"API Key:\n{plain}\n\n"
                f"Sessions limit: {sl or 'none'} · Daily: {dl or 'none'} · "
                f"Expiry days: {ex or 'none'}\n\n"
                f"Browser banane ke liye:\n"
                f"POST {base}/sessions\n"
                f"Header: X-API-Key: {plain}\n"
                f"Body: {{}}  (khali)\n"
                f"Jawab me ws_url milega — wahi browser hai.")
            await self.show_panel(chat_id)
        elif kind == "cookie_save_name":
            session = manager.sessions.get(data.get("session_id") or "")
            if not session or not session.alive():
                raise ValueError("That session is no longer alive.")
            name = text.strip()[:60]
            if not name:
                raise ValueError("Send a profile name.")
            info = await save_cookies_from_session(store, session, name)
            await self.tg.send(
                chat_id,
                f"Cookies saved as '{info['name']}': {info['cookies']} "
                f"cookies, {info['domains']} domains.")
            await self.cookies_menu(chat_id)
        elif kind == "proxy_base":
            self.awaiting = ("proxy_key", {"base_url": text.strip()})
            await self.tg.send(
                chat_id,
                "Ab proxy provider ki API KEY bhejo.\n"
                "Ye sirf is machine par band (chmod 600) rahegi, "
                "chat me wapas kabhi nahi dikhegi.")
        elif kind == "proxy_key":
            await self.tg.send(chat_id, "Provider se proxies la raha hu ...")
            await self.proxy_fetch_and_store(
                chat_id, data["base_url"], text.strip())
        elif kind == "proxy_manual":
            added = 0
            for line in text.splitlines():
                p = parse_proxy_entry(line)
                if p:
                    p["source"] = "manual"
                    store.proxy_data.setdefault("proxies", []).append(p)
                    added += 1
            store.save_proxies()
            await self.proxies_menu(
                chat_id, note=f"{added} proxies add ho gaye.")
        elif kind == "set_pool":
            qty = int(text)
            if qty < 0 or qty > 50:
                raise ValueError("Pool size must be 0-50.")
            store.config["pool_size"] = qty
            store.save_config()
            await manager.ensure_pool()
            await self.speed_menu(chat_id, note=f"Pool size set to {qty}.")
        elif kind == "set_queue":
            secs = float(text)
            if secs < 0 or secs > 600:
                raise ValueError("Queue timeout must be 0-600 seconds.")
            store.config["queue_timeout"] = secs
            store.save_config()
            await self.speed_menu(
                chat_id, note=f"Queue timeout set to {secs:g}s.")
        elif kind == "set_lowram":
            mbv = float(text)
            if mbv < 0 or mbv > 1048576:
                raise ValueError("Send MB value, e.g. 512.")
            store.config["low_ram_mb"] = mbv
            store.save_config()
            await self.speed_menu(
                chat_id, note=f"Low-RAM threshold set to {mbv:g} MB.")
        elif kind == "set_contexts":
            qty = int(text)
            if qty < 1 or qty > 50:
                raise ValueError("Contexts per browser must be 1-50.")
            store.config["contexts_per_browser"] = qty
            store.save_config()
            await self.speed_menu(
                chat_id, note=f"Contexts per browser set to {qty}. "
                              "New sessions use the new cap.")
        elif kind == "usage_time":
            t = text.strip()
            parts = t.split(":")
            if len(parts) != 2 or not (0 <= int(parts[0]) <= 23
                                       and 0 <= int(parts[1]) <= 59):
                raise ValueError("Send time as HH:MM, e.g. 21:30.")
            store.config["usage_report_time"] = "%02d:%02d" % (
                int(parts[0]), int(parts[1]))
            store.config["usage_report_enabled"] = True
            store.save_config()
            await self.usage_menu(chat_id)
        elif kind == "cf_token":
            self.awaiting = ("cf_account", {"token": text})
            await self.tg.send(chat_id, "Now send your Cloudflare Account ID.")
        elif kind == "cf_account":
            data["account_id"] = text
            self.awaiting = ("cf_hostname", data)
            await self.tg.send(
                chat_id,
                "Now send the public hostname, e.g. browser.example.com\n"
                "(its domain must be in this Cloudflare account)")
        elif kind == "cf_hostname":
            await self.tg.send(chat_id, "Connecting Cloudflare tunnel ...")
            public = await cloudflare_connect(
                store, data["token"], data["account_id"], text.strip())
            self.log("Cloudflare connected")
            await self.show_panel(
                chat_id, f"Cloudflare connected.\nPublic base URL: {public}")

    async def handle_callback(self, chat_id, data):
        store, manager = self.store, self.manager
        try:
            if data == "status":
                await self.show_panel(chat_id)
            elif data == "browser_start":
                await manager.start_browser()
                await self.show_panel(chat_id, "Browser started.")
            elif data == "browser_stop":
                await manager.stop_browser()
                await self.show_panel(chat_id, "Browser stopped.")
            elif data == "browser_restart":
                await manager.stop_browser()
                await manager.start_browser()
                await self.show_panel(chat_id, "Browser restarted.")
            elif data == "sessions":
                rows = []
                lines = ["Active sessions:"]
                for s in manager.sessions.values():
                    if s.alive():
                        lines.append(f"{s.id} · {s.current_url} · "
                                     f"{mb(s.rss())} MB")
                        rows.append([btn(f"Kill {s.id}", f"kill:{s.id}")])
                if not rows:
                    lines.append("None.")
                rows.append([btn("Kill all", "killall"),
                             btn("Back", "status")])
                await self.tg.send(chat_id, "\n".join(lines), rows)
            elif data.startswith("kill:"):
                await manager.close(data.split(":", 1)[1])
                await self.show_panel(chat_id, "Session closed.")
            elif data == "killall":
                await manager.close_all()
                await self.show_panel(chat_id, "All sessions closed.")
            elif data == "quantity":
                self.awaiting = ("quantity", {})
                await self.tg.send(
                    chat_id,
                    f"Current max sessions: {manager.max_sessions}\n"
                    "Send the new quantity (how many Chromium sessions may "
                    "run at one time).")
            elif data.startswith("setqty:"):
                qty = int(data.split(":", 1)[1])
                store.config["max_sessions"] = qty
                store.save_config()
                await manager.ensure_pool()
                await self.show_panel(chat_id, f"Max sessions set to {qty}.")
            elif data == "keys":
                rows = [[btn("Create API key", "key_create")]]
                base = (store.config.get("public_url")
                        or f"http://localhost:{store.config['api_port']}")
                lines = [f"🌐 Base URL: {base}",
                         "Browser: POST /sessions (header X-API-Key)",
                         "Page: POST /api/run",
                         "",
                         "API keys:"]
                for rec in store.keys:
                    if rec.get("revoked"):
                        continue
                    lines.append(
                        f"{rec['name']} · {rec['prefix']}... · "
                        f"sessions {rec.get('session_limit') or '∞'} · "
                        f"daily {rec.get('daily_limit') or '∞'} · "
                        f"used today {rec.get('used_today', 0)}")
                    rows.append([btn(f"Revoke {rec['name']}",
                                     f"key_revoke:{rec['id']}")])
                if len(lines) == 1:
                    lines.append("None yet.")
                rows.append([btn("Back", "status")])
                await self.tg.send(chat_id, "\n".join(lines), rows)
            elif data == "key_create":
                self.awaiting = ("key_name", {})
                await self.tg.send(chat_id, "Send a name for this API key.")
            elif data.startswith("key_revoke:"):
                store.revoke_key(data.split(":", 1)[1])
                await self.show_panel(chat_id, "API key revoked.")
            elif data == "test":
                self.awaiting = ("test", {})
                await self.tg.send(chat_id, "Send a URL to test.")
            elif data == "ramcheck":
                self.awaiting = ("ramcheck", {})
                await self.tg.send(chat_id, "Send the target URL for RAM check.")
            elif data == "smart":
                self.awaiting = ("smart", {})
                await self.tg.send(
                    chat_id, "Send the target URL for Smart Suggestion.")
            elif data == "cf_connect":
                self.awaiting = ("cf_token", {})
                url = store.config.get("video_channel_url") or "https://t.me/cloudflaretuto"
                await self.tg.send(
                    chat_id,
                    "☁️ Cloudflare Connect\n\n"
                    "🎬 Pehle video dekh lo: " + url + "\n\n"
                    "Steps:\n"
                    "1. dash.cloudflare.com kholo, login karo\n"
                    "2. Profile > My Profile > API Tokens\n"
                    "3. Create Token > Create Custom Token\n"
                    "4. Sirf ye 2 permission jodo:\n"
                    "   • Account > Cloudflare Tunnel > Edit\n"
                    "   • Zone > DNS > Edit\n"
                    "5. Token banao, copy karke yahi bhejo\n\n"
                    "Token sirf is machine par store hoga.",
                    [[{"text": "🎬 Video Dekho", "url": url}]])
            elif data == "cf_disconnect":
                await cloudflare_disconnect(store)
                await self.show_panel(
                    chat_id, "Cloudflare disconnected. Public URL is off; "
                             "localhost API still works.")
            elif data == "maintenance":
                store.config["maintenance"] = not store.config.get("maintenance")
                store.save_config()
                await self.show_panel(
                    chat_id,
                    f"Maintenance {'ON — new sessions paused' if store.config['maintenance'] else 'OFF'}.")
            elif data == "cookies":
                await self.cookies_menu(chat_id)
            elif data == "cookie_save":
                rows = []
                for sess in manager.sessions.values():
                    if sess.alive():
                        rows.append([btn(
                            f"{sess.id} · {sess.current_url}"[:60],
                            f"cookie_save_from:{sess.id}")])
                if not rows:
                    await self.tg.send(
                        chat_id,
                        "Koi live session nahi hai. Pehle API se session "
                        "banao, login karo, phir yaha se cookies save karo.")
                    await self.cookies_menu(chat_id)
                else:
                    rows.append([btn("Back", "cookies")])
                    await self.tg.send(
                        chat_id, "Kis session ki cookies save karu?", rows)
            elif data.startswith("cookie_save_from:"):
                self.awaiting = ("cookie_save_name",
                                 {"session_id": data.split(":", 1)[1]})
                await self.tg.send(
                    chat_id, "Is cookie profile ka naam bhejo, jaise: "
                             "instagram-login")
            elif data.startswith("cookie_load:"):
                name = data.split(":", 1)[1]
                sess = await manager.create(owner_key_id="__admin__",
                                            cookie_profile=name)
                await self.tg.send(
                    chat_id,
                    f"Session {sess.id} ban gaya, '{name}' cookies load "
                    f"ho gayi. API se is session ko use karo, ya Sessions "
                    f"me jaakar band kar do.")
                await self.cookies_menu(chat_id)
            elif data.startswith("cookie_del:"):
                name = data.split(":", 1)[1]
                store.cookie_profiles.pop(name, None)
                store.save_cookie_profiles()
                await self.cookies_menu(chat_id)
            elif data == "device":
                await self.device_menu(chat_id)
            elif data.startswith("device_set:"):
                name, _profile = resolve_device(data.split(":", 1)[1], store)
                store.config["default_device"] = name
                store.save_config()
                await self.device_menu(chat_id)
            elif data == "proxies":
                await self.proxies_menu(chat_id)
            elif data == "proxy_connect":
                self.awaiting = ("proxy_base", {})
                await self.tg.send(
                    chat_id,
                    "Proxy provider ka BASE URL bhejo, jaise:\n"
                    "https://api.example-proxies.com\n"
                    "Uske baad main API key maangunga.")
            elif data == "proxy_refresh":
                provider = store.proxy_data.get("provider") or {}
                if not provider.get("base_url"):
                    await self.proxies_menu(chat_id, note="Pehle connect karo.")
                else:
                    await self.tg.send(chat_id, "Proxies refresh kar raha hu ...")
                    await self.proxy_fetch_and_store(
                        chat_id, provider["base_url"],
                        provider.get("api_key", ""))
            elif data == "proxy_disconnect":
                store.proxy_data = {"provider": {}, "proxies": []}
                store.save_proxies()
                await self.proxies_menu(
                    chat_id, note="Disconnect ho gaya. Key aur proxies "
                                  "bhool gaya hu.")
            elif data == "proxy_manual":
                self.awaiting = ("proxy_manual", {})
                await self.tg.send(
                    chat_id,
                    "Proxies bhejo, ek line me ek:\n"
                    "host:port\nuser:pass@host:port")
            elif data == "proxy_list":
                rows = []
                lines = ["Proxies (password chhupa hai):"]
                for p in store.proxy_list()[:30]:
                    state = ("working" if p.get("working")
                             else "failed" if p.get("working") is False
                             else "untested")
                    lat = f" {p['latency_ms']}ms" if p.get("latency_ms") else ""
                    lines.append(f"{store.masked_proxy(p)} · {state}{lat}")
                    rows.append([btn(f"Delete {p['host']}:{p['port']}",
                                     f"proxy_del:{p['id']}")])
                if len(lines) == 1:
                    lines.append("None.")
                rows.append([btn("Back", "proxies")])
                await self.tg.send(chat_id, "\n".join(lines), rows)
            elif data.startswith("proxy_del:"):
                pid = data.split(":", 1)[1]
                store.proxy_data["proxies"] = [
                    p for p in store.proxy_list() if p.get("id") != pid]
                store.save_proxies()
                await self.proxies_menu(chat_id, note="Proxy delete ho gaya.")
            elif data == "proxy_test":
                proxies = store.proxy_list()
                if not proxies:
                    await self.proxies_menu(chat_id, note="Koi proxy hai hi nahi.")
                else:
                    await self.tg.send(chat_id, "Proxies test kar raha hu ...")
                    working, tested, fastest = await test_proxies(proxies)
                    store.save_proxies()
                    await self.proxies_menu(
                        chat_id,
                        note=f"Test: {working}/{tested} working"
                             + (f", fastest {fastest}ms" if fastest else ""))
            elif data == "usage":
                await self.usage_menu(chat_id)
            elif data == "usage_time":
                self.awaiting = ("usage_time", {})
                await self.tg.send(
                    chat_id, "Daily usage report ka time bhejo (HH:MM), "
                             "jaise 21:30.")
            elif data == "usage_toggle":
                store.config["usage_report_enabled"] = not store.config.get(
                    "usage_report_enabled", True)
                store.save_config()
                await self.usage_menu(chat_id)
            elif data == "speed":
                await self.speed_menu(chat_id)
            elif data == "set_pool":
                self.awaiting = ("set_pool", {})
                await self.tg.send(
                    chat_id, "Warm pool size bhejo (0 = pool band, "
                             "jaise 2).")
            elif data == "set_queue":
                self.awaiting = ("set_queue", {})
                await self.tg.send(
                    chat_id, "Queue timeout seconds me bhejo "
                             "(0 = queue nahi, seedha 429; jaise 30).")
            elif data == "set_lowram":
                self.awaiting = ("set_lowram", {})
                await self.tg.send(
                    chat_id, "Low-RAM threshold MB me bhejo, jaise 512. "
                             "Isse kam free RAM ho to purane idle "
                             "sessions band honge.")
            elif data == "set_contexts":
                self.awaiting = ("set_contexts", {})
                await self.tg.send(
                    chat_id,
                    "Ek Chromium par kitne users (contexts) rakhu? "
                    "Jaise 5. Zyada = kam RAM per user, lekin ek browser "
                    "band ho to utne users ek saath girenge.")
            elif data == "logs":
                await self.tg.send(
                    chat_id,
                    "Last log lines:\n" + ("\n".join(
                        (self.log_lines + manager.log_lines)[-20:])
                                           or "No errors logged."))
                await self.show_panel(chat_id)
        except Exception as e:
            self.log(f"error: {e}")
            await self.tg.send(chat_id, f"Failed: {e}")
            await self.show_panel(chat_id)

    async def poll(self):
        offset = 0
        while True:
            try:
                data = await self.tg.call(
                    "getUpdates", {"offset": offset, "timeout": 50})
                for update in data.get("result", []):
                    offset = update["update_id"] + 1
                    await self.handle_update(update)
            except Exception as e:
                self.log(f"poll error: {e}")
                await asyncio.sleep(5)

    async def alerts(self):
        last_alert = 0
        admin = int(self.store.config.get("admin_id") or 0)
        while True:
            await asyncio.sleep(60)
            if not admin or now() - last_alert < 1800:
                continue
            vm = psutil.virtual_memory()
            msg = None
            if not self.manager.browser_on:
                msg = "Alert: browser is OFF."
            elif mb(vm.available) < 256:
                msg = f"Alert: low RAM — {mb(vm.available)} MB free."
            if msg:
                last_alert = now()
                try:
                    await self.tg.send(admin, msg)
                except Exception:
                    pass


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
async def serve():
    from aiohttp import web
    store = Store()
    manager = SessionManager(store)
    await manager.ensure_pool()
    app = make_api(store, manager)
    runner = web.AppRunner(app)
    await runner.setup()
    port = int(store.config["api_port"])
    await web.TCPSite(runner, os.environ.get("BP_HOST", "127.0.0.1"), port).start()
    print(f"Browser Panel API on http://localhost:{port}", flush=True)
    tasks = [asyncio.create_task(manager.reaper()),
             asyncio.create_task(manager.watchdog()),
             asyncio.create_task(manager.health_loop())]
    if store.config.get("bot_token"):
        tg = Telegram(store.config["bot_token"])
        bot = Bot(store, manager, tg)
        manager.alert_cb = bot.send_alert
        tasks.append(asyncio.create_task(bot.poll()))
        tasks.append(asyncio.create_task(bot.alerts()))
        tasks.append(asyncio.create_task(bot.daily_usage_loop()))
        print("Telegram admin bot polling.", flush=True)
    await asyncio.gather(*tasks)


def main():
    if "--create-key" in sys.argv:
        store = Store()
        name = sys.argv[sys.argv.index("--create-key") + 1] \
            if len(sys.argv) > sys.argv.index("--create-key") + 1 else "cli"
        plain, rec = store.create_key(name)
        print(plain)
        return
    asyncio.run(serve())


if __name__ == "__main__":
    main()
