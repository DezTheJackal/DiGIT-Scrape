#!/usr/bin/env python3
# Copyright 2026 DezTheJackal
# Licensed under the Apache License, Version 2.0 (see LICENSE).
"""
DiGIT-Scrape v1.2.1 - Async OSINT exposure scraper
===================================================

Identifiers : email, username, full name, domain, phone, IP (auto-detected)
Checks      : breaches (free APIs), username footprint + profile extraction,
              DNS/CT/RDAP/TLS/headers/Wayback/InternetDB, leak dorks, dangling-CNAME
              takeover candidates, optional consent-gated personal exposure search
              (links only, no media is ever downloaded)
Reliability : per-host pacing + jitter, consistent browser header profiles, identity
              rotation on blocks, Retry-After handling, proxy/Tor rotation, canary
              (false-positive) detection, 404 confirmation, cooldown re-pass.
              It does NOT solve CAPTCHAs or defeat challenge pages: blocked = reported.
Reports     : results.json, report.md, report.html, SHA256SUMS.json

Requirements: Python 3.9+, `pip install aiohttp`
Optional    : `pip install phonenumbers`  (phone analysis)
              `pip install aiohttp-socks` (SOCKS5 proxies / --tor)
API keys    : Settings -> API keys in the menu (stored in ~/.config/digit_scrape/keys.json, chmod 600),
              or env vars (HUNTER_API_KEY, VT_API_KEY, ... see --list-apis)

Usage
-----
  python3 digit_scrape.py                         # interactive 1-10 menu
  python3 digit_scrape.py -t john@example.com
  python3 digit_scrape.py -t "John Smith" --permute
  python3 digit_scrape.py -t example.com --stealth 2
  python3 digit_scrape.py -t jsmith --type username --deep
  python3 digit_scrape.py -b targets.txt -o ./cases/case01 --tor
  python3 digit_scrape.py -t john@example.com --pivot --exposure --consent-ref CLIENT-042
  python3 digit_scrape.py --list-apis             # free OSINT API registry + key status
  python3 digit_scrape.py --set-key hunter        # save a key (hidden prompt)
  python3 digit_scrape.py --selftest

Batch file: one target per line, '#' comment lines and trailing ' # notes', optional 'type:value' prefix
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import getpass
import hashlib
import html as htmlmod
import ipaddress
import json
import logging
import os
import random
import re
import ssl
import string
import sys
import time
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional

try:
    import aiohttp
except ImportError:  # pragma: no cover
    sys.exit("[!] Missing dependency: pip install aiohttp")

try:
    import phonenumbers
    from phonenumbers import carrier as pn_carrier
    from phonenumbers import geocoder as pn_geo
    from phonenumbers import timezone as pn_tz
except ImportError:
    phonenumbers = None

__version__ = "1.2.1"
TOOL = "DiGIT-Scrape"
ACCEPT_FILE = Path.home() / ".digit_scrape_accepted"
log = logging.getLogger("digit")

# --------------------------------------------------------------------------- #
# Look & feel
# --------------------------------------------------------------------------- #
LOGO = r"""
    ____  _ ________________   _____
   / __ \(_) ____/  _/_  __/  / ___/______________ _____  ___
  / / / / / / __ / /  / /_____\__ \/ ___/ ___/ __ `/ __ \/ _ \
 / /_/ / / /_/ // /  / /_____/__/ / /__/ /  / /_/ / /_/ /  __/
/_____/_/\____/___/ /_/     /____/\___/_/   \__,_/ .___/\___/
                                                /_/
"""

DISCLAIMER = """\
LEGAL DISCLAIMER
 This tool is for LAWFUL, AUTHORIZED use only: investigating your own
 identifiers, or those of a person or organisation that has given you
 explicit permission (e.g. a client engagement, victim support, DFIR/OSINT
 work within scope). Stalking, harassment, doxxing, locating or exposing
 people without consent, or accessing/distributing intimate imagery is
 illegal in most jurisdictions (e.g. POPIA and the Cybercrimes Act in South
 Africa, GDPR, the UK Online Safety Act, US state/federal NCII laws).
 DiGIT-Scrape only queries public sources and free APIs, never downloads
 explicit media, and never reports plaintext passwords. If you encounter
 content depicting minors: stop, do not save or share it, and report it to
 the IWF (report.iwf.org.uk), NCMEC, or local law enforcement.
 The authors accept NO liability for misuse. You are solely responsible
 for complying with all applicable laws and the terms of the services queried."""


class C:
    on = True
    R, G, Y, B, M, CY, W, D, X = ("\033[91m", "\033[92m", "\033[93m", "\033[94m",
                                  "\033[95m", "\033[96m", "\033[97m", "\033[90m", "\033[0m")

    @classmethod
    def c(cls, color: str, text: str) -> str:
        return f"{color}{text}{cls.X}" if cls.on else text


def banner() -> None:
    grad = [201, 165, 129, 51, 45, 39]
    for i, ln in enumerate(LOGO.strip("\n").splitlines()):
        print(f"\033[38;5;{grad[i % len(grad)]}m{ln}{C.X}" if C.on else ln)
    print(C.c(C.M, f"  >> {TOOL} v{__version__}") + C.c(C.D, "  |  async OSINT exposure scraper  |  by DezTheJackal"))
    print(C.c(C.D, "  " + "=" * 62) + "\n")


_SECRET_Q = re.compile(r"([?&](?:api_key|apikey|key|token|access_key)=)[^&\s]+", re.I)


def redact(text: Any) -> str:
    """Strip API keys from URLs/exception text before they reach logs."""
    return _SECRET_Q.sub(r"\1***", str(text))


def ok(msg): print(C.c(C.G, "[+] ") + msg)
def info(msg): print(C.c(C.CY, "[*] ") + msg)
def warn(msg): print(C.c(C.Y, "[!] ") + msg)
def bad(msg): print(C.c(C.R, "[x] ") + msg)
def hot(msg): print(C.c(C.R, "[!!] ") + C.c(C.W, msg))


def accept_terms(auto: bool) -> None:
    print(C.c(C.Y, DISCLAIMER) + "\n")
    if auto or ACCEPT_FILE.exists():
        return
    if not sys.stdin.isatty():
        sys.exit("[!] Terms not accepted. Re-run with --accept (non-interactive).")
    if input(C.c(C.M, "Type 'I AGREE' to confirm authorised use: ")).strip() != "I AGREE":
        sys.exit("[!] Terms not accepted.")
    try:
        ACCEPT_FILE.write_text(datetime.now(timezone.utc).isoformat())
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Resilient HTTP layer
#   - realistic, internally consistent browser header profiles (sticky per host)
#   - per-host pacing with jitter (different hosts still run fully in parallel)
#   - block detection -> rotate identity/proxy, honour Retry-After, back off
#   - never hammers: long cooldowns return "blocked" instead of retrying
# --------------------------------------------------------------------------- #
def _chrome(v: str, plat: str, ua_plat: str) -> dict:
    return {
        "User-Agent": f"Mozilla/5.0 ({ua_plat}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Ch-Ua": f'"Chromium";v="{v}", "Google Chrome";v="{v}", "Not?A_Brand";v="99"',
        "Sec-Ch-Ua-Mobile": "?0", "Sec-Ch-Ua-Platform": f'"{plat}"',
        "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1", "Upgrade-Insecure-Requests": "1",
    }


def _firefox(v: str, ua_plat: str) -> dict:
    return {
        "User-Agent": f"Mozilla/5.0 ({ua_plat}; rv:{v}.0) Gecko/20100101 Firefox/{v}.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1", "Upgrade-Insecure-Requests": "1",
    }


PROFILES = [
    _chrome("141", "Windows", "Windows NT 10.0; Win64; x64"),
    _chrome("140", "Linux", "X11; Linux x86_64"),
    _chrome("141", "macOS", "Macintosh; Intel Mac OS X 10_15_7"),
    _firefox("143", "Windows NT 10.0; Win64; x64"),
    _firefox("143", "X11; Linux x86_64"),
    {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                   "Version/18.1 Safari/605.1.15",
     "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
     "Accept-Language": "en-US,en;q=0.9"},
]
STEALTH_GAP = {0: 0.0, 1: 0.4, 2: 1.2, 3: 3.5}   # min seconds between hits to the SAME host
MAX_COOLDOWN_WAIT = 25.0
STRONG_BLOCK_MARKERS = ("just a moment...", "cf-chl", "px-captcha", "datadome", "pardon our interruption",
                        "attention required! | cloudflare", "enable javascript and cookies to continue")


class Resp(NamedTuple):
    status: int
    text: str
    url: str
    blocked: bool = False
    headers: Optional[dict] = None


def detect_block(status: int, text: str) -> bool:
    """True when the response is an anti-bot/rate-limit wall rather than a real answer."""
    if status in (403, 429, 503, 999, 520, 521, 522, 523, 524):
        return True
    if status in (200, 202, 401) and text:
        low = text[:30000].lower()
        return any(m in low for m in STRONG_BLOCK_MARKERS)
    return False


def retry_after_seconds(h: Any) -> Optional[float]:
    ra = h.get("Retry-After")
    if ra and ra.strip().isdigit():
        return float(ra)
    reset = h.get("X-RateLimit-Reset", "")
    if h.get("X-RateLimit-Remaining") == "0" and reset.isdigit():
        return max(0.0, float(reset) - time.time())
    return None


class HostState:
    __slots__ = ("lock", "next_ok", "cooldown_until", "profile", "proxy", "blocks")

    def __init__(self, profile: int, proxy: int):
        self.lock = asyncio.Lock()
        self.next_ok = 0.0
        self.cooldown_until = 0.0
        self.profile = profile
        self.proxy = proxy
        self.blocks = 0


class Http:
    def __init__(self, timeout: float, threads: int, proxies: Optional[list] = None, stealth: int = 1):
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.sem = asyncio.Semaphore(threads)
        self.search_lock = asyncio.Lock()
        self.proxies: list = proxies or [None]
        self.stealth = stealth
        self.gap = STEALTH_GAP[stealth]
        self.hosts: dict[str, HostState] = {}
        self.sessions: dict = {}
        self.requests = 0
        self.block_events = 0
        self.search_used: Counter = Counter()

    async def __aenter__(self) -> "Http":
        return self

    async def __aexit__(self, *exc) -> None:
        for s in self.sessions.values():
            await s.close()

    def host(self, url: str) -> HostState:
        h = urllib.parse.urlparse(url).netloc.lower()
        if h not in self.hosts:
            self.hosts[h] = HostState(random.randrange(len(PROFILES)), random.randrange(len(self.proxies)))
        return self.hosts[h]

    def rotate(self, url: str) -> None:
        st = self.host(url)
        st.profile = (st.profile + 1) % len(PROFILES)

    def reset_host(self, url: str) -> None:
        self.host(url).cooldown_until = 0.0

    def _session(self, proxy: Optional[str]):
        if proxy not in self.sessions:
            if proxy and proxy.startswith("socks"):
                try:
                    from aiohttp_socks import ProxyConnector
                except ImportError:
                    sys.exit("[!] SOCKS/Tor proxies need: pip install aiohttp-socks")
                self.sessions[proxy] = aiohttp.ClientSession(
                    timeout=self.timeout, connector=ProxyConnector.from_url(proxy))
            else:
                self.sessions[proxy] = aiohttp.ClientSession(
                    timeout=self.timeout, connector=aiohttp.TCPConnector(limit=0, ttl_dns_cache=300))
        return self.sessions[proxy], (None if (proxy and proxy.startswith("socks")) else proxy)

    async def _pace(self, st: HostState, slow: bool) -> None:
        async with st.lock:
            wait = st.next_ok - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            gap = self.gap * (3 if slow else 1)
            st.next_ok = time.monotonic() + gap * random.uniform(0.6, 1.8)

    async def request(self, method: str, url: str, *, retries: int = 2, max_bytes: int = 750_000,
                      pace: bool = True, accept_json: bool = False, slow: bool = False, detect_blocks: bool = True,
                      headers: Optional[dict] = None, **kw) -> Optional[Resp]:
        st = self.host(url)
        last: Optional[Resp] = None
        for attempt in range(retries + 1):
            if pace and self.gap:
                await self._pace(st, slow)
            wait = st.cooldown_until - time.monotonic()
            if wait > 0:
                if wait > MAX_COOLDOWN_WAIT:
                    return last or Resp(429, "", url, True)
                await asyncio.sleep(wait)
            hdr = dict(PROFILES[st.profile])
            if accept_json:
                hdr["Accept"] = "application/json,text/plain;q=0.9,*/*;q=0.5"
                hdr.pop("Upgrade-Insecure-Requests", None)
                hdr["Sec-Fetch-Dest"] = "empty" if "Sec-Fetch-Dest" in hdr else None
                hdr = {k: v for k, v in hdr.items() if v is not None}
            if headers:
                hdr.update(headers)
            proxy = self.proxies[st.proxy % len(self.proxies)]
            try:
                async with self.sem:
                    self.requests += 1
                    sess, pkw = self._session(proxy)
                    async with sess.request(method, url, headers=hdr, proxy=pkw, **kw) as r:
                        raw = await r.content.read(max_bytes)
                        text = decode_body(raw, r.charset)
                        hmap = {k.lower(): v for k, v in r.headers.items()}
                        resp = Resp(r.status, text, str(r.url), detect_block(r.status, text) if detect_blocks else False, hmap)
                        ra = retry_after_seconds(r.headers)
            except Exception as e:  # noqa: BLE001 - a failed request must never abort a whole module
                if isinstance(e, (aiohttp.ClientError, asyncio.TimeoutError, OSError)):
                    log.debug("%s %s failed (%s) attempt %d", method, redact(url), redact(e), attempt + 1)
                else:
                    log.warning("unexpected error on %s %s: %s: %s", method, redact(url), type(e).__name__, redact(e))
                if len(self.proxies) > 1:
                    st.proxy += 1  # dead/slow proxy: move on
                if attempt < retries:
                    await asyncio.sleep(random.uniform(0.8, 1.6) * (attempt + 1))
                continue
            last = resp
            if not resp.blocked:
                if resp.status in (500, 502, 504) and attempt < retries:
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                return resp
            # blocked: new browser identity (+ new exit if available), back off, try again
            self.block_events += 1
            st.blocks += 1
            st.profile = (st.profile + 1) % len(PROFILES)
            if len(self.proxies) > 1:
                st.proxy += 1
            delay = ra if ra is not None else (2 ** attempt) + random.uniform(0.5, 1.5)
            st.cooldown_until = time.monotonic() + delay
            if delay > MAX_COOLDOWN_WAIT:
                return resp
        return last

    async def get(self, url: str, **kw) -> Optional[Resp]:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> Optional[Resp]:
        return await self.request("POST", url, **kw)


def decode_body(raw: bytes, charset: Optional[str]) -> str:
    """Decode using the declared charset; fall back to UTF-8 for missing/unknown ones."""
    if not raw:
        return ""
    try:
        return raw.decode(charset or "utf-8", errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def jparse(resp: Optional[Resp]) -> Any:
    if not resp:
        return None
    try:
        return json.loads(resp.text)
    except (ValueError, TypeError):
        return None


# --------------------------------------------------------------------------- #
# Target detection
# --------------------------------------------------------------------------- #
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
PHONE_RE = re.compile(r"^\+?[\d\s().\-]{7,20}$")
USER_RE = re.compile(r"^[A-Za-z0-9._\-]{2,40}$")
KINDS = ("email", "username", "name", "domain", "phone", "ip")


@dataclass(frozen=True)
class Target:
    kind: str
    value: str

    def __str__(self) -> str:
        return f"{self.kind}:{self.value}"


def detect_kind(raw: str) -> Target:
    v = raw.strip()
    if ":" in v and v.split(":", 1)[0].lower() in KINDS:
        k, val = v.split(":", 1)
        k, val = k.lower(), val.strip()
        return Target(k, val.lower() if k in ("email", "domain") else val)
    if EMAIL_RE.match(v):
        return Target("email", v.lower())
    try:
        return Target("ip", str(ipaddress.ip_address(v)))
    except ValueError:
        pass
    digits = re.sub(r"\D", "", v)
    if PHONE_RE.match(v) and len(digits) >= 7 and (v.startswith("+") or len(digits) >= 9):
        return Target("phone", v)
    host = re.sub(r"^https?://", "", v, flags=re.I).split("/")[0].lower()
    if " " not in v and DOMAIN_RE.match(host):
        return Target("domain", host.removeprefix("www."))
    if v.startswith("@") or (" " not in v and USER_RE.match(v)):
        return Target("username", v.lstrip("@"))
    return Target("name", re.sub(r"\s+", " ", v))


def name_permutations(full: str) -> list[str]:
    parts = [re.sub(r"[^a-z0-9]", "", p.lower()) for p in full.split()]
    parts = [p for p in parts if p]
    if len(parts) < 2:
        return []
    f, l = parts[0], parts[-1]
    cands = {f + l, f"{f}.{l}", f"{f}_{l}", f"{f}-{l}", f[0] + l, f"{f[0]}.{l}",
             f + l[0], l + f, f"{l}.{f}", l + f[0], f + l + "1"}
    return sorted(c for c in cands if 3 <= len(c) <= 30)


# --------------------------------------------------------------------------- #
# Shared helpers: DoH DNS, InternetDB, search dorks
# --------------------------------------------------------------------------- #
DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}


async def doh(http: Http, name: str, rtype: str) -> list[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={rtype}"
    j = jparse(await http.get(url, headers={"Accept": "application/dns-json"}, pace=False, retries=1))
    if not isinstance(j, dict):
        return []
    want = DNS_TYPES[rtype]
    return [a["data"].replace('" "', "").strip('"').rstrip(".") if rtype in ("CNAME", "NS", "MX", "PTR")
            else a["data"].replace('" "', "").strip('"')
            for a in j.get("Answer", []) if a.get("type") == want and "data" in a]


RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
               5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
               11211: "Memcached", 27017: "MongoDB"}


async def internetdb(http: Http, ip: str) -> dict:
    """Shodan InternetDB (free, keyless): open ports, CPEs, CVEs, tags."""
    r = await http.get(f"https://internetdb.shodan.io/{ip}", retries=1)
    j = jparse(r)
    if not r or r.status != 200 or not isinstance(j, dict):
        return {}
    return {"ports": j.get("ports", []), "vulns": j.get("vulns", []), "cpes": j.get("cpes", []),
            "hostnames": j.get("hostnames", []), "tags": j.get("tags", [])}


DDG_LINK = re.compile(r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S)
TAG = re.compile(r"<[^>]+>")


async def _search_ddg(http: Http, query: str, limit: int) -> Optional[list]:
    r = await http.post("https://html.duckduckgo.com/html/", data={"q": query},
                        headers={"Referer": "https://html.duckduckgo.com/"}, retries=1)
    await asyncio.sleep(random.uniform(2.0, 4.5) if http.stealth else 1.0)
    if not r or r.blocked or r.status != 200 or "anomaly-modal" in r.text:
        return None
    out = []
    for href, title in DDG_LINK.findall(r.text):
        if href.startswith("//"):
            href = "https:" + href
        q = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
        url = urllib.parse.unquote(q["uddg"][0]) if "uddg" in q else href
        out.append({"title": htmlmod.unescape(TAG.sub("", title)).strip()[:140], "url": url})
        if len(out) >= limit:
            break
    return out


async def _search_brave(http: Http, query: str, limit: int, key: str) -> Optional[list]:
    r = await http.get(f"https://api.search.brave.com/res/v1/web/search?q={urllib.parse.quote(query)}"
                       f"&count={min(limit, 20)}", headers={"X-Subscription-Token": key},
                       accept_json=True, retries=1, detect_blocks=False)
    await asyncio.sleep(1.1)  # free plan allows ~1 request/second
    j = jparse(r)
    if not r or r.status != 200 or not isinstance(j, dict):
        return None
    return [{"title": _clean(x.get("title", ""), 140), "url": x.get("url", "")}
            for x in (j.get("web") or {}).get("results", [])][:limit]


async def _search_serpapi(http: Http, query: str, limit: int, key: str) -> Optional[list]:
    r = await http.get(f"https://serpapi.com/search.json?engine=google&num={min(limit, 20)}"
                       f"&q={urllib.parse.quote(query)}&api_key={key}", accept_json=True, retries=1,
                       detect_blocks=False)
    j = jparse(r)
    if not r or r.status != 200 or not isinstance(j, dict) or j.get("error"):
        return None
    return [{"title": _clean(x.get("title", ""), 140), "url": x.get("link", "")}
            for x in j.get("organic_results", [])][:limit]


async def search(http: Http, query: str, limit: int = 10) -> Optional[list]:
    """Web search with automatic provider fallback: Brave API -> SerpAPI -> DuckDuckGo (keyless).
    Returns None when every provider is blocked/failed (that is not the same as 'no results')."""
    async with http.search_lock:
        for prov in ("brave", "serpapi", "ddg"):
            key = get_key(prov) if prov != "ddg" else "-"
            if not key:
                continue
            res = (await _search_ddg(http, query, limit) if prov == "ddg" else
                   await (_search_brave if prov == "brave" else _search_serpapi)(http, query, limit, key))
            if res is not None:
                http.search_used[prov] += 1
                return res
    return None


def dorks_for(value: str, kind: str) -> dict[str, list[str]]:
    q = f'"{value}"'
    d: dict[str, list[str]] = {
        "pastes": [f'{q} (site:pastebin.com OR site:rentry.co OR site:paste.ee OR '
                   f'site:justpaste.it OR site:ghostbin.co OR site:controlc.com)'],
        "code_leaks": [f'{q} (password OR passwd OR api_key OR secret OR token) '
                       f'(site:github.com OR site:gitlab.com OR site:bitbucket.org)'],
        "documents": [f'{q} (filetype:pdf OR filetype:xls OR filetype:xlsx OR filetype:csv '
                      f'OR filetype:sql OR filetype:txt)'],
        "breach_mentions": [f'{q} (leak OR leaked OR breach OR dump OR database)'],
    }
    if kind in ("name", "username"):
        d["profiles"] = [f'{q} (site:linkedin.com OR site:facebook.com OR site:instagram.com '
                         f'OR site:x.com OR site:tiktok.com)']
    return d


def exposure_dorks(value: str) -> list[str]:
    q = f'"{value}"'
    return [f'{q} (nude OR nudes OR "leaked photos" OR "private photos" OR "leaked video")',
            f'{q} (onlyfans OR fansly OR "sex tape") leak']


async def run_dorks(http: Http, dorks: dict[str, list[str]], per: int = 8) -> dict:
    res: dict[str, Any] = {}
    for cat, queries in dorks.items():
        hits: list[dict] = []
        blocked = False
        for q in queries:
            r = await search(http, q, per)
            if r is None:
                blocked = True
            else:
                hits += r
        res[cat] = {"hits": hits, "search_blocked": blocked, "queries": queries}
    return res


# --------------------------------------------------------------------------- #
# Profile extraction (HTML meta / JSON-LD / rel=me / JSON APIs)
# --------------------------------------------------------------------------- #
_META1 = re.compile(r'<meta[^>]+?(?:property|name)\s*=\s*["\']([^"\']+)["\'][^>]*?content\s*=\s*["\']([^"\']*)["\']', re.I)
_META2 = re.compile(r'<meta[^>]+?content\s*=\s*["\']([^"\']*)["\'][^>]*?(?:property|name)\s*=\s*["\']([^"\']+)["\']', re.I)
_LD = re.compile(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', re.I | re.S)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_HREF = re.compile(r'href\s*=\s*["\'](https?://[^"\'#\s]+)', re.I)
_RELME = re.compile(r'<(?:a|link)[^>]+rel\s*=\s*["\'][^"\']*\bme\b[^"\']*["\'][^>]*href\s*=\s*["\']([^"\']+)', re.I)
_MAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,24}")
SOCIAL_HOSTS = ("twitter.com", "x.com", "instagram.com", "linkedin.com", "github.com", "gitlab.com",
                "youtube.com", "facebook.com", "t.me", "tiktok.com", "twitch.tv", "reddit.com",
                "keybase.io", "medium.com", "mastodon.social", "bsky.app", "linktr.ee", "patreon.com",
                "ko-fi.com", "about.me")
JUNK_MAIL = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".js", ".css", "example.com", "sentry", "wixpress",
             "domain.com", "email.com")


def _clean(s: Any, n: int = 300) -> str:
    return htmlmod.unescape(TAG.sub("", str(s))).strip()[:n]


def extract_profile(body: str, own_url: str = "") -> dict:
    out: dict[str, Any] = {}
    meta: dict[str, str] = {}
    for k, v in _META1.findall(body):
        meta.setdefault(k.lower(), _clean(v))
    for v, k in _META2.findall(body):
        meta.setdefault(k.lower(), _clean(v))
    t = _TITLE.search(body)
    if t:
        out["title"] = _clean(t.group(1), 160)
    for key, dst in (("og:title", "og_title"), ("og:description", "description"), ("description", "description"),
                     ("og:image", "image"), ("og:site_name", "site_name"), ("twitter:creator", "twitter_creator"),
                     ("author", "author"), ("profile:username", "username")):
        if meta.get(key) and dst not in out:
            out[dst] = meta[key]
    # JSON-LD Person / ProfilePage
    stack: list = []
    for blob in _LD.findall(body)[:6]:
        try:
            stack.append(json.loads(blob))
        except ValueError:
            continue
    while stack:
        n = stack.pop()
        if isinstance(n, list):
            stack.extend(n)
        elif isinstance(n, dict):
            stack.extend(v for k, v in n.items() if k in ("@graph", "mainEntity"))
            types = n.get("@type")
            types = types if isinstance(types, list) else [types]
            if "Person" in types:
                addr = n.get("address")
                if isinstance(addr, dict):
                    addr = ", ".join(str(addr.get(x)) for x in ("addressLocality", "addressRegion", "addressCountry")
                                     if addr.get(x))
                works = n.get("worksFor")
                works = works.get("name") if isinstance(works, dict) else works
                img = n.get("image")
                img = img.get("url") if isinstance(img, dict) else img
                for k, v in (("name", n.get("name")), ("description", n.get("description")),
                             ("job_title", n.get("jobTitle")), ("location", addr), ("works_for", works),
                             ("image", img), ("url", n.get("url"))):
                    if v and isinstance(v, (str, int)):
                        out.setdefault(k, _clean(v))
                same = n.get("sameAs")
                same = [same] if isinstance(same, str) else (same or [])
                out.setdefault("links", [])
                out["links"] += [s for s in same if isinstance(s, str)]
    # outbound identity links
    own_host = urllib.parse.urlparse(own_url).netloc.lower().removeprefix("www.")
    links = list(out.get("links", [])) + _RELME.findall(body)
    for h in _HREF.findall(body):
        host = urllib.parse.urlparse(h).netloc.lower().removeprefix("www.")
        if host and host != own_host and any(host == s or host.endswith("." + s) for s in SOCIAL_HOSTS) \
                and "/share" not in h and "intent/" not in h:
            links.append(h)
    seen, uniq = set(), []
    for l in links:
        l = htmlmod.unescape(l)
        if l.startswith("http") and l.lower() not in seen:
            seen.add(l.lower())
            uniq.append(l)
    if uniq:
        out["links"] = uniq[:20]
    else:
        out.pop("links", None)
    mails = []
    for m in _MAIL.findall(body[:400_000]):
        m = m.lower()
        if not any(j in m for j in JUNK_MAIL) and m not in mails:
            mails.append(m)
    if mails:
        out["emails"] = mails[:10]
    return out


J_KEYS = ("name", "login", "username", "handle", "displayName", "display_name", "bio", "about", "aboutMe",
          "description", "location", "currentLocation", "company", "blog", "website", "html_url", "url",
          "profileUrl", "avatar_url", "avatar", "created_at", "created", "createdAt", "followers", "following",
          "followersCount", "followsCount", "postsCount", "public_repos", "email", "id", "twitter_username",
          "title", "country", "joined", "karma", "link_karma", "comment_karma", "preferredUsername")


def json_summary(j: Any) -> dict:
    if isinstance(j, dict) and isinstance(j.get("them"), list) and j["them"] and isinstance(j["them"][0], dict):
        u = j["them"][0]  # Keybase
        prof = u.get("profile") or {}
        proofs = [f"{p.get('proof_type')}:{p.get('nametag')}"
                  for p in (u.get("proofs_summary") or {}).get("all", [])]
        out = {"username": (u.get("basics") or {}).get("username"), "name": prof.get("full_name"),
               "location": prof.get("location"), "bio": prof.get("bio")}
        out = {k: v for k, v in out.items() if v}
        if proofs:
            out["linked_accounts"] = proofs
        return out
    if isinstance(j, dict) and isinstance(j.get("entry"), list) and j["entry"]:
        j = j["entry"][0]                               # Gravatar
    elif isinstance(j, dict) and isinstance(j.get("data"), dict):
        j = j["data"]                                   # Reddit
    elif isinstance(j, list) and j and isinstance(j[0], dict):
        j = j[0]                                        # GitLab
    if not isinstance(j, dict):
        return {}
    out = {k: (v[:300] if isinstance(v, str) else v) for k, v in j.items()
           if k in J_KEYS and isinstance(v, (str, int, float, bool)) and v not in ("", None)}
    if "created_utc" in j and isinstance(j["created_utc"], (int, float)):
        out["created"] = datetime.fromtimestamp(j["created_utc"], timezone.utc).isoformat()
    if "name" not in out:
        nm = out.get("displayName") or out.get("display_name")
        if nm:
            out["name"] = nm
    if "location" not in out and out.get("currentLocation"):
        out["location"] = out["currentLocation"]
    return out


# --------------------------------------------------------------------------- #
# Case context / findings
# --------------------------------------------------------------------------- #
@dataclass
class Ctx:
    args: argparse.Namespace
    findings: list = field(default_factory=list)
    canary: dict = field(default_factory=dict)

    def finding(self, sev: str, target: Target, text: str) -> None:
        self.findings.append({"severity": sev, "target": str(target), "finding": text})
        {"HIGH": hot, "MEDIUM": warn, "LOW": info, "INFO": info}[sev](f"{target.value}: {text}")


# --------------------------------------------------------------------------- #
# Module: email
# --------------------------------------------------------------------------- #
SENSITIVE_CLASSES = ("password", "credit", "card", "bank", "financial", "health", "medical",
                     "sexual", "private message", "government", "passport", "social security",
                     "ssn", "physical address", "biometric", "photo", "nude", "chat log",
                     "auth token", "security question", "browsing", "payment", "income")
ADULT_HINTS = ("adult", "dating", "friendfinder", "ashley", "onlyfans", "fansly", "xvideos",
               "xhamster", "porn", "fetlife", "swinger", "escort")
DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "yopmail.com",
              "trashmail.com", "sharklasers.com", "getnada.com", "dispostable.com", "maildrop.cc",
              "throwawaymail.com", "temp-mail.org"}
MX_PROVIDERS = (("google", "Google Workspace/Gmail"), ("outlook", "Microsoft 365"), ("protonmail", "Proton Mail"),
                ("zoho", "Zoho"), ("yahoodns", "Yahoo"), ("icloud", "Apple iCloud"), ("mimecast", "Mimecast"),
                ("pphosted", "Proofpoint"), ("fastmail", "Fastmail"))


def is_sensitive(classes: list) -> list:
    return sorted({c for c in classes if any(s in c.lower() for s in SENSITIVE_CLASSES)})


async def breach_xon(http: Http, email: str) -> list[dict]:
    e = urllib.parse.quote(email)
    r = await http.get(f"https://api.xposedornot.com/v1/check-email/{e}")
    if not r or r.status != 200:
        return []
    j = jparse(r)
    names = []
    if isinstance(j, dict):
        for b in j.get("breaches") or []:
            names += b if isinstance(b, list) else [b]
    if not names:
        return []
    details = {}
    ra = jparse(await http.get(f"https://api.xposedornot.com/v1/breach-analytics?email={e}"))
    try:
        for d in ra["ExposedBreaches"]["breaches_details"]:
            details[d.get("breach", "")] = d
    except (KeyError, TypeError):
        pass
    out = []
    for n in names:
        d = details.get(n, {})
        classes = [x.strip() for x in str(d.get("xposed_data", "")).split(";") if x.strip()]
        out.append({"source": "XposedOrNot", "name": n, "date": str(d.get("xposed_date", "")),
                    "data_classes": classes, "industry": d.get("industry", ""), "records": d.get("xposed_records")})
    return out


async def breach_leakcheck(http: Http, email: str) -> list[dict]:
    j = jparse(await http.get(f"https://leakcheck.io/api/public?check={urllib.parse.quote(email)}"))
    if not isinstance(j, dict) or not j.get("success") or not j.get("found"):
        return []
    fields = [str(f) for f in j.get("fields", [])]
    return [{"source": "LeakCheck", "name": s.get("name", "?"), "date": s.get("date", ""),
             "data_classes": fields, "industry": "", "records": None} for s in j.get("sources", [])]


async def breach_hibp(http: Http, email: str, key: str) -> list[dict]:
    r = await http.get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}?truncateResponse=false",
        headers={"hibp-api-key": key})
    j = jparse(r)
    if not r or r.status != 200 or not isinstance(j, list):
        return []
    return [{"source": "HIBP", "name": b.get("Name", "?"), "date": b.get("BreachDate", ""),
             "data_classes": b.get("DataClasses", []), "industry": b.get("Domain", ""),
             "records": b.get("PwnCount")} for b in j]


def domain_age_days(rdap: dict) -> Optional[int]:
    reg = (rdap.get("events") or {}).get("registration")
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(reg.replace("Z", "+00:00"))).days
    except (AttributeError, ValueError):
        return None


async def mod_email(http: Http, t: Target, ctx: Ctx) -> dict:
    email = t.value
    domain = email.split("@", 1)[1]
    gh = hashlib.md5(email.encode()).hexdigest()  # noqa: S324 (Gravatar requires MD5)
    key = get_key("hibp")
    mx, grav, rdap, pgp, rep, xon, lc, *hibp = await asyncio.gather(
        doh(http, domain, "MX"), http.get(f"https://gravatar.com/{gh}.json"),
        http.get(f"https://rdap.org/domain/{domain}"),
        http.get(f"https://keys.openpgp.org/vks/v1/by-email/{urllib.parse.quote(email)}", max_bytes=4000, retries=1),
        http.get(f"https://emailrep.io/{urllib.parse.quote(email)}", retries=1,
                 headers={"Key": get_key("emailrep")} if get_key("emailrep") else None),
        breach_xon(http, email), breach_leakcheck(http, email),
        *([breach_hibp(http, email, key)] if key else []))
    res: dict[str, Any] = {"mx": mx, "deliverable_domain": bool(mx)}
    mxs = " ".join(mx).lower()
    res["mail_provider"] = next((n for k, n in MX_PROVIDERS if k in mxs), "self-hosted/other" if mx else None)
    res["disposable_domain"] = domain in DISPOSABLE
    if res["disposable_domain"]:
        ctx.finding("LOW", t, "Disposable e-mail domain")
    rd = rdap_summary(jparse(rdap))
    age = domain_age_days(rd)
    if age is not None:
        res["domain_age_days"] = age
        if age < 180:
            ctx.finding("LOW", t, f"Email domain registered only {age} days ago")
    if pgp and pgp.status == 200 and "BEGIN PGP" in pgp.text:
        res["pgp_key_published"] = True
        ctx.finding("INFO", t, "Public PGP key published on keys.openpgp.org")
    er = jparse(rep)
    if isinstance(er, dict) and "reputation" in er:
        d = er.get("details") or {}
        res["emailrep"] = {"reputation": er.get("reputation"), "suspicious": er.get("suspicious"),
                           "references": er.get("references"), "first_seen": d.get("first_seen"),
                           "last_seen": d.get("last_seen"), "credentials_leaked": d.get("credentials_leaked"),
                           "data_breach": d.get("data_breach"), "malicious_activity": d.get("malicious_activity"),
                           "spoofable": d.get("spoofable"), "profiles": d.get("profiles", [])}
        if d.get("malicious_activity"):
            ctx.finding("HIGH", t, "EmailRep reports malicious activity for this address")
        if d.get("profiles"):
            ctx.finding("LOW", t, "Linked online profiles (EmailRep): " + ", ".join(d["profiles"][:10]))
    gj = jparse(grav)
    if grav and grav.status == 200 and isinstance(gj, dict) and gj.get("entry"):
        e = gj["entry"][0]
        res["gravatar"] = {"display_name": e.get("displayName"), "username": e.get("preferredUsername"),
                           "location": e.get("currentLocation"), "url": e.get("profileUrl"),
                           "accounts": [a.get("url") for a in e.get("accounts", [])]}
        ctx.finding("LOW", t, f"Gravatar profile found ({e.get('preferredUsername')})")
    if not mx:
        ctx.finding("INFO", t, f"No MX records for {domain}")

    merged: dict[str, dict] = {}
    for b in (x for lst in [xon, lc, *hibp] for x in lst):
        k = b["name"].lower()
        if k in merged:
            merged[k]["data_classes"] = sorted(set(merged[k]["data_classes"]) | set(b["data_classes"]))
            merged[k]["source"] += f"+{b['source']}"
        else:
            merged[k] = b
    breaches = sorted(merged.values(), key=lambda b: b["date"] or "", reverse=True)
    for b in breaches:
        b["sensitive_classes"] = is_sensitive(b["data_classes"])
        b["adult_or_dating"] = any(h in (b["name"] + str(b["industry"])).lower() for h in ADULT_HINTS)
    res["breaches"] = breaches
    if breaches:
        ctx.finding("MEDIUM", t, f"Found in {len(breaches)} breach(es): "
                    + ", ".join(b["name"] for b in breaches[:8]) + ("..." if len(breaches) > 8 else ""))
        for b in breaches:
            if b["sensitive_classes"]:
                ctx.finding("HIGH", t, f"Breach '{b['name']}' exposed sensitive data: "
                            + ", ".join(b["sensitive_classes"]))
            if b["adult_or_dating"]:
                ctx.finding("HIGH", t, f"Breach '{b['name']}' is adult/dating-related")
    else:
        ok(f"{email}: no breaches found in queried free sources")
    res["dorks"] = await run_dorks(http, dorks_for(email, "email")) if ctx.args.dorks else {}
    return res


# --------------------------------------------------------------------------- #
# Module: username
# --------------------------------------------------------------------------- #
@dataclass
class Site:
    name: str
    url: str
    method: str = "status"       # status | msg | marker | nonempty_json
    arg: Optional[str] = None
    cat: str = "social"          # social | dev | gaming | misc | adult (adult is consent-gated)
    nf: tuple = (404,)           # statuses that mean "does not exist"
    alt: tuple = ()              # alternate endpoints tried when the primary is blocked


SITES = [
    Site("GitHub", "https://github.com/{}", cat="dev", alt=("https://api.github.com/users/{}",)),
    Site("GitLab", "https://gitlab.com/api/v4/users?username={}", "nonempty_json", cat="dev"),
    Site("Bitbucket", "https://api.bitbucket.org/2.0/workspaces/{}", cat="dev"),
    Site("Codeberg", "https://codeberg.org/{}", cat="dev"),
    Site("Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}&fields=basics,profile,proofs_summary",
         "msg", "[null]", "dev"),
    Site("Dev.to", "https://dev.to/{}", cat="dev"),
    Site("Replit", "https://replit.com/@{}", cat="dev"),
    Site("PyPI", "https://pypi.org/user/{}/", cat="dev"),
    Site("DockerHub", "https://hub.docker.com/v2/users/{}/", cat="dev"),
    Site("HackerNews", "https://hacker-news.firebaseio.com/v0/user/{}.json", "marker", '"id"', "dev"),
    Site("TryHackMe", "https://tryhackme.com/api/user/exist/{}", "marker", '"success":true', "dev"),
    Site("Launchpad", "https://launchpad.net/~{}", cat="dev"),
    Site("SourceForge", "https://sourceforge.net/u/{}/", cat="dev"),
    Site("Wikipedia", "https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={}&format=json",
         "msg", '"missing"', "misc"),
    Site("Reddit", "https://www.reddit.com/user/{}/about.json",
         alt=("https://old.reddit.com/user/{}/about.json", "https://api.reddit.com/user/{}/about")),
    Site("Mastodon.social", "https://mastodon.social/@{}"),
    Site("Bluesky", "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social",
         nf=(400, 404)),
    Site("Medium", "https://medium.com/@{}"),
    Site("Tumblr", "https://{}.tumblr.com"),
    Site("Blogger", "https://{}.blogspot.com"),
    Site("Pinterest", "https://www.pinterest.com/{}/"),
    Site("SoundCloud", "https://soundcloud.com/{}"),
    Site("Bandcamp", "https://bandcamp.com/{}"),
    Site("Mixcloud", "https://www.mixcloud.com/{}/"),
    Site("Last.fm", "https://www.last.fm/user/{}"),
    Site("Letterboxd", "https://letterboxd.com/{}/"),
    Site("Flickr", "https://www.flickr.com/people/{}/"),
    Site("Behance", "https://www.behance.net/{}"),
    Site("Dribbble", "https://dribbble.com/{}"),
    Site("Vimeo", "https://vimeo.com/{}"),
    Site("Patreon", "https://www.patreon.com/{}"),
    Site("Ko-fi", "https://ko-fi.com/{}"),
    Site("Linktree", "https://linktr.ee/{}"),
    Site("About.me", "https://about.me/{}"),
    Site("Gravatar", "https://en.gravatar.com/{}.json"),
    Site("Disqus", "https://disqus.com/by/{}/"),
    Site("Imgur", "https://imgur.com/user/{}"),
    Site("Wattpad", "https://www.wattpad.com/user/{}"),
    Site("Scratch", "https://scratch.mit.edu/users/{}/"),
    Site("Speaker Deck", "https://speakerdeck.com/{}"),
    Site("Instructables", "https://www.instructables.com/member/{}/"),
    Site("Pastebin", "https://pastebin.com/u/{}", cat="misc"),
    Site("Steam", "https://steamcommunity.com/id/{}", "msg", "The specified profile could not be found", "gaming"),
    Site("Chess.com", "https://api.chess.com/pub/player/{}", cat="gaming"),
    Site("Lichess", "https://lichess.org/api/user/{}", cat="gaming"),
    # Consent-gated (--exposure): presence = possible account or impersonation to verify
    Site("OnlyFans", "https://onlyfans.com/{}", cat="adult"),
    Site("Chaturbate", "https://chaturbate.com/{}/", cat="adult"),
    Site("Pornhub", "https://www.pornhub.com/users/{}", cat="adult"),
]

USERNAME_OK = re.compile(r"^[A-Za-z0-9._\-]{2,40}$")
REASONS = {"blocked": "blocked by anti-bot/rate-limit after identity rotation, back-off and cooldown retry",
           "unreliable": "site returned a hit for a random canary username (false-positive risk)",
           "uncertain": "ambiguous response (redirect/login wall or unexpected status)",
           "error": "network error"}


def classify(site: Site, resp: Optional[Resp], username: str) -> str:
    if resp is None:
        return "error"
    if resp.blocked:
        return "blocked"
    if resp.status in site.nf:
        return "not_found"
    if resp.status != 200:
        return "uncertain"
    if site.method == "status" and username.lower() not in resp.url.lower():
        return "uncertain"  # bounced to a login wall / homepage: cannot trust a 200
    body = resp.text
    squashed = body.replace(" ", "")
    if site.method == "status":
        return "found"
    if site.method == "msg":
        return "not_found" if (site.arg in body or site.arg in squashed) else "found"
    if site.method == "marker":
        return "found" if (site.arg in body or site.arg in squashed) else "not_found"
    if site.method == "nonempty_json":
        return "found" if jparse(resp) else "not_found"
    return "uncertain"


def _is_api(site: Site) -> bool:
    return site.method == "nonempty_json" or "/api" in site.url or "api." in site.url or ".json" in site.url


async def check_site(http: Http, site: Site, username: str, ctx: Ctx, slow: bool = False):
    q = urllib.parse.quote(username, safe="")
    url = site.url.format(q)
    resp = await http.get(url, retries=2, max_bytes=300_000, accept_json=_is_api(site), slow=slow)
    state = classify(site, resp, username)
    if state == "blocked":                      # fall back to alternate endpoints
        for alt in site.alt:
            u2 = alt.format(q)
            r2 = await http.get(u2, retries=1, max_bytes=300_000, accept_json=True, slow=slow)
            s2 = classify(site, r2, username)
            if s2 != "blocked":
                state, url, resp = s2, u2, r2
                break
    if state == "not_found" and ctx.args.confirm404:   # 404 must be reproducible under a different identity
        await asyncio.sleep(random.uniform(0.4, 1.2))
        http.rotate(url)
        r2 = await http.get(url, retries=1, max_bytes=300_000, accept_json=_is_api(site), slow=True)
        if classify(site, r2, username) != "not_found":
            state = "uncertain"
    return state, url, resp


async def _canary(http: Http, site: Site, ctx: Ctx) -> bool:
    name = "zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=11))
    state, _, _ = await check_site(http, site, name, ctx)
    return state != "found"


async def site_reliable(http: Http, site: Site, ctx: Ctx) -> bool:
    if not ctx.args.canary:
        return True
    if site.name not in ctx.canary:
        ctx.canary[site.name] = asyncio.ensure_future(_canary(http, site, ctx))
    return await ctx.canary[site.name]


async def enrich_github(http: Http, user: str) -> dict:
    """--deep: profile API + e-mail addresses published in public push-event commit metadata."""
    hdr = {"Accept": "application/vnd.github+json"}
    if get_key("github"):
        hdr["Authorization"] = f"Bearer {get_key('github')}"
    u = urllib.parse.quote(user)
    uj = jparse(await http.get(f"https://api.github.com/users/{u}", headers=hdr, accept_json=True))
    out = json_summary(uj) if isinstance(uj, dict) else {}
    ev = jparse(await http.get(f"https://api.github.com/users/{u}/events/public?per_page=100",
                               headers=hdr, accept_json=True))
    emails: dict[str, str] = {}
    if isinstance(ev, list):
        for e in ev:
            if e.get("type") == "PushEvent":
                for c in (e.get("payload") or {}).get("commits", []):
                    a = c.get("author") or {}
                    if a.get("email") and "noreply" not in a["email"]:
                        emails[a["email"]] = a.get("name", "")
    if emails:
        out["commit_emails"] = [{"email": k, "name": v} for k, v in emails.items()]
    return out


async def mod_username(http: Http, t: Target, ctx: Ctx) -> dict:
    u = t.value
    if not USERNAME_OK.match(u):
        return {"error": "invalid username characters/length"}
    pool = [s for s in SITES + ctx.args.extra_sites
            if s.cat != "adult" or (ctx.args.exposure and t not in ctx.args.derived)]
    random.shuffle(pool)

    async def one(site: Site):
        if not await site_reliable(http, site, ctx):
            return site, "unreliable", site.url.format(urllib.parse.quote(u, safe="")), None
        st, url, resp = await check_site(http, site, u, ctx)
        return site, st, url, resp

    rows = list(await asyncio.gather(*(one(s) for s in pool)))
    blocked = [i for i, r in enumerate(rows) if r[1] == "blocked"]
    recovered = 0
    if blocked and ctx.args.stealth >= 1:
        info(f"{u}: {len(blocked)} site(s) blocked - cooling down, then retrying slowly")
        await asyncio.sleep(random.uniform(6, 10))

        async def retry(i: int):
            site = rows[i][0]
            http.reset_host(site.url)
            http.rotate(site.url)
            st, url, resp = await check_site(http, site, u, ctx, slow=True)
            return i, (site, st, url, resp)
        for i, row in await asyncio.gather(*(retry(i) for i in blocked)):
            recovered += row[1] != "blocked"
            rows[i] = row

    found, uncertain = [], []
    for site, st, url, resp in rows:
        if st == "found":
            prof: dict = {}
            if resp is not None:
                prof = json_summary(jparse(resp)) if resp.text.lstrip()[:1] in ("{", "[") \
                    else extract_profile(resp.text, url)
            found.append({"site": site.name, "category": site.cat, "url": url, "profile": prof})
        elif st != "not_found":
            uncertain.append({"site": site.name, "url": url, "state": st, "reason": REASONS.get(st, st)})
    if ctx.args.deep:
        for f in found:
            if f["site"] == "GitHub":
                f["profile"].update(await enrich_github(http, u))
    for f in found:
        adult = f["category"] == "adult"
        ctx.finding("HIGH" if adult else "LOW", t, f"Profile on {f['site']}: {f['url']}"
                    + (" (verify: account or impersonation?)" if adult else ""))
        p = f["profile"]
        if p.get("emails") or p.get("commit_emails"):
            ctx.finding("MEDIUM", t, f"Contact e-mail(s) exposed via {f['site']} profile/metadata")
    if not found:
        ok(f"{u}: no profiles confirmed on {len(pool)} sites ({len(uncertain)} uncertain)")
    res: dict[str, Any] = {"checked": len(pool), "found": found, "uncertain": uncertain,
                           "blocked_recovered": recovered}
    res["dorks"] = await run_dorks(http, dorks_for(u, "username")) if ctx.args.dorks else {}
    return res


# --------------------------------------------------------------------------- #
# Module: name
# --------------------------------------------------------------------------- #
async def mod_name(http: Http, t: Target, ctx: Ctx) -> dict:
    res: dict[str, Any] = {"username_permutations": name_permutations(t.value)}
    res["dorks"] = await run_dorks(http, dorks_for(t.value, "name"))
    for cat, d in res["dorks"].items():
        if d["hits"] and cat in ("pastes", "code_leaks", "breach_mentions", "documents"):
            ctx.finding("MEDIUM", t, f"{len(d['hits'])} indexed hit(s) in '{cat}' dork - review manually")
        if d["search_blocked"]:
            ctx.finding("INFO", t, f"Search engine blocked dork '{cat}' (retry later / use --proxy / --tor)")
    return res


# --------------------------------------------------------------------------- #
# Module: domain
# --------------------------------------------------------------------------- #
INTERESTING = re.compile(
    r"(\.(sql|bak|old|zip|tar|gz|7z|rar|env|log|csv|xlsx?|db|sqlite3?|pem|key|conf|cfg|ini|dump)(\?|$)"
    r"|/\.git|/\.env|/\.svn|backup|phpinfo|wp-config|/admin|id_rsa)", re.I)
SENSITIVE_PATH = re.compile(r"(admin|backup|private|internal|config|conf|dump|db|staging|test|dev|secret|api|login|"
                            r"upload|tmp|old)", re.I)
TAKEOVER = ("github.io", "herokuapp.com", "herokudns.com", "s3.amazonaws.com", "s3-website", "azurewebsites.net",
            "cloudapp.net", "trafficmanager.net", "blob.core.windows.net", "pantheonsite.io", "ghost.io",
            "bitbucket.io", "readthedocs.io", "surge.sh", "netlify.app", "zendesk.com", "unbouncepages.com",
            "helpjuice.com", "statuspage.io", "cargocollective.com", "webflow.io", "fastly.net")
SEC_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options",
               "referrer-policy", "permissions-policy")
_GEN = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)


def rdap_summary(j: Any) -> dict:
    if not isinstance(j, dict):
        return {}
    events = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
    registrar = None
    for ent in j.get("entities", []):
        if "registrar" in ent.get("roles", []):
            try:
                registrar = [x for x in ent["vcardArray"][1] if x[0] == "fn"][0][3]
            except (KeyError, IndexError, TypeError):
                pass
    return {"name": j.get("ldhName") or j.get("name"), "status": j.get("status"), "registrar": registrar,
            "events": events, "nameservers": [n.get("ldhName") for n in j.get("nameservers", [])],
            "country": j.get("country"),
            "range": f"{j.get('startAddress')}-{j.get('endAddress')}" if j.get("startAddress") else None}


async def tls_info(host: str) -> dict:
    ctx = ssl.create_default_context()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, 443, ssl=ctx, server_hostname=host), 8)
        cert = writer.get_extra_info("ssl_object").getpeercert()
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass
    except (OSError, ssl.SSLError, asyncio.TimeoutError) as e:
        return {"error": str(e)[:120]}
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
    issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName")
    return {"issuer": issuer, "not_after": cert["notAfter"], "days_left": days,
            "san": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:60]}


async def mod_domain(http: Http, t: Target, ctx: Ctx) -> dict:
    d = t.value
    direct = http.proxies == [None]   # never open raw sockets around a configured proxy/Tor
    a, aaaa, mx, ns, txt, dmarc, rdap, crt, wb, home, robots, sectxt, sitemap, tls = await asyncio.gather(
        *(doh(http, d, x) for x in ("A", "AAAA", "MX", "NS", "TXT")), doh(http, f"_dmarc.{d}", "TXT"),
        http.get(f"https://rdap.org/domain/{d}"),
        http.get(f"https://crt.sh/?q=%25.{d}&output=json", retries=3),
        http.get(f"https://web.archive.org/cdx/search/cdx?url={d}&matchType=domain&output=json"
                 f"&fl=original,statuscode&collapse=urlkey&limit=3000", retries=2),
        http.get(f"https://{d}/", retries=1, max_bytes=200_000),
        http.get(f"https://{d}/robots.txt", retries=1, max_bytes=100_000),
        http.get(f"https://{d}/.well-known/security.txt", retries=1, max_bytes=20_000),
        http.get(f"https://{d}/sitemap.xml", retries=1, max_bytes=2_000),
        tls_info(d) if direct else asyncio.sleep(0, {"skipped": "proxy/Tor active (no direct sockets)"}))
    res: dict[str, Any] = {"dns": {"A": a, "AAAA": aaaa, "MX": mx, "NS": ns, "TXT": txt}}
    spf = [x for x in txt if x.lower().startswith("v=spf1")]
    res["email_security"] = {"spf": spf, "dmarc": dmarc}
    if not spf:
        ctx.finding("LOW", t, "No SPF record (domain spoofable)")
    if not dmarc:
        ctx.finding("LOW", t, "No DMARC record (domain spoofable)")
    elif any("p=none" in x.replace(" ", "").lower() for x in dmarc):
        ctx.finding("LOW", t, "DMARC policy is p=none (monitor only)")
    res["rdap"] = rdap_summary(jparse(rdap))
    res["tls"] = tls
    if isinstance(tls, dict) and isinstance(tls.get("days_left"), int) and tls["days_left"] < 21:
        ctx.finding("MEDIUM", t, f"TLS certificate expires in {tls['days_left']} day(s)")

    # web surface: headers, tech, robots, security.txt
    web: dict[str, Any] = {}
    if home and home.status and not home.blocked:
        h = home.headers or {}
        missing = [x for x in SEC_HEADERS if x not in h]
        web["security_headers_missing"] = missing
        web["tech"] = {k: h[k] for k in ("server", "x-powered-by", "x-generator", "via", "x-aspnet-version") if k in h}
        g = _GEN.search(home.text)
        if g:
            web["tech"]["generator"] = _clean(g.group(1), 80)
        if len(missing) >= 3:
            ctx.finding("LOW", t, f"Missing security headers: {', '.join(missing)}")
        if any(k in web["tech"] for k in ("x-powered-by", "x-aspnet-version")):
            ctx.finding("LOW", t, "Technology/version disclosure in response headers")
    elif home and home.blocked:
        web["note"] = "homepage fetch blocked by anti-bot; header analysis skipped"
    web["robots_txt"] = bool(robots and robots.status == 200 and not robots.blocked)
    web["security_txt"] = bool(sectxt and sectxt.status == 200 and "contact" in sectxt.text.lower())
    web["sitemap_xml"] = bool(sitemap and sitemap.status == 200)
    if web["robots_txt"]:
        dis = []
        for p in re.findall(r"(?im)^\s*disallow:\s*(\S+)", robots.text):
            if p not in dis:
                dis.append(p)
        web["robots_disallow"] = dis[:40]
        sens = [p for p in dis if SENSITIVE_PATH.search(p)]
        if sens:
            ctx.finding("LOW", t, f"robots.txt reveals potentially sensitive paths: {', '.join(sens[:6])}")
    if not web["security_txt"]:
        ctx.finding("INFO", t, "No security.txt (no published vulnerability-disclosure contact)")
    res["web"] = web

    # subdomains: certificate transparency + live cert SAN
    subs: set[str] = set()
    cj = jparse(crt)
    if isinstance(cj, list):
        for row in cj:
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if n.endswith(d):
                    subs.add(n)
    if isinstance(tls, dict):
        for n in tls.get("san", []):
            n = n.lower().lstrip("*.")
            if n.endswith(d):
                subs.add(n)
    sublist = sorted(subs)[: ctx.args.max_subs]

    async def resolve(sub: str):
        ips, cn = await asyncio.gather(doh(http, sub, "A"), doh(http, sub, "CNAME"))
        return sub, ips, cn
    live: dict[str, list] = {}
    takeover: list[dict] = []
    if sublist:
        for sub, ips, cn in await asyncio.gather(*(resolve(s) for s in sublist)):
            live[sub] = ips
            for target in cn:
                if any(target.endswith(sfx) or sfx in target for sfx in TAKEOVER):
                    if not await doh(http, target, "A") and not await doh(http, target, "AAAA"):
                        takeover.append({"subdomain": sub, "cname": target})
    res["subdomains"] = [{"name": s, "ips": live.get(s, []), "resolves": bool(live.get(s))} for s in sublist]
    if subs:
        ok(f"{d}: {len(subs)} subdomains via CT/cert ({sum(1 for v in live.values() if v)} resolving)")
    res["takeover_candidates"] = takeover
    for tk in takeover:
        ctx.finding("MEDIUM", t, f"Dangling CNAME (possible subdomain takeover): {tk['subdomain']} -> {tk['cname']}")

    # exposure intel for the apex IPs
    ipdb: dict[str, Any] = {}
    for ip in a[:3]:
        r = await internetdb(http, ip)
        if r:
            ipdb[ip] = r
            risky = [f"{p}/{RISKY_PORTS[p]}" for p in r["ports"] if p in RISKY_PORTS]
            if risky:
                ctx.finding("MEDIUM", t, f"{ip} exposes risky service(s): {', '.join(risky)}")
            if r["vulns"]:
                ctx.finding("MEDIUM", t, f"{ip}: InternetDB lists {len(r['vulns'])} CVE(s) (version-based, unverified)")
    res["internetdb"] = ipdb

    cand: list[str] = []
    wj = jparse(wb)
    if isinstance(wj, list):
        cand = sorted({row[0] for row in wj[1:] if INTERESTING.search(row[0])})[:200]
    res["archived_sensitive_candidates"] = cand
    if cand:
        ctx.finding("MEDIUM", t, f"{len(cand)} archived URL(s) look like sensitive files "
                    "(backups/dumps/env/git) - verify and check if still exposed")
    res["dorks"] = await run_dorks(http, dorks_for(d, "domain")) if ctx.args.dorks else {}
    return res


# --------------------------------------------------------------------------- #
# Module: phone / ip
# --------------------------------------------------------------------------- #
async def mod_phone(http: Http, t: Target, ctx: Ctx) -> dict:
    res: dict[str, Any] = {"input": t.value}
    variants = {t.value}
    if phonenumbers:
        try:
            n = phonenumbers.parse(t.value, ctx.args.region)
            res.update({"valid": phonenumbers.is_valid_number(n),
                        "e164": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164),
                        "country": pn_geo.description_for_number(n, "en"),
                        "carrier": pn_carrier.name_for_number(n, "en"),
                        "timezones": list(pn_tz.time_zones_for_number(n))})
            variants |= {res["e164"], phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                         phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL)}
        except phonenumbers.NumberParseException as e:
            res["parse_error"] = str(e)
    else:
        res["note"] = "install 'phonenumbers' for carrier/region analysis"
    q = " OR ".join(f'"{v}"' for v in sorted(variants))
    res["dorks"] = await run_dorks(http, {"pastes": [f"({q}) (site:pastebin.com OR site:rentry.co)"],
                                          "mentions": [f"({q})"]}) if ctx.args.dorks else {}
    return res


async def mod_ip(http: Http, t: Target, ctx: Ctx) -> dict:
    ptr, rdap, idb = await asyncio.gather(
        doh(http, ipaddress.ip_address(t.value).reverse_pointer, "PTR"),
        http.get(f"https://rdap.org/ip/{t.value}"), internetdb(http, t.value))
    if idb:
        risky = [f"{p}/{RISKY_PORTS[p]}" for p in idb["ports"] if p in RISKY_PORTS]
        if risky:
            ctx.finding("MEDIUM", t, f"Risky exposed service(s): {', '.join(risky)}")
        if idb["vulns"]:
            ctx.finding("MEDIUM", t, f"InternetDB lists {len(idb['vulns'])} CVE(s) (version-based, unverified)")
    return {"reverse_dns": ptr, "rdap": rdap_summary(jparse(rdap)), "internetdb": idb}


# --------------------------------------------------------------------------- #
# Module: exposure (consent-gated; links only, nothing is downloaded)
# --------------------------------------------------------------------------- #
GUIDANCE = {
    "stopncii": "https://stopncii.org - hash-based blocking across participating platforms "
                "(image never leaves the victim's device)",
    "google_removal": "Google 'Remove non-consensual explicit imagery from Google' request form",
    "take_it_down": "https://takeitdown.ncmec.org (only if the images were taken under 18)",
    "evidence": "Screenshot URL + timestamp, hash the evidence (see EvidenceVAULT), "
                "do NOT forward the images themselves",
    "legal_za": "Report to SAPS; the Cybercrimes Act 19 of 2020 criminalises disclosure of intimate images",
}


async def mod_exposure(http: Http, t: Target, ctx: Ctx) -> dict:
    res = await run_dorks(http, {"exposure": exposure_dorks(t.value)}, per=10)
    ex = res["exposure"]
    ex["note"] = ("Links/titles only. Results are search-engine matches, NOT confirmed matches to the "
                  "subject. A human must review - do not open/save explicit material unnecessarily.")
    if ex["hits"]:
        ctx.finding("HIGH", t, f"{len(ex['hits'])} indexed result(s) matched exposure keywords - "
                    "manual review required (see report)")
    elif ex["search_blocked"]:
        ctx.finding("INFO", t, "Search engine blocked exposure queries - retry later / use --proxy / --tor")
    else:
        ok(f"{t.value}: no indexed exposure matches in this pass (not proof of absence)")
    ex["takedown_guidance"] = GUIDANCE
    return ex


MODULES = {"email": mod_email, "username": mod_username, "name": mod_name,
           "domain": mod_domain, "phone": mod_phone, "ip": mod_ip}


# --------------------------------------------------------------------------- #
# API keys: built-in registry of free OSINT APIs + local key store
# --------------------------------------------------------------------------- #
CONF_DIR = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "digit_scrape"
KEYS_FILE = CONF_DIR / "keys.json"
KEYS: dict = {}


def load_keys() -> None:
    KEYS.clear()
    try:
        data = json.loads(KEYS_FILE.read_text())
        KEYS.update({k: v.strip() for k, v in data.items() if isinstance(v, str) and v.strip()})
    except (OSError, ValueError, AttributeError):
        pass


def save_keys() -> bool:
    try:
        CONF_DIR.mkdir(parents=True, exist_ok=True)
        tmp = KEYS_FILE.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # private from the first byte
        with os.fdopen(fd, "w") as f:
            json.dump(KEYS, f, indent=2)
        os.replace(tmp, KEYS_FILE)
        try:
            os.chmod(KEYS_FILE, 0o600)
        except OSError:
            pass
        return True
    except OSError as e:
        bad(f"Could not save keys: {e}")
        return False


def mask(key: str) -> str:
    return "****" + key[-4:] if len(key) > 8 else "****"


def get_key(api_id: str) -> Optional[str]:
    api = API_BY_ID.get(api_id)
    return (os.environ.get(api.env) if api else None) or KEYS.get(api_id)


async def _api_get(http: Http, url: str, headers: Optional[dict] = None, ok404: bool = False):
    """GET a keyed API. Returns (status, json | {'error': ...}); never raises."""
    r = await http.get(url, headers=headers, accept_json=True, retries=1, detect_blocks=False)
    if r is None:
        return None, {"error": "network error"}
    if r.status == 404 and ok404:
        return 404, None
    if r.status in (401, 403):
        return r.status, {"error": f"key rejected or plan lacks access (HTTP {r.status})"}
    if r.status == 429:
        return 429, {"error": "rate-limited or quota exceeded (HTTP 429)"}
    if r.status >= 400:
        return r.status, {"error": f"HTTP {r.status}"}
    return r.status, jparse(r)


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


async def api_hunter(http: Http, key: str, t: Target) -> dict:
    q = urllib.parse.quote(t.value)
    if t.kind == "email":
        st, j = await _api_get(http, f"https://api.hunter.io/v2/email-verifier?email={q}&api_key={key}")
        if st is None or st >= 400 or not isinstance(j, dict):
            return j or {"error": "no response"}
        d = j.get("data") or {}
        return {"status": d.get("status"), "score": d.get("score"), "disposable": d.get("disposable"),
                "webmail": d.get("webmail"), "accept_all": d.get("accept_all"), "smtp_check": d.get("smtp_check"),
                "sources": [{"domain": x.get("domain"), "url": x.get("uri"), "extracted_on": x.get("extracted_on"),
                             "still_on_page": x.get("still_on_page")} for x in (d.get("sources") or [])[:10]]}
    st, j = await _api_get(http, f"https://api.hunter.io/v2/domain-search?domain={q}&limit=10&api_key={key}")
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    d = j.get("data") or {}
    return {"organization": d.get("organization"), "email_pattern": d.get("pattern"),
            "emails": [{"email": e.get("value"), "type": e.get("type"), "confidence": e.get("confidence"),
                        "name": " ".join(x for x in (e.get("first_name"), e.get("last_name")) if x),
                        "position": e.get("position"), "sources": len(e.get("sources") or [])}
                       for e in d.get("emails", [])]}


async def api_virustotal(http: Http, key: str, t: Target) -> dict:
    path = "ip_addresses" if _is_ip(t.value) else "domains"
    st, j = await _api_get(http, f"https://www.virustotal.com/api/v3/{path}/{urllib.parse.quote(t.value)}",
                           {"x-apikey": key}, ok404=True)
    if st is None or st >= 400 or j is None or not isinstance(j, dict):
        return j or {"found": False}
    a = (j.get("data") or {}).get("attributes") or {}
    out = {"analysis": a.get("last_analysis_stats"), "reputation": a.get("reputation"),
           "categories": a.get("categories"), "tags": a.get("tags"), "registrar": a.get("registrar"),
           "as_owner": a.get("as_owner"), "asn": a.get("asn"), "country": a.get("country"),
           "network": a.get("network")}
    if isinstance(a.get("creation_date"), (int, float)):
        out["created"] = datetime.fromtimestamp(a["creation_date"], timezone.utc).date().isoformat()
    return {k: v for k, v in out.items() if v not in (None, "", {}, [])}


async def api_abuseipdb(http: Http, key: str, t: Target) -> dict:
    st, j = await _api_get(http, "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress="
                           + urllib.parse.quote(t.value), {"Key": key})
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    d = j.get("data") or {}
    return {"abuse_score": d.get("abuseConfidenceScore"), "total_reports": d.get("totalReports"),
            "distinct_reporters": d.get("numDistinctUsers"), "last_reported": d.get("lastReportedAt"),
            "isp": d.get("isp"), "usage_type": d.get("usageType"), "domain": d.get("domain"),
            "country": d.get("countryCode"), "is_tor": d.get("isTor"), "hostnames": d.get("hostnames")}


async def api_greynoise(http: Http, key: str, t: Target) -> dict:
    st, j = await _api_get(http, f"https://api.greynoise.io/v3/community/{urllib.parse.quote(t.value)}",
                           {"key": key}, ok404=True)
    if st == 404:
        return {"seen": False, "message": "IP not observed scanning the internet (GreyNoise)"}
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    return {k: j.get(k) for k in ("noise", "riot", "classification", "name", "last_seen", "link", "message")
            if j.get(k) not in (None, "")}


async def api_ipinfo(http: Http, key: str, t: Target) -> dict:
    st, j = await _api_get(http, f"https://ipinfo.io/{urllib.parse.quote(t.value)}?token={key}")
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    return {k: v for k, v in j.items() if k != "readme"}


async def api_shodan(http: Http, key: str, t: Target) -> dict:
    st, j = await _api_get(http, f"https://api.shodan.io/shodan/host/{urllib.parse.quote(t.value)}?key={key}",
                           ok404=True)
    if st == 404:
        return {"found": False}
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    vulns = j.get("vulns")
    return {"org": j.get("org"), "isp": j.get("isp"), "os": j.get("os"), "country": j.get("country_name"),
            "city": j.get("city"), "ports": j.get("ports"), "hostnames": j.get("hostnames"), "tags": j.get("tags"),
            "vulns": sorted(vulns) if isinstance(vulns, (list, dict)) else [], "last_update": j.get("last_update"),
            "services": [{"port": x.get("port"), "transport": x.get("transport"), "product": x.get("product"),
                          "version": x.get("version")} for x in j.get("data", [])][:25]}


async def api_securitytrails(http: Http, key: str, t: Target) -> dict:
    st, j = await _api_get(http, f"https://api.securitytrails.com/v1/domain/{urllib.parse.quote(t.value)}"
                           "/subdomains?children_only=false&include_inactive=true",
                           {"APIKEY": key, "Accept": "application/json"})
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    subs = [f"{x}.{t.value}" for x in j.get("subdomains", [])]
    return {"subdomain_count": len(subs), "subdomains": subs[:300]}


async def api_otx(http: Http, key: str, t: Target) -> dict:
    kind = "domain" if t.kind == "domain" else ("IPv6" if ":" in t.value else "IPv4")
    st, j = await _api_get(http, f"https://otx.alienvault.com/api/v1/indicators/{kind}/"
                           f"{urllib.parse.quote(t.value)}/general", {"X-OTX-API-KEY": key})
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    pi = j.get("pulse_info") or {}
    return {"pulse_count": pi.get("count", 0),
            "pulses": [{"name": p.get("name"), "tags": (p.get("tags") or [])[:8], "modified": p.get("modified")}
                       for p in pi.get("pulses", [])[:8]],
            "asn": j.get("asn"), "country": j.get("country_name"), "whois": j.get("whois")}


async def api_urlscan(http: Http, key: str, t: Target) -> dict:
    st, j = await _api_get(http, f"https://urlscan.io/api/v1/search/?size=15&q=domain:{urllib.parse.quote(t.value)}",
                           {"API-Key": key})
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    return {"total": j.get("total"),
            "recent_scans": [{"url": (x.get("task") or {}).get("url"), "time": (x.get("task") or {}).get("time"),
                              "ip": (x.get("page") or {}).get("ip"), "server": (x.get("page") or {}).get("server"),
                              "report": x.get("result")} for x in j.get("results", [])]}


async def api_veriphone(http: Http, key: str, t: Target) -> dict:
    phone = t.value
    if phonenumbers:
        try:
            phone = phonenumbers.format_number(phonenumbers.parse(t.value, "ZA"), phonenumbers.PhoneNumberFormat.E164)
        except phonenumbers.NumberParseException:
            pass
    st, j = await _api_get(http, f"https://api.veriphone.io/v2/verify?phone={urllib.parse.quote(phone)}&key={key}")
    if st is None or st >= 400 or not isinstance(j, dict):
        return j or {"error": "no response"}
    return {k: j.get(k) for k in ("phone_valid", "phone_type", "carrier", "country", "phone_region",
                                  "international_number", "local_number", "e164") if j.get(k) not in (None, "")}


@dataclass
class Api:
    id: str
    name: str
    env: str
    signup: str
    plan: str
    kinds: tuple
    what: str
    test: Optional[tuple] = None          # (url with {key}, headers with {key}, ok statuses)
    run: Optional[Callable] = None        # None = key is used inside an existing module


APIS = [
    Api("hunter", "Hunter.io", "HUNTER_API_KEY", "https://hunter.io/api-keys", "free plan", ("email", "domain"),
        "email verify + public pages it appears on; staff emails", ("https://api.hunter.io/v2/account?api_key={key}", {}, (200,)),
        api_hunter),
    Api("virustotal", "VirusTotal", "VT_API_KEY", "https://www.virustotal.com/gui/my-apikey", "free, rate-limited",
        ("domain", "ip"), "reputation, detections, categories, WHOIS data",
        ("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", {"x-apikey": "{key}"}, (200,)), api_virustotal),
    Api("abuseipdb", "AbuseIPDB", "ABUSEIPDB_API_KEY", "https://www.abuseipdb.com/account/api", "free plan", ("ip",),
        "abuse score, report count, ISP, usage type, Tor flag",
        ("https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8", {"Key": "{key}"}, (200,)), api_abuseipdb),
    Api("greynoise", "GreyNoise", "GREYNOISE_API_KEY", "https://viz.greynoise.io/signup", "free community API", ("ip",),
        "is this IP a mass scanner / benign service?",
        ("https://api.greynoise.io/v3/community/8.8.8.8", {"key": "{key}"}, (200, 404)), api_greynoise),
    Api("ipinfo", "IPinfo", "IPINFO_TOKEN", "https://ipinfo.io/signup", "free plan", ("ip",),
        "city/region/country, org/ASN, hostname, timezone", ("https://ipinfo.io/8.8.8.8?token={key}", {}, (200,)),
        api_ipinfo),
    Api("shodan", "Shodan", "SHODAN_API_KEY", "https://account.shodan.io", "free account", ("ip",),
        "open ports, banners, products/versions, CVEs", ("https://api.shodan.io/api-info?key={key}", {}, (200,)),
        api_shodan),
    Api("securitytrails", "SecurityTrails", "SECURITYTRAILS_API_KEY", "https://securitytrails.com/app/account/credentials",
        "free plan", ("domain",), "large subdomain history", ("https://api.securitytrails.com/v1/ping", {"APIKEY": "{key}"}, (200,)),
        api_securitytrails),
    Api("otx", "AlienVault OTX", "OTX_API_KEY", "https://otx.alienvault.com/settings", "free", ("domain", "ip"),
        "threat-intel pulses mentioning the indicator",
        ("https://otx.alienvault.com/api/v1/user/me", {"X-OTX-API-KEY": "{key}"}, (200,)), api_otx),
    Api("urlscan", "urlscan.io", "URLSCAN_API_KEY", "https://urlscan.io/user/profile/", "free plan", ("domain",),
        "history of scans/hosts/IPs seen for the domain", ("https://urlscan.io/user/quotas/", {"API-Key": "{key}"}, (200,)),
        api_urlscan),
    Api("veriphone", "Veriphone", "VERIPHONE_API_KEY", "https://veriphone.io", "free plan", ("phone",),
        "phone validity, line type, carrier, region",
        ("https://api.veriphone.io/v2/verify?phone=%2B14155552671&key={key}", {}, (200,)), api_veriphone),
    # keys consumed inside existing modules
    Api("brave", "Brave Search API", "BRAVE_API_KEY", "https://brave.com/search/api/", "free plan", ("name", "username"),
        "reliable dorks (no more DuckDuckGo blocks)",
        ("https://api.search.brave.com/res/v1/web/search?q=test&count=1", {"X-Subscription-Token": "{key}"}, (200,))),
    Api("serpapi", "SerpAPI (Google)", "SERPAPI_API_KEY", "https://serpapi.com/manage-api-key", "free plan",
        ("name", "username"), "Google results for dorks (fallback)", ("https://serpapi.com/account?api_key={key}", {}, (200,))),
    Api("emailrep", "EmailRep", "EMAILREP_API_KEY", "https://emailrep.io/key", "free key", ("email",),
        "higher limits for reputation + linked profiles"),
    Api("github", "GitHub token", "GITHUB_TOKEN", "https://github.com/settings/tokens", "free (no scopes needed)",
        ("username",), "higher API limits for --deep enrichment",
        ("https://api.github.com/rate_limit", {"Authorization": "Bearer {key}"}, (200,))),
    Api("hibp", "HaveIBeenPwned", "HIBP_API_KEY", "https://haveibeenpwned.com/API/Key", "PAID", ("email",),
        "authoritative breach list for an email",
        ("https://haveibeenpwned.com/api/v3/subscription/status", {"hibp-api-key": "{key}"}, (200,))),
]
API_BY_ID = {a.id: a for a in APIS}
KEYLESS = ["XposedOrNot + LeakCheck public (breaches)", "crt.sh (certificate transparency)", "Cloudflare DoH (DNS)",
           "RDAP (WHOIS replacement)", "Wayback Machine CDX", "Shodan InternetDB (ports/CVEs)",
           "keys.openpgp.org (PGP keys)", "Gravatar", "DuckDuckGo (dorks, fallback)", "~50 public profile endpoints"]


def api_findings(ctx: Ctx, t: Target, api_id: str, r: Any) -> None:
    if not isinstance(r, dict):
        return
    if r.get("error"):
        ctx.finding("INFO", t, f"{API_BY_ID[api_id].name}: {r['error']}")
        return
    if api_id == "hunter":
        if r.get("sources"):
            ctx.finding("MEDIUM", t, f"Hunter: address appears on {len(r['sources'])} public web page(s)")
        if r.get("status") == "invalid":
            ctx.finding("LOW", t, "Hunter: mailbox verification says INVALID")
        if r.get("emails"):
            ctx.finding("LOW", t, f"Hunter: {len(r['emails'])} public staff e-mail(s) found for this domain")
    elif api_id == "virustotal":
        mal = int((r.get("analysis") or {}).get("malicious", 0) or 0)
        if mal:
            ctx.finding("HIGH" if mal >= 3 else "MEDIUM", t, f"VirusTotal: {mal} engine(s) flag this as malicious")
    elif api_id == "abuseipdb":
        sc = r.get("abuse_score") or 0
        if sc >= 25:
            ctx.finding("HIGH" if sc >= 75 else "MEDIUM", t, f"AbuseIPDB confidence score {sc}% ({r.get('total_reports')} reports)")
    elif api_id == "greynoise" and r.get("classification") == "malicious":
        ctx.finding("HIGH", t, "GreyNoise classifies this IP as malicious")
    elif api_id == "otx" and r.get("pulse_count"):
        ctx.finding("MEDIUM", t, f"Appears in {r['pulse_count']} AlienVault OTX threat pulse(s)")
    elif api_id == "shodan":
        if r.get("vulns"):
            ctx.finding("MEDIUM", t, f"Shodan lists {len(r['vulns'])} CVE(s) for this host (unverified)")
        risky = [f"{p}/{RISKY_PORTS[p]}" for p in (r.get("ports") or []) if p in RISKY_PORTS]
        if risky:
            ctx.finding("MEDIUM", t, f"Shodan: risky exposed service(s): {', '.join(risky)}")
    elif api_id == "securitytrails" and r.get("subdomain_count"):
        ctx.finding("INFO", t, f"SecurityTrails knows {r['subdomain_count']} subdomain(s)")
    elif api_id == "urlscan" and r.get("total"):
        ctx.finding("INFO", t, f"urlscan.io has {r['total']} scan(s) involving this domain")


async def mod_api(http: Http, t: Target, ctx: Ctx) -> dict:
    jobs = [(a, a.run(http, get_key(a.id), t)) for a in APIS
            if a.run and t.kind in a.kinds and get_key(a.id)]
    if not jobs:
        return {}
    info(f"{t.value}: querying {len(jobs)} API(s): " + ", ".join(a.name for a, _ in jobs))
    out: dict[str, Any] = {}
    for (a, _), r in zip(jobs, await asyncio.gather(*(j for _, j in jobs), return_exceptions=True)):
        if isinstance(r, Exception):
            r = {"error": f"{type(r).__name__}: {redact(r)}"}
        out[a.id] = r
        api_findings(ctx, t, a.id, r)
    return out


async def test_key(api: Api, key: str) -> str:
    if not api.test:
        return "saved (this service can't be verified without using quota)"
    url, hdrs, okst = api.test
    async with Http(15, 2, None, 0) as h:
        r = await h.get(url.format(key=key), headers={k: v.format(key=key) for k, v in hdrs.items()},
                        accept_json=True, retries=0, detect_blocks=False)
    if r is None:
        return "network error - key saved, test inconclusive"
    if r.status in okst:
        return "VALID"
    if r.status in (401, 403):
        return f"REJECTED (HTTP {r.status}) - check the key"
    if r.status == 429:
        return "valid but currently rate-limited (HTTP 429)"
    return f"unexpected HTTP {r.status} - key saved, test inconclusive"


def list_apis() -> None:
    print(C.c(C.CY, "\n  FREE OSINT API REGISTRY") + C.c(C.D, f"   (keys: {KEYS_FILE})"))
    for i, a in enumerate(APIS, 1):
        k = get_key(a.id)
        st = C.c(C.G, f"SET {mask(k)}") if k else C.c(C.D, "not set")
        print(f"  {C.c(C.M, '[' + str(i).rjust(2) + ']')} {a.name:<18} {st:<22} {a.plan:<22} {a.what}")
        print(C.c(C.D, f"       {a.signup}   env: {a.env}   targets: {', '.join(a.kinds)}"))
    print(C.c(C.CY, "\n  KEYLESS SOURCES ALREADY BUILT IN"))
    for k in KEYLESS:
        print(f"   - {k}")


def key_flow(a: Api) -> None:
    cur = get_key(a.id)
    print(C.c(C.CY, f"\n  {a.name.upper()}") + C.c(C.D, f"  ({a.plan})"))
    print(f"  Unlocks : {a.what}\n  Targets : {', '.join(a.kinds)}\n  Get key : {C.c(C.CY, a.signup)}")
    if os.environ.get(a.env):
        warn(f"Environment variable {a.env} is set and takes precedence over a saved key.")
    if cur:
        n = choose(f"{a.name.upper()} - key is set ({mask(cur)})", ["Replace key", "Test key", "Remove key"])
        if n is None:
            return
        if n == 2:
            res = asyncio.run(test_key(a, cur))
            (ok if res == "VALID" else warn)(f"{a.name}: {res}")
            return
        if n == 3:
            KEYS.pop(a.id, None)
            if save_keys():
                ok(f"{a.name} key removed.")
            return
    prompt = "  Paste API key (hidden; blank to cancel)> "
    try:
        key = (getpass.getpass(C.c(C.M, prompt)) if sys.stdin.isatty() else input(C.c(C.M, prompt))).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if not key:
        warn("Cancelled.")
        return
    KEYS[a.id] = key
    if save_keys():
        ok(f"{a.name} key saved ({mask(key)}).")
    res = asyncio.run(test_key(a, key))
    (ok if res in ("VALID",) or res.startswith("saved") else warn)(f"{a.name}: {res}")


def api_menu() -> bool:
    """Returns True when the user chose 'DONE' (jump straight back to the main menu)."""
    while True:
        opts = []
        for a in APIS:
            k = get_key(a.id)
            opts.append(f"{a.name:<18} {('[SET ' + mask(k) + ']') if k else '[not set]':<16} {a.what[:52]}")
        opts.append("Show keyless sources already built in / full registry")
        opts.append("DONE - return to main menu")
        n = choose(f"API KEYS - more data per target ({sum(1 for a in APIS if get_key(a.id))}/{len(APIS)} configured)",
                   opts)
        if n is None:
            return False
        if n == len(APIS) + 2:
            return True
        if n == len(APIS) + 1:
            list_apis()
        else:
            key_flow(APIS[n - 1])


# --------------------------------------------------------------------------- #
# Correlation across sources (unverified: may mix up different people)
# --------------------------------------------------------------------------- #
def correlate(results: list) -> dict:
    names, locs, mails, links = Counter(), Counter(), Counter(), Counter()
    for r in results:
        res = r.get("result") or {}
        g = res.get("gravatar") or {}
        if g.get("display_name"):
            names[g["display_name"].strip()] += 1
        if g.get("location"):
            locs[g["location"].strip()] += 1
        for f in res.get("found", []):
            p = f.get("profile") or {}
            if p.get("name"):
                names[str(p["name"]).strip()] += 1
            if p.get("location"):
                locs[str(p["location"]).strip()] += 1
            for m in p.get("emails", []):
                mails[m] += 1
            for m in p.get("commit_emails", []):
                mails[m["email"]] += 1
            for l in p.get("links", []):
                links[l] += 1
            for la in p.get("linked_accounts", []):
                links[la] += 1
    top = lambda c: [{"value": k, "sources": v} for k, v in c.most_common(15)]
    return {"names": top(names), "locations": top(locs), "emails": top(mails), "links": top(links),
            "note": "Cross-source leads only. Same name/location across sources raises confidence but "
                    "does not prove identity; verify before relying on it."}


# --------------------------------------------------------------------------- #
# Orchestration & reporting
# --------------------------------------------------------------------------- #
FREEMAIL = {"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "icloud.com",
            "me.com", "msn.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com"}


def _key(t: Target) -> tuple:
    return (t.kind, t.value if t.kind == "name" else t.value.lower())


def load_targets(args: argparse.Namespace) -> list[Target]:
    raw: list[str] = list(args.target or [])
    if args.batch:
        for ln in Path(args.batch).expanduser().read_text(encoding="utf-8", errors="replace").splitlines():
            ln = ln.split(" #", 1)[0].strip()          # allow trailing ' # notes'
            if ln and not ln.startswith("#"):
                raw.append(ln)
    targets: list[Target] = []
    seen: set = set()
    for r in raw:
        t = Target(args.type, r) if args.type != "auto" else detect_kind(r)
        if _key(t) not in seen:
            seen.add(_key(t))
            targets.append(t)
    extra: list[Target] = []
    for t in targets:
        if args.pivot and t.kind == "email":
            local, dom = t.value.split("@", 1)
            if not local.isdigit():                    # numeric IDs (student numbers) collide across sites
                extra.append(Target("username", local))
            if dom.lower() not in FREEMAIL:            # never "recon" gmail.com / outlook.com
                extra.append(Target("domain", dom))
        if args.permute and t.kind == "name":
            extra += [Target("username", p) for p in name_permutations(t.value)]
    args.derived = set()
    for e in extra:
        if _key(e) not in seen:
            seen.add(_key(e))
            targets.append(e)
            args.derived.add(e)  # pivot/permutation guesses: no consent-gated checks
    return targets


async def run_target(http: Http, t: Target, ctx: Ctx, gate: asyncio.Semaphore) -> dict:
    async with gate:
        info(f"Scanning {C.c(C.M, str(t))}")
        t0 = time.time()
        out: dict[str, Any] = {"target": str(t)}
        try:
            out["result"] = await MODULES[t.kind](http, t, ctx)
            api = await mod_api(http, t, ctx)
            if api:
                out["api"] = api
            if ctx.args.exposure and t not in ctx.args.derived and t.kind in ("email", "username", "name", "phone"):
                out["exposure"] = await mod_exposure(http, t, ctx)
        except Exception as e:  # keep batch alive
            log.exception("module failed for %s", t)
            out["error"] = f"{type(e).__name__}: {e}"
            bad(f"{t}: {out['error']}")
        out["seconds"] = round(time.time() - t0, 2)
        return out


# ---- HTML report ---------------------------------------------------------- #
E = lambda s: htmlmod.escape(str(s), quote=True)  # noqa: E731

CSS = """
:root{--bg:#07070f;--panel:#0f1020;--panel2:#15163a;--line:#2a2b57;--tx:#d7e0ff;--dim:#7a82b8;
--mag:#ff2bd6;--cy:#00f0ff;--gr:#39ff14;--ye:#ffe600;--rd:#ff3860}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 20% 0,#1a0f33 0,var(--bg) 45%);
color:var(--tx);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:24px;max-width:1280px;margin:auto}
pre.logo{font-size:12px;line-height:1.15;margin:0 0 6px;background:linear-gradient(90deg,var(--mag),var(--cy));
-webkit-background-clip:text;background-clip:text;color:transparent;overflow-x:auto}
h1,h2,h3{margin:.4em 0}h2{color:var(--cy);border-bottom:1px solid var(--line);padding-bottom:4px;margin-top:28px}
.sub{color:var(--dim)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px}
.card b{display:block;font-size:26px}.HIGH{color:var(--rd)}.MEDIUM{color:var(--ye)}.LOW{color:var(--cy)}.INFO{color:var(--dim)}
.badge{padding:1px 8px;border-radius:999px;border:1px solid currentColor;font-size:12px;font-weight:700}
table{border-collapse:collapse;width:100%;margin:6px 0}th,td{border:1px solid var(--line);padding:5px 8px;
text-align:left;vertical-align:top;word-break:break-word}th{background:var(--panel2);color:var(--mag);font-weight:600}
table.kv th{width:200px}td table{margin:0}details{background:var(--panel);border:1px solid var(--line);border-radius:10px;
margin:10px 0;padding:8px 12px}summary{cursor:pointer;color:var(--gr);font-weight:700}
.chip{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:0 6px;margin:1px}
a{color:var(--cy)}code{color:var(--ye)}.dim{color:var(--dim)}.bar{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
input,button{background:var(--panel);color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:6px 10px;
font:inherit}button{cursor:pointer}button.on{border-color:var(--mag);color:var(--mag)}
.warn{border:1px solid var(--ye);color:var(--ye);border-radius:10px;padding:10px;margin:14px 0}
footer{color:var(--dim);margin-top:30px;font-size:12px;white-space:pre-wrap}
"""
JS = """
const q=document.getElementById('q'),bs=[...document.querySelectorAll('button[data-sev]')];let sev='ALL';
function ap(){const t=q.value.toLowerCase();document.querySelectorAll('.frow,.row').forEach(r=>{
const s=r.dataset.sev,a=!s||sev==='ALL'||s===sev,b=r.textContent.toLowerCase().includes(t);r.style.display=a&&b?'':'none'})}
q.addEventListener('input',ap);bs.forEach(b=>b.addEventListener('click',()=>{sev=b.dataset.sev;
bs.forEach(x=>x.classList.toggle('on',x===b));ap()}));
"""


def rv(v: Any, plain: bool = False, depth: int = 0) -> str:
    """Generic, escaped renderer for nested result data."""
    if depth > 6:
        return E(json.dumps(v, ensure_ascii=False)[:300])
    if isinstance(v, dict):
        rows = "".join(f"<tr><th>{E(k)}</th><td>{rv(x, plain, depth + 1)}</td></tr>"
                       for k, x in v.items() if x not in (None, "", [], {}))
        return f"<table class='kv'>{rows}</table>" if rows else "<span class='dim'>-</span>"
    if isinstance(v, list):
        if not v:
            return "<span class='dim'>-</span>"
        if all(isinstance(x, dict) for x in v):
            cols: list[str] = []
            for x in v:
                cols += [k for k in x if k not in cols]
            head = "".join(f"<th>{E(c)}</th>" for c in cols)
            body = "".join("<tr class='row'>" + "".join(f"<td>{rv(x.get(c), plain, depth + 1)}</td>" for c in cols)
                           + "</tr>" for x in v)
            return f"<table><tr>{head}</tr>{body}</table>"
        return "".join(f"<span class='chip'>{rv(x, plain, depth + 1)}</span>" for x in v)
    if isinstance(v, bool):
        return "yes" if v else "no"
    s = str(v)
    if s.startswith(("http://", "https://")):
        if plain:                                   # exposure links: text only, never clickable
            return f"<code>{E(s)}</code>"
        return f"<a href='{E(s)}' target='_blank' rel='noopener noreferrer nofollow'>{E(s)}</a>"
    return E(s)


def render_html(meta: dict, results: list, findings: list, corr: dict) -> str:
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW", "INFO")}
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    cards = "".join(f"<div class='card'><span class='sub'>{E(k)}</span><b class='{c}'>{E(v)}</b></div>" for k, v, c in (
        ("Targets", len(meta["targets"]), ""), ("HIGH", counts["HIGH"], "HIGH"), ("MEDIUM", counts["MEDIUM"], "MEDIUM"),
        ("LOW", counts["LOW"], "LOW"), ("Requests", meta["requests"], ""), ("Blocks handled", meta.get("block_events", 0), ""),
        ("Seconds", meta["elapsed_s"], "")))
    frows = "".join(
        f"<tr class='frow' data-sev='{E(f['severity'])}'><td><span class='badge {E(f['severity'])}'>{E(f['severity'])}</span></td>"
        f"<td><code>{E(f['target'])}</code></td><td>{E(f['finding'])}</td></tr>"
        for f in sorted(findings, key=lambda x: order[x["severity"]]))
    sections = []
    for r in results:
        tf = [f for f in findings if f["target"] == r["target"]]
        inner = []
        if r.get("error"):
            inner.append(f"<div class='warn'>Error: {E(r['error'])}</div>")
        for k, v in (r.get("result") or {}).items():
            inner.append(f"<details><summary>{E(k)}</summary>{rv(v)}</details>")
        if r.get("api"):
            inner.append(f"<details open><summary class='LOW'>api enrichment ({E(', '.join(r['api']))})</summary>"
                         f"{rv(r['api'])}</details>")
        if r.get("exposure"):
            inner.append("<details open><summary class='HIGH'>exposure (links shown as text only)</summary>"
                         f"{rv(r['exposure'], plain=True)}</details>")
        worst = min((order[f["severity"]] for f in tf), default=3)
        sev = [k for k, v in order.items() if v == worst][0]
        sections.append(f"<details><summary><span class='badge {sev}'>{sev}</span> {E(r['target'])} "
                        f"<span class='sub'>({len(tf)} findings, {E(r.get('seconds', 0))}s)</span></summary>"
                        + "".join(inner) + "</details>")
    corr_html = rv({k: v for k, v in corr.items() if k != "note"}) + f"<p class='sub'>{E(corr['note'])}</p>"
    logo = E(LOGO.strip("\n"))
    consent = E(meta["consent_ref"] or "n/a")
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
            f"content='width=device-width,initial-scale=1'><title>{TOOL} report</title><style>{CSS}</style></head><body>"
            f"<pre class='logo'>{logo}</pre><h1>{TOOL} report <span class='sub'>v{__version__}</span></h1>"
            f"<div class='sub'>Generated {E(meta['generated'])} | consent ref: {consent}</div>"
            f"<div class='cards'>{cards}</div>"
            "<div class='warn'>Search-engine hits are leads, not confirmed matches. Absence of results is not proof of "
            "absence. Blocked or uncertain sites are listed, never guessed.</div>"
            "<h2>Findings</h2><div class='bar'><input id='q' placeholder='filter...' size='30'>"
            "<button data-sev='ALL' class='on'>ALL</button><button data-sev='HIGH'>HIGH</button>"
            "<button data-sev='MEDIUM'>MEDIUM</button><button data-sev='LOW'>LOW</button>"
            "<button data-sev='INFO'>INFO</button></div>"
            f"<table><tr><th>Severity</th><th>Target</th><th>Finding</th></tr>{frows}</table>"
            f"<h2>Cross-source correlation</h2>{corr_html}<h2>Targets</h2>{''.join(sections)}"
            f"<footer>{E(DISCLAIMER)}</footer><script>{JS}</script></body></html>")


def write_report(outdir: Path, meta: dict, results: list, findings: list, corr: dict, formats: list) -> Path:
    outdir.mkdir(parents=True, exist_ok=True)
    written = []
    jpath = outdir / "results.json"
    jpath.write_text(json.dumps({"meta": meta, "findings": findings, "correlation": corr, "results": results},
                                indent=2, ensure_ascii=False), encoding="utf-8")
    written.append(jpath)
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    if "md" in formats:
        md = [f"# {TOOL} report", "", f"- Generated: {meta['generated']}", f"- Targets: {meta['targets']}",
              f"- Consent reference: {meta['consent_ref'] or 'n/a'}", "", "## Findings", "",
              "| Severity | Target | Finding |", "|---|---|---|"]
        for f in sorted(findings, key=lambda x: order[x["severity"]]):
            md.append(f"| {f['severity']} | `{f['target']}` | {f['finding'].replace('|', '/')} |")
        md += ["", "## Notes", "", "- Search-engine hits are leads, not confirmed matches; verify manually.",
               "- Absence of results is not proof of absence.", ""]
        (outdir / "report.md").write_text("\n".join(md), encoding="utf-8")
        written.append(outdir / "report.md")
    if "html" in formats:
        (outdir / "report.html").write_text(render_html(meta, results, findings, corr), encoding="utf-8")
        written.append(outdir / "report.html")
    manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in written}  # chain-of-custody style
    (outdir / "SHA256SUMS.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return outdir


async def amain(args: argparse.Namespace) -> int:
    targets = load_targets(args)
    if not targets:
        bad("No targets.")
        return 2
    info(f"{len(targets)} target(s): " + ", ".join(str(t) for t in targets[:10]) + ("..." if len(targets) > 10 else ""))
    info(f"Stealth level {args.stealth} | proxies: {len([p for p in args.proxies if p]) or 'none (direct)'} "
         f"| canary {'on' if args.canary else 'off'} | confirm-404 {'on' if args.confirm404 else 'off'}")
    live = [a.name for a in APIS if get_key(a.id)]
    info(f"APIs configured: {', '.join(live) if live else 'none (add keys: menu 10 -> API keys)'}")
    ctx = Ctx(args)
    gate = asyncio.Semaphore(args.parallel)
    t0 = time.time()
    async with Http(args.timeout, args.threads, args.proxies, args.stealth) as http:
        results = await asyncio.gather(*(run_target(http, t, ctx, gate) for t in targets))
        nreq, nblk, search_used = http.requests, http.block_events, http.search_used
    outdir = Path(args.output or f"digit_scrape_output/{datetime.now().strftime('%Y%m%d_%H%M%S')}").expanduser()
    meta = {"tool": f"{TOOL} v{__version__}", "generated": datetime.now(timezone.utc).isoformat(),
            "targets": [str(t) for t in targets], "consent_ref": args.consent_ref, "requests": nreq,
            "block_events": nblk, "stealth": args.stealth, "apis": live,
            "search_providers": dict(search_used), "elapsed_s": round(time.time() - t0, 2)}
    results = list(results)
    corr = correlate(results)
    write_report(outdir, meta, results, ctx.findings, corr, args.formats)
    counts = {s: sum(1 for f in ctx.findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")}
    print()
    ok(f"Done in {meta['elapsed_s']}s, {nreq} requests, {nblk} block(s) handled | "
       + C.c(C.R, f"HIGH {counts['HIGH']}") + " | " + C.c(C.Y, f"MED {counts['MEDIUM']}")
       + " | " + C.c(C.CY, f"LOW {counts['LOW']}"))
    ok(f"Report folder: {outdir}/  ({', '.join(args.formats)}, results.json, SHA256SUMS.json)")
    if "html" in args.formats:
        ok(f"Open: file://{(outdir / 'report.html').resolve()}")
    return 0


# --------------------------------------------------------------------------- #
# Interactive menu (1-10)
# --------------------------------------------------------------------------- #
MENU = ["Auto-detect scan (any identifier)", "Email investigation (breaches, profiles, domain)",
        "Username hunt (50 sites + profile extraction)", "Full-name investigation",
        "Domain recon (DNS, CT, TLS, headers, takeover)", "Phone number lookup", "IP address lookup",
        "Batch scan from file", "Exposure check - victim support (consent-gated)",
        "Settings (stealth, proxies, reports)"]


def ask(msg: str, default: Optional[str] = None) -> Optional[str]:
    try:
        v = input(C.c(C.M, msg)).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return v if v else default


def choose(title: str, options: list, default: Optional[int] = None, back: str = "Back") -> Optional[int]:
    """Numbered selector. Returns the 1-based number picked, or None for 0 / EOF."""
    print(C.c(C.CY, f"\n  {title}"))
    for i, o in enumerate(options, 1):
        print(f"  {C.c(C.M, '[' + str(i).rjust(2) + ']')} {o}")
    print(f"  {C.c(C.D, '[ 0] ' + back)}")
    while True:
        v = ask(f"  Select [0-{len(options)}]> ", str(default) if default else None)
        if v is None or v == "0":
            return None
        if v.isdigit() and 1 <= int(v) <= len(options):
            return int(v)
        warn(f"Enter a number from 0 to {len(options)}.")


def yn(title: str, default: bool = True) -> bool:
    return choose(title, ["Yes", "No"], 1 if default else 2) == 1


def split_targets(raw: Optional[str], sep: str = ",") -> list:
    return [x.strip() for x in (raw or "").split(sep) if x.strip()]


def settings_menu(args: argparse.Namespace) -> None:
    while True:
        px = [p for p in args.proxies if p]
        acc = "Off" if not args.canary else ("Strict" if args.confirm404 else "Standard")
        c = choose("SETTINGS", [
            f"Stealth level ........ {['0 Fast', '1 Balanced', '2 Careful', '3 Paranoid'][args.stealth]}",
            f"Proxies / Tor ........ {', '.join(px) if px else 'none (direct)'}",
            f"Deep enrichment ...... {'ON' if args.deep else 'off'}",
            f"Search-engine dorks .. {'ON' if args.dorks else 'off'}",
            f"Report formats ....... {', '.join(args.formats) or 'json only'}",
            f"Output folder ........ {args.output or 'auto (timestamped)'}",
            f"Accuracy checks ...... {acc}",
            f"API keys ............. {sum(1 for a in APIS if get_key(a.id))}/{len(APIS)} configured  (more data per target)"])
        if c is None:
            return
        if c == 1:
            n = choose("STEALTH LEVEL", ["0 - Fast (no pacing, quickest, more blocks)", "1 - Balanced (default)",
                                         "2 - Careful (slower, re-verifies every 404)",
                                         "3 - Paranoid (very slow pacing, best with Tor/proxies)"],
                       args.stealth + 1)
            if n:
                args.stealth = n - 1
                args.confirm404 = args.stealth >= 2
        elif c == 2:
            n = choose("PROXY", ["No proxy (direct)", "Tor (socks5://127.0.0.1:9050)", "Enter a proxy URL",
                                 "Load proxy list from file"], 1)
            if n == 1:
                args.proxies = [None]
            elif n == 2:
                args.proxies = [TOR_PROXY]
            elif n == 3:
                v = ask("  Proxy URL (http://, https:// or socks5://)> ")
                if v and re.match(r"^(https?|socks5h?|socks4)://", v):
                    args.proxies = [v]
                elif v:
                    bad("Invalid proxy URL.")
            elif n == 4:
                v = ask("  Path to proxy list file> ")
                try:
                    lst = [l.strip() for l in Path(v or "").expanduser().read_text().splitlines()
                           if re.match(r"^(https?|socks5h?|socks4)://", l.strip())]
                    args.proxies = lst or [None]
                    ok(f"Loaded {len(lst)} prox{'y' if len(lst) == 1 else 'ies'}.")
                except OSError as e:
                    bad(f"Cannot read file: {e}")
        elif c == 3:
            args.deep = yn("DEEP ENRICHMENT (GitHub profile API + commit e-mails)?", args.deep)
        elif c == 4:
            args.dorks = yn("SEARCH-ENGINE DORKS (slower, often blocked)?", args.dorks)
        elif c == 5:
            n = choose("REPORT FORMATS (results.json is always written)",
                       ["HTML + Markdown", "HTML only", "Markdown only", "JSON only"], 1)
            if n:
                args.formats = [["html", "md"], ["html"], ["md"], []][n - 1]
        elif c == 6:
            n = choose("OUTPUT FOLDER", ["Auto (digit_scrape_output/<timestamp>)", "Enter a folder"], 1)
            if n == 1:
                args.output = None
            elif n == 2:
                args.output = ask("  Folder path> ") or args.output
        elif c == 7:
            n = choose("ACCURACY CHECKS", ["Standard (canary false-positive checks)",
                                           "Strict (canary + re-verify every 404)", "Off (fastest)"], 1)
            if n:
                args.canary, args.confirm404 = [(True, False), (True, True), (False, False)][n - 1]
        elif c == 8:
            if api_menu():
                return


def run_menu(args: argparse.Namespace) -> int:
    while True:
        c = choose("MAIN MENU", MENU, back="Exit")
        if c is None:
            return 0
        if c == 10:
            settings_menu(args)
            continue
        a = copy.copy(args)
        a.target, a.batch, a.type, a.pivot, a.permute, a.exposure = None, None, "auto", False, False, False
        if c in (1, 2, 3, 5, 6, 7):
            kind = {1: "auto", 2: "email", 3: "username", 5: "domain", 6: "phone", 7: "ip"}[c]
            a.type = kind
            label = {"auto": "Target(s) (email / username / domain / phone / IP)", "email": "E-mail address(es)",
                     "username": "Username(s)", "domain": "Domain(s)", "phone": "Phone number(s) with country code",
                     "ip": "IP address(es)"}[kind]
            a.target = split_targets(ask(f"\n  {label}, comma separated> "))
            if c == 2:
                a.pivot = yn("ALSO SCAN THIS EMAIL'S USERNAME AND DOMAIN?", True)
        elif c == 4:
            a.type = "name"
            a.target = split_targets(ask("\n  Full name(s), ';' separated> "), ";")
            a.permute = yn("ALSO SCAN USERNAMES LIKELY DERIVED FROM THE NAME?", False)
        elif c == 8:
            a.batch = ask("\n  Path to batch file> ")
            if a.batch and not Path(a.batch).expanduser().is_file():
                bad("File not found.")
                continue
        elif c == 9:
            print(C.c(C.Y, "\n  Exposure check is only for the subject, or someone with the subject's explicit consent."))
            if not yn("DO YOU HAVE THAT CONSENT?", False):
                warn("Cancelled.")
                continue
            a.consent_ref = ask("  Consent/engagement reference (e.g. CLIENT-042)> ")
            if not a.consent_ref:
                warn("A reference is required. Cancelled.")
                continue
            a.exposure = True
            a.target = split_targets(ask("  Subject identifier(s) (email / username / name / phone), comma separated> "))
        if not (a.target or a.batch):
            continue
        try:
            asyncio.run(amain(a))
        except KeyboardInterrupt:
            warn("Scan interrupted.")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
TOR_PROXY = "socks5://127.0.0.1:9050"


def parse_args(argv: Optional[list] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="digit_scrape.py", description=f"{TOOL} - async OSINT exposure scraper",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Run with no arguments for the interactive 1-10 menu.\n" + __doc__.split("Usage")[1])
    p.add_argument("-t", "--target", action="append", help="target (repeatable); type is auto-detected")
    p.add_argument("-b", "--batch", metavar="FILE", help="file with one target per line")
    p.add_argument("--menu", action="store_true", help="interactive 1-10 menu (default when no target given)")
    p.add_argument("--type", choices=("auto",) + KINDS, default="auto", help="force identifier type")
    p.add_argument("--pivot", action="store_true", help="email -> also scan its username and domain")
    p.add_argument("--permute", action="store_true", help="name -> also scan likely usernames")
    p.add_argument("--deep", action="store_true", help="extra enrichment (GitHub profile API + commit e-mails)")
    p.add_argument("--no-dorks", dest="dorks", action="store_false", help="skip search-engine dorks (faster)")
    p.add_argument("--exposure", action="store_true", help="consent-gated personal exposure search (needs --consent-ref)")
    p.add_argument("--consent-ref", metavar="REF", help="client/consent reference recorded in the report")
    p.add_argument("--stealth", type=int, choices=range(4), default=1,
                   help="0 fast | 1 balanced (default) | 2 careful (+404 confirmation) | 3 paranoid (slow pacing)")
    p.add_argument("--no-canary", dest="canary", action="store_false", help="disable false-positive canary checks")
    p.add_argument("--confirm404", action="store_true", help="re-check every 404 with a new identity (auto at stealth>=2)")
    p.add_argument("--proxy", action="append", help="proxy URL (repeatable, rotated); http://, https:// or socks5://")
    p.add_argument("--proxy-file", metavar="FILE", help="file with one proxy URL per line")
    p.add_argument("--tor", action="store_true", help=f"route through Tor ({TOR_PROXY}, needs aiohttp-socks)")
    p.add_argument("--sites-file", metavar="JSON", help="extra username sites (list of Site objects)")
    p.add_argument("--max-subs", type=int, default=150, help="max subdomains to resolve (default 150)")
    p.add_argument("--region", default="ZA", help="default phone region (default: ZA)")
    p.add_argument("--format", default="md,html", help="report formats: md,html (json always written)")
    p.add_argument("-o", "--output", metavar="DIR", help="output directory")
    p.add_argument("--threads", type=int, default=40, help="max concurrent HTTP requests (default 40)")
    p.add_argument("--parallel", type=int, default=3, help="targets processed at once (default 3)")
    p.add_argument("--timeout", type=float, default=15, help="HTTP timeout seconds (default 15)")
    p.add_argument("--accept", action="store_true", help="accept the legal disclaimer non-interactively")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--list-apis", action="store_true", help="show the free OSINT API registry and key status")
    p.add_argument("--set-key", metavar="ID", help="save an API key for service ID (hidden prompt), e.g. hunter")
    p.add_argument("--selftest", action="store_true", help="run offline self-tests and exit")
    p.add_argument("--version", action="version", version=f"{TOOL} {__version__}")
    args = p.parse_args(argv)
    args.extra_sites, args.derived = [], set()
    proxies = list(args.proxy or [])
    if args.proxy_file:
        try:
            proxies += [l.strip() for l in Path(args.proxy_file).read_text().splitlines()
                        if l.strip() and not l.startswith("#")]
        except OSError as e:
            p.error(f"--proxy-file: {e}")
    if args.tor:
        proxies.append(TOR_PROXY)
    for pr in proxies:
        if not re.match(r"^(https?|socks5h?|socks4)://", pr):
            p.error(f"invalid proxy URL: {pr}")
    args.proxies = proxies or [None]
    args.formats = [x for x in args.format.split(",") if x in ("md", "html")] or ["md", "html"]
    args.confirm404 = args.confirm404 or args.stealth >= 2
    if args.sites_file:
        try:
            raw = json.loads(Path(args.sites_file).read_text())
            args.extra_sites = [Site(**{**s, "nf": tuple(s.get("nf", (404,))), "alt": tuple(s.get("alt", ()))})
                                for s in raw]
        except (OSError, ValueError, TypeError) as e:
            p.error(f"--sites-file invalid: {e}")
    if args.exposure and not args.consent_ref:
        p.error("--exposure requires --consent-ref (document who authorised the search)")
    return args


def selftest() -> int:
    assert detect_kind("a.b@x.co") == Target("email", "a.b@x.co")
    assert detect_kind("example.com").kind == "domain"
    assert detect_kind("https://www.example.com/x").value == "example.com"
    assert detect_kind("+27 82 123 4567").kind == "phone"
    assert detect_kind("8.8.8.8").kind == "ip"
    assert detect_kind("John Smith").kind == "name"
    assert detect_kind("@jsmith").value == "jsmith"
    assert detect_kind("username:john.smith") == Target("username", "john.smith")
    assert "jsmith" in name_permutations("John Smith")
    s = Site("t", "https://x/{}")
    assert classify(s, Resp(200, "", "https://x/bob"), "bob") == "found"
    assert classify(s, Resp(200, "", "https://x/login"), "bob") == "uncertain"
    assert classify(s, Resp(404, "", "https://x/bob"), "bob") == "not_found"
    assert classify(s, Resp(403, "", "https://x/bob", True), "bob") == "blocked"
    assert classify(s, None, "bob") == "error"
    m = Site("m", "https://x/{}", "msg", "no such")
    assert classify(m, Resp(200, "no such user", "https://x/bob"), "bob") == "not_found"
    assert detect_block(403, "") and detect_block(200, "<title>Just a moment...</title>") and not detect_block(404, "")
    assert retry_after_seconds({"Retry-After": "7"}) == 7.0
    assert is_sensitive(["Email addresses", "Passwords", "Credit cards"]) == ["Credit cards", "Passwords"]
    page = ('<title>Jo &amp; Co</title><meta property="og:title" content="Jo Smith"><meta content="Dev in CT" '
            'name="description"><script type="application/ld+json">{"@type":"Person","name":"Jo Smith",'
            '"address":{"addressLocality":"Cape Town"},"sameAs":["https://github.com/jo"]}</script>'
            '<a href="https://twitter.com/jo">x</a> jo@mail.org <a rel="me" href="https://mastodon.social/@jo">m</a>')
    p = extract_profile(page, "https://site.com/jo")
    assert p["name"] == "Jo Smith" and p["location"] == "Cape Town" and "jo@mail.org" in p["emails"]
    assert "https://twitter.com/jo" in p["links"] and "https://mastodon.social/@jo" in p["links"]
    assert json_summary({"them": [{"basics": {"username": "k"}, "profile": {"full_name": "K K"},
                                   "proofs_summary": {"all": [{"proof_type": "github", "nametag": "k"}]}}]})["name"] == "K K"
    xss = render_html({"targets": ["x"], "requests": 1, "elapsed_s": 0.1, "generated": "now", "consent_ref": None},
                      [{"target": "email:<script>alert(1)</script>", "result": {"k": "<img src=x onerror=1>"},
                        "exposure": {"hits": [{"url": "https://e.com/<b>", "title": "t"}]}}],
                      [{"severity": "HIGH", "target": "t", "finding": "<script>x</script>"}], correlate([]))
    assert "api enrichment" in render_html({"targets": ["x"], "requests": 1, "elapsed_s": 0.1, "generated": "n", "consent_ref": None},
                                           [{"target": "ip:1.1.1.1", "result": {}, "api": {"abuseipdb": {"abuse_score": 5}}}], [], correlate([]))
    assert "<script>alert(1)" not in xss and "<img src=x" not in xss and "href='https://e.com" not in xss
    assert decode_body(b"caf\xc3\xa9", None) == "caf\u00e9" and decode_body(b"x", "no-such-codec") == "x"
    from aiohttp import web

    async def regress() -> None:   # server sends JSON with NO charset (crashed v1.1.0/1.1.1)
        app = web.Application()
        app.add_routes([web.get("/j", lambda r: web.Response(body=b'{"ok": 1}', content_type="application/json")),
                        web.get("/bad", lambda r: web.Response(body=b"x", headers={"Content-Type": "text/plain; charset=bogus"}))])
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 8799).start()
        async with Http(5, 5, None, 0) as h:
            r = await h.get("http://127.0.0.1:8799/j", retries=0)
            assert r and r.status == 200 and jparse(r) == {"ok": 1}, r
            r = await h.get("http://127.0.0.1:8799/bad", retries=0)
            assert r and r.text == "x", r
        await runner.cleanup()
    asyncio.run(regress())

    # --- API keys / registry / providers -----------------------------------
    import tempfile
    global KEYS_FILE, CONF_DIR
    saved_paths = (KEYS_FILE, CONF_DIR)
    with tempfile.TemporaryDirectory() as td:
        CONF_DIR, KEYS_FILE = Path(td) / "cfg", Path(td) / "cfg" / "keys.json"
        KEYS.clear()
        KEYS["hunter"] = "abcdef123456"
        assert save_keys()
        KEYS.clear()
        load_keys()
        assert KEYS == {"hunter": "abcdef123456"} and mask(KEYS["hunter"]) == "****3456"
        if os.name == "posix":
            assert (KEYS_FILE.stat().st_mode & 0o777) == 0o600
        assert get_key("hunter") == "abcdef123456" and get_key("nope") is None
    KEYS_FILE, CONF_DIR = saved_paths
    KEYS.clear()
    assert "SECRET" not in redact("https://x/y?api_key=SECRET&a=1") and "a=1" in redact("https://x/y?api_key=SECRET&a=1")
    assert len({a.id for a in APIS}) == len(APIS) and all(a.id in API_BY_ID for a in APIS)

    canned = {
        "hunter.io/v2/email-verifier": {"data": {"status": "valid", "score": 90, "sources": [{"domain": "a.com", "uri": "http://a.com/x"}]}},
        "hunter.io/v2/domain-search": {"data": {"organization": "Org", "emails": [{"value": "a@b.co", "first_name": "A", "sources": [1]}]}},
        "abuseipdb.com": {"data": {"abuseConfidenceScore": 80, "totalReports": 5, "isp": "X"}},
        "api.search.brave.com": {"web": {"results": [{"title": "T", "url": "https://t.com"}]}},
    }

    async def fake(self, method, url, **kw):
        for k, v in canned.items():
            if k in url:
                return Resp(200, json.dumps(v), url)
        if "greynoise" in url:
            return Resp(404, "", url)
        if "serpapi" in url:
            return Resp(429, "", url)
        if "duckduckgo" in url:
            return Resp(200, '<a class="result__a" href="https://ddg.example/r">D</a>', url)
        return Resp(401, "", url)
    real_req = Http.request
    Http.request = fake

    async def api_checks() -> None:
        async with Http(5, 5, None, 0) as h:
            v = await api_hunter(h, "k", Target("email", "x@y.com"))
            assert v["status"] == "valid" and v["sources"][0]["domain"] == "a.com"
            d = await api_hunter(h, "k", Target("domain", "y.com"))
            assert d["emails"][0]["name"] == "A"
            ab = await api_abuseipdb(h, "k", Target("ip", "1.2.3.4"))
            assert ab["abuse_score"] == 80
            assert (await api_greynoise(h, "k", Target("ip", "1.2.3.4")))["seen"] is False
            bad_key = await api_ipinfo(h, "k", Target("ip", "1.2.3.4"))
            assert "rejected" in bad_key["error"]
            ctx = Ctx(argparse.Namespace())
            api_findings(ctx, Target("ip", "1.2.3.4"), "abuseipdb", ab)
            assert ctx.findings and ctx.findings[0]["severity"] == "HIGH"
            KEYS["brave"] = "bk"
            assert (await search(h, "q"))[0]["url"] == "https://t.com" and h.search_used["brave"] == 1
            KEYS.pop("brave")
            KEYS["serpapi"] = "sk"                      # rate-limited -> must fall through to DuckDuckGo
            assert (await search(h, "q"))[0]["url"] == "https://ddg.example/r" and h.search_used["ddg"] == 1
            KEYS.clear()
    try:
        asyncio.run(api_checks())
    finally:
        Http.request = real_req
        KEYS.clear()
    import tempfile as _tf
    with _tf.TemporaryDirectory() as td:
        bf = Path(td) / "b.txt"
        bf.write_text("# c\nemail:A.B@Gmail.com  # note\nemail:a.b@gmail.com\nemail:123456@student.x.ac.za\n"
                      "username:Foo.Bar\nusername:foo.bar\nname:Jo Smith\n\n")
        ns = argparse.Namespace(target=None, batch=str(bf), type="auto", pivot=True, permute=False)
        got = [str(x) for x in load_targets(ns)]
        assert got == ["email:a.b@gmail.com", "email:123456@student.x.ac.za", "username:Foo.Bar", "name:Jo Smith",
                       "username:a.b", "domain:student.x.ac.za"], got
    print("selftest: all assertions passed")
    return 0


def main() -> int:
    args = parse_args()
    if args.no_color or not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        C.on = False
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    if args.selftest:
        return selftest()
    load_keys()
    if args.list_apis:
        list_apis()
        return 0
    if args.set_key:
        if args.set_key not in API_BY_ID:
            bad(f"Unknown service '{args.set_key}'. Valid IDs: {', '.join(API_BY_ID)}")
            return 2
        key_flow(API_BY_ID[args.set_key])
        return 0
    banner()
    accept_terms(args.accept)
    try:
        if args.menu or not (args.target or args.batch):
            if not sys.stdin.isatty():
                bad("No target given and no TTY for the menu. Use -t or -b.")
                return 2
            return run_menu(args)
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        warn("Interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
