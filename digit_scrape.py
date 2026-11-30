#!/usr/bin/env python3
# Copyright 2026 DezTheJackal
# Licensed under the Apache License, Version 2.0 (see LICENSE).
"""
DiGIT-Scrape - Async OSINT exposure scraper
===========================================

Identifiers : email, username, full name, domain, phone, IP (auto-detected)
Checks      : breaches (free APIs), username footprint, DNS/CT/RDAP/Wayback,
              paste/code/document leak dorks, optional consent-gated personal
              exposure search (links only, no media is ever downloaded)

Requirements: Python 3.9+, `pip install aiohttp`
Optional    : `pip install phonenumbers`  (richer phone analysis)
Env (opt.)  : HIBP_API_KEY  (adds HaveIBeenPwned to email breach checks)

Usage
-----
  python3 digit_scrape.py -t john@example.com
  python3 digit_scrape.py -t "John Smith" --permute
  python3 digit_scrape.py -t example.com
  python3 digit_scrape.py -t +27821234567
  python3 digit_scrape.py -t jsmith --type username
  python3 digit_scrape.py -b targets.txt -o ./cases/case01
  python3 digit_scrape.py -t john@example.com --pivot --exposure --consent-ref CLIENT-042
  python3 digit_scrape.py --selftest

Batch file: one target per line, '#' for comments, optional 'type:value' prefix
  email:john@example.com
  username:jsmith
  name:John Smith
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple, Optional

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

__version__ = "1.0.0"
TOOL = "DiGIT-Scrape"
UA = ("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")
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
    lines = LOGO.strip("\n").splitlines()
    for i, ln in enumerate(lines):
        if C.on:
            print(f"\033[38;5;{grad[i % len(grad)]}m{ln}{C.X}")
        else:
            print(ln)
    print(C.c(C.M, f"  >> {TOOL} v{__version__}") + C.c(C.D, "  |  async OSINT exposure scraper  |  by DezTheJackal"))
    print(C.c(C.D, "  " + "=" * 62) + "\n")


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
# HTTP layer
# --------------------------------------------------------------------------- #
class Resp(NamedTuple):
    status: int
    text: str
    url: str


class Http:
    """Thin aiohttp wrapper: concurrency cap, retries/backoff, polite search lock."""

    def __init__(self, timeout: float, threads: int, proxy: Optional[str] = None):
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.sem = asyncio.Semaphore(threads)
        self.search_lock = asyncio.Lock()
        self.proxy = proxy
        self.session: Optional[aiohttp.ClientSession] = None
        self.requests = 0

    async def __aenter__(self) -> "Http":
        self.session = aiohttp.ClientSession(
            timeout=self.timeout,
            headers={"User-Agent": UA, "Accept-Language": "en-US,en;q=0.8"},
            connector=aiohttp.TCPConnector(limit=0, ttl_dns_cache=300),
        )
        return self

    async def __aexit__(self, *exc) -> None:
        if self.session:
            await self.session.close()

    async def request(self, method: str, url: str, *, retries: int = 2,
                      max_bytes: int = 750_000, **kw) -> Optional[Resp]:
        assert self.session is not None
        for attempt in range(retries + 1):
            try:
                async with self.sem:
                    self.requests += 1
                    async with self.session.request(method, url, proxy=self.proxy, **kw) as r:
                        raw = await r.content.read(max_bytes)
                        text = raw.decode(r.get_encoding() or "utf-8", errors="replace") \
                            if raw else ""
                        if r.status in (429, 500, 502, 503, 504) and attempt < retries:
                            await asyncio.sleep(1.5 * (attempt + 1))
                            continue
                        return Resp(r.status, text, str(r.url))
            except (aiohttp.ClientError, asyncio.TimeoutError, UnicodeError) as e:
                log.debug("%s %s failed (%s) attempt %d", method, url, e, attempt + 1)
                if attempt < retries:
                    await asyncio.sleep(1.0 * (attempt + 1))
        return None

    async def get(self, url: str, **kw) -> Optional[Resp]:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> Optional[Resp]:
        return await self.request("POST", url, **kw)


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
        return Target(k.lower(), val.strip())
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
# Shared helpers: DoH DNS, search dorks
# --------------------------------------------------------------------------- #
DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}


async def doh(http: Http, name: str, rtype: str) -> list[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={rtype}"
    j = jparse(await http.get(url, headers={"Accept": "application/dns-json"}))
    if not isinstance(j, dict):
        return []
    want = DNS_TYPES[rtype]
    return [a["data"].replace('" "', "").strip('"') for a in j.get("Answer", [])
            if a.get("type") == want and "data" in a]


DDG_LINK = re.compile(r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S)
TAG = re.compile(r"<[^>]+>")


async def search(http: Http, query: str, limit: int = 10) -> Optional[list[dict]]:
    """DuckDuckGo HTML search. Returns None when blocked/failed (not 'no results')."""
    async with http.search_lock:
        r = await http.post("https://html.duckduckgo.com/html/", data={"q": query},
                            headers={"Referer": "https://html.duckduckgo.com/"}, retries=1)
        await asyncio.sleep(2.0)  # be polite, avoid bot-blocks
    if not r or r.status != 200 or "anomaly-modal" in r.text:
        return None
    out = []
    for href, title in DDG_LINK.findall(r.text):
        if href.startswith("//"):
            href = "https:" + href
        q = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
        url = urllib.parse.unquote(q["uddg"][0]) if "uddg" in q else href
        out.append({"title": TAG.sub("", title).strip()[:140], "url": url})
        if len(out) >= limit:
            break
    return out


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
# Case context / findings
# --------------------------------------------------------------------------- #
@dataclass
class Ctx:
    args: argparse.Namespace
    findings: list[dict] = field(default_factory=list)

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


def is_sensitive(classes: list[str]) -> list[str]:
    return sorted({c for c in classes if any(s in c.lower() for s in SENSITIVE_CLASSES)})


async def breach_xon(http: Http, email: str) -> list[dict]:
    e = urllib.parse.quote(email)
    r = await http.get(f"https://api.xposedornot.com/v1/check-email/{e}")
    if not r or r.status == 404:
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
                    "data_classes": classes, "industry": d.get("industry", ""),
                    "records": d.get("xposed_records")})
    return out


async def breach_leakcheck(http: Http, email: str) -> list[dict]:
    j = jparse(await http.get(f"https://leakcheck.io/api/public?check={urllib.parse.quote(email)}"))
    if not isinstance(j, dict) or not j.get("success") or not j.get("found"):
        return []
    fields = [str(f) for f in j.get("fields", [])]
    return [{"source": "LeakCheck", "name": s.get("name", "?"), "date": s.get("date", ""),
             "data_classes": fields, "industry": "", "records": None}
            for s in j.get("sources", [])]


async def breach_hibp(http: Http, email: str, key: str) -> list[dict]:
    r = await http.get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}"
        "?truncateResponse=false", headers={"hibp-api-key": key})
    j = jparse(r)
    if not r or r.status != 200 or not isinstance(j, list):
        return []
    return [{"source": "HIBP", "name": b.get("Name", "?"), "date": b.get("BreachDate", ""),
             "data_classes": b.get("DataClasses", []), "industry": b.get("Domain", ""),
             "records": b.get("PwnCount")} for b in j]


async def mod_email(http: Http, t: Target, ctx: Ctx) -> dict:
    email = t.value
    domain = email.split("@", 1)[1]
    gh = hashlib.md5(email.encode()).hexdigest()  # noqa: S324 (Gravatar requires MD5)
    jobs = [doh(http, domain, "MX"), http.get(f"https://gravatar.com/{gh}.json"),
            breach_xon(http, email), breach_leakcheck(http, email)]
    if os.environ.get("HIBP_API_KEY"):
        jobs.append(breach_hibp(http, email, os.environ["HIBP_API_KEY"]))
    mx, grav, *breach_lists = await asyncio.gather(*jobs)
    res: dict[str, Any] = {"mx": mx, "deliverable_domain": bool(mx)}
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
    for b in (x for lst in breach_lists for x in lst):
        k = b["name"].lower()
        if k in merged:
            merged[k]["data_classes"] = sorted(set(merged[k]["data_classes"]) | set(b["data_classes"]))
            merged[k]["source"] += f"+{b['source']}"
        else:
            merged[k] = b
    breaches = sorted(merged.values(), key=lambda b: b["date"] or "", reverse=True)
    for b in breaches:
        b["sensitive_classes"] = is_sensitive(b["data_classes"])
        b["adult_or_dating"] = any(h in (b["name"] + b["industry"]).lower() for h in ADULT_HINTS)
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
    nf: tuple = (404,)


SITES = [
    Site("GitHub", "https://github.com/{}", cat="dev"),
    Site("GitLab", "https://gitlab.com/api/v4/users?username={}", "nonempty_json", cat="dev"),
    Site("Bitbucket", "https://api.bitbucket.org/2.0/workspaces/{}", cat="dev"),
    Site("Codeberg", "https://codeberg.org/{}", cat="dev"),
    Site("Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}", "msg", "[null]", "dev"),
    Site("Dev.to", "https://dev.to/{}", cat="dev"),
    Site("Replit", "https://replit.com/@{}", cat="dev"),
    Site("PyPI", "https://pypi.org/user/{}/", cat="dev"),
    Site("DockerHub", "https://hub.docker.com/v2/users/{}/", cat="dev"),
    Site("HackerNews", "https://hacker-news.firebaseio.com/v0/user/{}.json", "marker", '"id"', "dev"),
    Site("TryHackMe", "https://tryhackme.com/api/user/exist/{}", "marker", '"success":true', "dev"),
    Site("Reddit", "https://www.reddit.com/user/{}/about.json"),
    Site("Mastodon.social", "https://mastodon.social/@{}"),
    Site("Bluesky", "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social",
         nf=(400, 404)),
    Site("Medium", "https://medium.com/@{}"),
    Site("Pinterest", "https://www.pinterest.com/{}/"),
    Site("SoundCloud", "https://soundcloud.com/{}"),
    Site("Vimeo", "https://vimeo.com/{}"),
    Site("Patreon", "https://www.patreon.com/{}"),
    Site("Ko-fi", "https://ko-fi.com/{}"),
    Site("Linktree", "https://linktr.ee/{}"),
    Site("About.me", "https://about.me/{}"),
    Site("Gravatar", "https://en.gravatar.com/{}.json"),
    Site("Pastebin", "https://pastebin.com/u/{}", cat="misc"),
    Site("Steam", "https://steamcommunity.com/id/{}", "msg",
         "The specified profile could not be found", "gaming"),
    Site("Chess.com", "https://api.chess.com/pub/player/{}", cat="gaming"),
    Site("Lichess", "https://lichess.org/api/user/{}", cat="gaming"),
    # Consent-gated (--exposure): presence = possible account or impersonation to verify
    Site("OnlyFans", "https://onlyfans.com/{}", cat="adult"),
    Site("Chaturbate", "https://chaturbate.com/{}/", cat="adult"),
    Site("Pornhub", "https://www.pornhub.com/users/{}", cat="adult"),
]

USERNAME_OK = re.compile(r"^[A-Za-z0-9._\-]{2,40}$")


def classify(site: Site, resp: Optional[Resp], username: str) -> str:
    if resp is None:
        return "error"
    if resp.status in site.nf:
        return "not_found"
    if resp.status != 200:
        return "uncertain"  # 403/429/5xx: blocked or rate-limited, never guess
    # Redirected away from the profile (e.g. to a login wall) => cannot trust a 200
    if site.method == "status" and username.lower() not in resp.url.lower():
        return "uncertain"
    body = resp.text
    squashed = body.replace(" ", "")
    if site.method == "status":
        return "found"
    if site.method == "msg":
        return "not_found" if (site.arg in body or site.arg in squashed) else "found"
    if site.method == "marker":
        return "found" if (site.arg in body or site.arg in squashed) else "not_found"
    if site.method == "nonempty_json":
        j = jparse(resp)
        return "found" if j else "not_found"
    return "uncertain"


async def check_site(http: Http, site: Site, username: str) -> tuple[Site, str, str]:
    url = site.url.format(urllib.parse.quote(username, safe=""))
    resp = await http.get(url, retries=1, max_bytes=200_000)
    return site, classify(site, resp, username), url


async def mod_username(http: Http, t: Target, ctx: Ctx) -> dict:
    u = t.value
    if not USERNAME_OK.match(u):
        return {"error": "invalid username characters/length"}
    sites = [s for s in SITES + ctx.args.extra_sites if s.cat != "adult" or (ctx.args.exposure and t not in ctx.args.derived)]
    results = await asyncio.gather(*(check_site(http, s, u) for s in sites))
    found = [{"site": s.name, "category": s.cat, "url": url} for s, st, url in results if st == "found"]
    unc = [{"site": s.name, "url": url} for s, st, url in results if st == "uncertain"]
    errs = [s.name for s, st, _ in results if st == "error"]
    for f in found:
        sev = "HIGH" if f["category"] == "adult" else "LOW"
        note = " (verify: account or impersonation?)" if sev == "HIGH" else ""
        ctx.finding(sev, t, f"Profile on {f['site']}: {f['url']}{note}")
    if not found:
        ok(f"{u}: no profiles confirmed on {len(sites)} sites ({len(unc)} uncertain)")
    res: dict[str, Any] = {"checked": len(sites), "found": found, "uncertain": unc, "errors": errs}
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
            ctx.finding("INFO", t, f"Search engine blocked dork '{cat}' (retry later / use --proxy)")
    return res


# --------------------------------------------------------------------------- #
# Module: domain
# --------------------------------------------------------------------------- #
INTERESTING = re.compile(
    r"(\.(sql|bak|old|zip|tar|gz|7z|rar|env|log|csv|xlsx?|db|sqlite3?|pem|key|conf|cfg|ini|dump)(\?|$)"
    r"|/\.git|/\.env|/\.svn|backup|phpinfo|wp-config|/admin|id_rsa)", re.I)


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
    return {"name": j.get("ldhName") or j.get("name"), "status": j.get("status"),
            "registrar": registrar, "events": events,
            "nameservers": [n.get("ldhName") for n in j.get("nameservers", [])],
            "country": j.get("country"), "range": f"{j.get('startAddress')}-{j.get('endAddress')}"
            if j.get("startAddress") else None}


async def mod_domain(http: Http, t: Target, ctx: Ctx) -> dict:
    d = t.value
    recs = await asyncio.gather(*(doh(http, d, x) for x in ("A", "AAAA", "MX", "NS", "TXT")),
                                doh(http, f"_dmarc.{d}", "TXT"),
                                http.get(f"https://rdap.org/domain/{d}"),
                                http.get(f"https://crt.sh/?q=%25.{d}&output=json", retries=3),
                                http.get(f"https://web.archive.org/cdx/search/cdx?url={d}&matchType=domain"
                                         f"&output=json&fl=original,statuscode&collapse=urlkey&limit=3000",
                                         retries=2))
    a, aaaa, mx, ns, txt, dmarc, rdap, crt, wb = recs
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

    subs: set[str] = set()
    cj = jparse(crt)
    if isinstance(cj, list):
        for row in cj:
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if n.endswith(d):
                    subs.add(n)
    res["subdomains"] = sorted(subs)
    if subs:
        ok(f"{d}: {len(subs)} subdomains via certificate transparency")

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
    ptr = await doh(http, ipaddress.ip_address(t.value).reverse_pointer, "PTR")
    rdap = jparse(await http.get(f"https://rdap.org/ip/{t.value}"))
    return {"reverse_dns": ptr, "rdap": rdap_summary(rdap)}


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
        ctx.finding("INFO", t, "Search engine blocked exposure queries - retry later / use --proxy")
    else:
        ok(f"{t.value}: no indexed exposure matches in this pass (not proof of absence)")
    ex["takedown_guidance"] = GUIDANCE
    return ex


MODULES = {"email": mod_email, "username": mod_username, "name": mod_name,
           "domain": mod_domain, "phone": mod_phone, "ip": mod_ip}


# --------------------------------------------------------------------------- #
# Orchestration & reporting
# --------------------------------------------------------------------------- #
def load_targets(args: argparse.Namespace) -> list[Target]:
    raw: list[str] = list(args.target or [])
    if args.batch:
        for ln in Path(args.batch).read_text(encoding="utf-8", errors="replace").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                raw.append(ln)
    targets = []
    for r in raw:
        t = Target(args.type, r) if args.type != "auto" else detect_kind(r)
        if t not in targets:
            targets.append(t)
    extra: list[Target] = []
    for t in targets:
        if args.pivot and t.kind == "email":
            extra += [Target("username", t.value.split("@")[0]), Target("domain", t.value.split("@")[1])]
        if args.permute and t.kind == "name":
            extra += [Target("username", p) for p in name_permutations(t.value)]
    args.derived = set()
    for e in extra:
        if e not in targets:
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
            if ctx.args.exposure and t not in ctx.args.derived and t.kind in ("email", "username", "name", "phone"):
                out["exposure"] = await mod_exposure(http, t, ctx)
        except Exception as e:  # keep batch alive
            log.exception("module failed for %s", t)
            out["error"] = f"{type(e).__name__}: {e}"
            bad(f"{t}: {out['error']}")
        out["seconds"] = round(time.time() - t0, 2)
        return out


def write_report(outdir: Path, meta: dict, results: list[dict], findings: list[dict]) -> Path:
    outdir.mkdir(parents=True, exist_ok=True)
    jpath = outdir / "results.json"
    jpath.write_text(json.dumps({"meta": meta, "findings": findings, "results": results},
                                indent=2, ensure_ascii=False), encoding="utf-8")
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    md = [f"# {TOOL} report", "", f"- Generated: {meta['generated']}",
          f"- Targets: {meta['targets']}", f"- Consent reference: {meta['consent_ref'] or 'n/a'}", "",
          "## Findings", "", "| Severity | Target | Finding |", "|---|---|---|"]
    for f in sorted(findings, key=lambda x: order[x["severity"]]):
        md.append(f"| {f['severity']} | `{f['target']}` | {f['finding'].replace('|', '/')} |")
    md += ["", "## Notes", "", "- Search-engine hits are leads, not confirmed matches; verify manually.",
           "- Absence of results is not proof of absence.", ""]
    (outdir / "report.md").write_text("\n".join(md), encoding="utf-8")
    # Chain-of-custody style hash manifest
    manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (jpath, outdir / "report.md")}
    (outdir / "SHA256SUMS.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return jpath


async def amain(args: argparse.Namespace) -> int:
    targets = load_targets(args)
    if not targets:
        bad("No targets. Use -t or -b (see --help).")
        return 2
    info(f"{len(targets)} target(s): " + ", ".join(str(t) for t in targets[:10])
         + ("..." if len(targets) > 10 else ""))
    ctx = Ctx(args)
    gate = asyncio.Semaphore(args.parallel)
    t0 = time.time()
    async with Http(args.timeout, args.threads, args.proxy) as http:
        results = await asyncio.gather(*(run_target(http, t, ctx, gate) for t in targets))
        nreq = http.requests
    outdir = Path(args.output or f"digit_scrape_output/{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    meta = {"tool": f"{TOOL} v{__version__}", "generated": datetime.now(timezone.utc).isoformat(),
            "targets": [str(t) for t in targets], "consent_ref": args.consent_ref,
            "requests": nreq, "elapsed_s": round(time.time() - t0, 2)}
    path = write_report(outdir, meta, results, ctx.findings)
    counts = {s: sum(1 for f in ctx.findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")}
    print()
    ok(f"Done in {meta['elapsed_s']}s, {nreq} requests | "
       + C.c(C.R, f"HIGH {counts['HIGH']}") + " | " + C.c(C.Y, f"MED {counts['MEDIUM']}")
       + " | " + C.c(C.CY, f"LOW {counts['LOW']}"))
    ok(f"Report: {path.parent}/ (results.json, report.md, SHA256SUMS.json)")
    return 0


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="digit_scrape.py", description=f"{TOOL} - async OSINT exposure scraper",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Usage")[1])
    p.add_argument("-t", "--target", action="append", help="target (repeatable); type is auto-detected")
    p.add_argument("-b", "--batch", metavar="FILE", help="file with one target per line")
    p.add_argument("--type", choices=("auto",) + KINDS, default="auto", help="force identifier type")
    p.add_argument("--pivot", action="store_true", help="email -> also scan its username and domain")
    p.add_argument("--permute", action="store_true", help="name -> also scan likely usernames")
    p.add_argument("--no-dorks", dest="dorks", action="store_false", help="skip search-engine dorks (faster)")
    p.add_argument("--exposure", action="store_true",
                   help="consent-gated personal exposure search (needs --consent-ref)")
    p.add_argument("--consent-ref", metavar="REF", help="client/consent reference recorded in the report")
    p.add_argument("--sites-file", metavar="JSON", help="extra username sites (list of Site objects)")
    p.add_argument("--region", default="ZA", help="default phone region (default: ZA)")
    p.add_argument("-o", "--output", metavar="DIR", help="output directory")
    p.add_argument("--threads", type=int, default=40, help="max concurrent HTTP requests (default 40)")
    p.add_argument("--parallel", type=int, default=3, help="targets processed at once (default 3)")
    p.add_argument("--timeout", type=float, default=15, help="HTTP timeout seconds (default 15)")
    p.add_argument("--proxy", help="proxy URL, e.g. socks via http://127.0.0.1:8080")
    p.add_argument("--accept", action="store_true", help="accept the legal disclaimer non-interactively")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--selftest", action="store_true", help="run offline self-tests and exit")
    p.add_argument("--version", action="version", version=f"{TOOL} {__version__}")
    args = p.parse_args(argv)
    args.extra_sites = []
    args.derived = set()
    if args.sites_file:
        try:
            raw = json.loads(Path(args.sites_file).read_text())
            args.extra_sites = [Site(**{**s, "nf": tuple(s.get("nf", (404,)))}) for s in raw]
        except (OSError, ValueError, TypeError) as e:
            p.error(f"--sites-file invalid: {e}")
    if args.exposure and not args.consent_ref:
        p.error("--exposure requires --consent-ref (document who authorised the search)")
    if not args.selftest and not (args.target or args.batch):
        p.error("provide -t TARGET or -b FILE")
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
    assert classify(s, Resp(403, "", "https://x/bob"), "bob") == "uncertain"
    assert classify(s, None, "bob") == "error"
    m = Site("m", "https://x/{}", "msg", "no such")
    assert classify(m, Resp(200, "no such user", "https://x/bob"), "bob") == "not_found"
    assert is_sensitive(["Email addresses", "Passwords", "Credit cards"]) == ["Credit cards", "Passwords"]
    assert rdap_summary(None) == {}
    print("selftest: all assertions passed")
    return 0


def main() -> int:
    args = parse_args()
    if args.no_color or not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        C.on = False
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s %(message)s")
    if args.selftest:
        return selftest()
    banner()
    accept_terms(args.accept)
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        warn("Interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
