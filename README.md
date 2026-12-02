# DiGIT-Scrape v1.2.1

```
    ____  _ ________________   _____
   / __ \(_) ____/  _/_  __/  / ___/______________ _____  ___
  / / / / / / __ / /  / /_____\__ \/ ___/ ___/ __ `/ __ \/ _ \
 / /_/ / / /_/ // /  / /_____/__/ / /__/ /  / /_/ / /_/ /  __/
/_____/_/\____/___/ /_/     /____/\___/_/   \__,_/ .___/\___/
                                                /_/
```

Async OSINT exposure scraper by **DezTheJackal**. Run it with no arguments for the interactive **numbered menu** (you only pick numbers, then type your target), or use the CLI flags below. Feed it an email, username, full name,
domain, phone number or IP (or a whole list) and it reports breaches, public footprint,
leak mentions and sensitive exposure, with severity-rated findings and a hashed evidence report (JSON, Markdown and a neon HTML dashboard).

## Legal disclaimer

For **lawful, authorized use only**: your own identifiers, or those of a person or organisation
that has given explicit permission (client engagements, victim support, DFIR/OSINT within scope).
Stalking, harassment, doxxing, or locating/exposing people without consent is illegal in most
jurisdictions (POPIA and the Cybercrimes Act in South Africa, GDPR, UK Online Safety Act, US NCII laws).
DiGIT-Scrape queries public sources and free APIs only, **never downloads explicit media** and
**never outputs plaintext passwords**. If you encounter content depicting minors, stop, do not save
or share it, and report it (IWF, NCMEC, local law enforcement). The authors accept no liability for
misuse. The tool shows this disclaimer on every run and asks for `I AGREE` on first use.

## API keys: more data per target (v1.2)

A built-in registry of **free-tier OSINT APIs** unlocks extra data. Add a key in 4 steps, no config files:

`menu 10 (Settings)` > `8 (API keys)` > pick the service number > paste the key (hidden input) > `DONE`

The key is saved to `~/.config/digit_scrape/keys.json` (chmod 600), auto-tested, and used on every scan. Environment
variables (e.g. `HUNTER_API_KEY`) override saved keys. Keys are never written to reports and are redacted from logs.
Also available on the CLI: `--list-apis` and `--set-key hunter`.

| Service | Targets | What it adds |
|---|---|---|
| Hunter.io | email, domain | mailbox verification, public pages the address appears on, staff e-mails for a domain |
| VirusTotal | domain, IP | detections, reputation, categories, WHOIS data |
| AbuseIPDB | IP | abuse score, report count, ISP, usage type, Tor flag |
| GreyNoise | IP | mass-scanner / benign / malicious classification |
| IPinfo | IP | city/region/country, org/ASN, hostname, timezone |
| Shodan | IP | ports, banners, products/versions, CVEs |
| SecurityTrails | domain | large subdomain history |
| AlienVault OTX | domain, IP | threat-intel pulses mentioning the indicator |
| urlscan.io | domain | history of scans, hosts and IPs seen for the domain |
| Veriphone | phone | validity, line type, carrier, region |
| Brave Search / SerpAPI | name, username | reliable dorks; the tool falls back Brave > SerpAPI > DuckDuckGo |
| EmailRep | email | higher limits for reputation and linked profiles |
| GitHub token | username | higher API limits for `--deep` |
| HaveIBeenPwned | email | authoritative breach list (paid) |

Plans and limits are set by each provider and can change; sign-up links are shown in the menu. Keyless sources
(XposedOrNot, LeakCheck public, crt.sh, DoH, RDAP, Wayback, InternetDB, openPGP, Gravatar) keep working without any key.

## Install

```bash
pip install aiohttp            # required
pip install phonenumbers       # optional: carrier/region analysis
pip install aiohttp-socks      # optional: SOCKS5 proxies / --tor
# API keys can be set from the menu (10 > 8) or via env vars, see the API section above
```

## Usage

```bash
python3 digit_scrape.py                                     # interactive 1-10 menu
python3 digit_scrape.py -t john@example.com                 # type auto-detected
python3 digit_scrape.py -t "John Smith" --permute           # name -> username guesses
python3 digit_scrape.py -t example.com
python3 digit_scrape.py -t +27821234567 --region ZA
python3 digit_scrape.py -t jsmith --type username --deep   # + GitHub profile API / commit e-mails
python3 digit_scrape.py -t example.com --stealth 2 --tor    # careful pacing through Tor
python3 digit_scrape.py -b targets.txt -o ./cases/case01    # batch list
python3 digit_scrape.py -t john@example.com --pivot         # also scan its username + domain
python3 digit_scrape.py -t john@example.com --exposure --consent-ref CLIENT-042
python3 digit_scrape.py --selftest                          # offline self-tests
```

Batch file: one target per line, `#` comment lines and trailing `# notes`, optional `type:value` prefix (see `targets.example.txt`).

| Flag | Purpose |
|---|---|
| `-t / -b` | Target(s) / batch file |
| `--type` | Force identifier type (`email,username,name,domain,phone,ip`) |
| `--pivot` / `--permute` | Expand email into username+domain / name into likely usernames |
| `--exposure` + `--consent-ref` | Consent-gated personal exposure search (see below) |
| `--deep` | Extra enrichment (GitHub profile API, e-mails in public commit metadata) |
| `--stealth 0-3` | 0 fast, 1 balanced (default), 2 careful (+404 confirmation), 3 paranoid pacing |
| `--proxy / --proxy-file / --tor` | Rotating http/socks5 proxies or Tor |
| `--no-canary / --confirm404` | Toggle false-positive canary checks / 404 re-verification |
| `--format md,html` | Report formats (JSON is always written) |
| `--no-dorks` | Skip search-engine dorks (much faster) |
| `--sites-file` | Extra username sites as JSON (`[{"name","url","method","arg","cat","nf"}]`) |
| `--threads / --parallel / --timeout / --proxy` | Performance and network tuning |
| `-o` | Output directory (`results.json`, `report.md`, `SHA256SUMS.json`) |
| `--accept / --no-color / -v` | Non-interactive terms / plain output / debug logging |

## What it checks

| Identifier | Checks |
|---|---|
| Email | Breaches (XposedOrNot, LeakCheck public, HIBP if key set) with sensitive data-class and adult/dating-breach flagging, MX and mail provider, disposable-domain and domain-age flags, Gravatar, EmailRep linked profiles, PGP key, paste/code/document dorks |
| Username | ~50 sites with status/marker/JSON detection plus **profile extraction** (name, bio, location, links, rel=me, JSON-LD, public e-mails, Keybase proofs, API fields), dorks |
| Name | Indexed profile/paste/code/document/breach dorks, username permutations |
| Domain | DNS (DoH), SPF/DMARC, subdomains via CT + live cert SANs with resolution, **dangling-CNAME takeover candidates**, TLS cert expiry, security headers, tech disclosure, robots.txt/security.txt, Shodan InternetDB ports/CVEs, RDAP, Wayback-archived backup/dump/.env/.git candidates, dorks |
| Phone | Validity, carrier, region, number-format variants in paste/mention dorks |
| IP | Reverse DNS, RDAP ownership, Shodan InternetDB ports/CVEs |

## Intimate-image exposure check (`--exposure`)

Built for victim support, e.g. a client asking whether their images are circulating. It requires
`--consent-ref` so the authorisation is recorded in the report. It runs keyword searches and
adult-platform username presence checks, and returns **links and titles only**. Nothing is
downloaded or stored, and hits are leads, not confirmed matches, so a human must review them.
Pivoted or guessed identifiers are excluded. The report includes takedown guidance:
StopNCII (hash-based, the image never leaves the client's device), Google's non-consensual
imagery removal form, Take It Down (if taken under 18), SAPS reporting, and evidence-hashing advice.
For hash-based image tracking, StopNCII is the right tool; a scraper cannot match images reliably or safely.

## Reliability and stealth (v1.1)

A real **404 is a true negative** and is never "bypassed". What commonly breaks scrapers are
403/429/challenge pages, so v1.1 handles those and keeps the result honest:

- Consistent browser header profiles (Chrome/Firefox/Safari), sticky per host, rotated on a block.
- Per-host pacing with jitter (different sites still run in parallel), randomised site order.
- Block detection (403/429/503/challenge pages), `Retry-After` and rate-limit-reset handling,
  exponential back-off, and refusal to hammer a host that asks for a long wait.
- Alternate endpoints per site (e.g. old.reddit.com, api.github.com), then a slow cooldown re-pass.
- Proxy/Tor rotation. Raw-socket checks (TLS) are skipped when a proxy is active to avoid leaking your IP.
- Accuracy guards: canary usernames flag sites that return false positives, 404s can be re-verified under
  a second identity, and redirects to login walls are `uncertain`. Anything still blocked is reported as
  `blocked`, never guessed as found or not found.
- It does **not** solve CAPTCHAs or defeat challenge pages.

## Accuracy and limits

- Sites needing JavaScript or login (Instagram, TikTok, X) are excluded to avoid false positives.
- Free breach APIs are rate-limited; absence of results is not proof of absence.
- Search-engine dorks can be blocked; blocked queries are flagged, not reported as empty.
- No credential dumps or dark-web sources are accessed.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`. Copyright 2026 DezTheJackal.

## Changelog

- **1.2.1**: batch files accept trailing `# notes`; case-insensitive de-duplication; `--pivot` no longer scans freemail domains (gmail.com etc.) or numeric local-parts (student numbers); explicit `email:`/`domain:` prefixes are normalised; `.gitignore` keeps case data and outputs out of the repo.
- **1.2.0**: API key system with a built-in free OSINT API registry (15 services), menu-driven key entry with hidden input and auto-test, local `chmod 600` key store, key redaction in logs, enrichment modules for email/domain/IP/phone, Brave/SerpAPI search providers with automatic fallback, API results in the HTML report, `--list-apis` / `--set-key`.
- **1.1.2**: fixed crash on servers that send no charset header (`Cannot compute fallback encoding`), which aborted email scans; a single failed request can no longer abort a whole module; added regression test.
- **1.1.1**: every menu choice is now a number (yes/no, stealth, proxy, formats, accuracy); only targets, paths and references are typed.
- **1.1.0**: interactive 1-10 menu, HTML dashboard, resilient HTTP layer (rotation, pacing, canary, cooldown re-pass, proxies/Tor), profile extraction and cross-source correlation, `--deep` GitHub enrichment, TLS/headers/takeover/InternetDB checks, ~50 username sites.
- **1.0.0**: initial release (email/username/name/domain/phone/IP, breaches, dorks, consent-gated exposure check, hashed reports).
