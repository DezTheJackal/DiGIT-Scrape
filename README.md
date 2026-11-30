# DiGIT-Scrape v1.0.0

```
    ____  _ ________________   _____
   / __ \(_) ____/  _/_  __/  / ___/______________ _____  ___
  / / / / / / __ / /  / /_____\__ \/ ___/ ___/ __ `/ __ \/ _ \
 / /_/ / / /_/ // /  / /_____/__/ / /__/ /  / /_/ / /_/ /  __/
/_____/_/\____/___/ /_/     /____/\___/_/   \__,_/ .___/\___/
                                                /_/
```

Async OSINT exposure scraper by **DezTheJackal**. Feed it an email, username, full name,
domain, phone number or IP (or a whole list) and it reports breaches, public footprint,
leak mentions and sensitive exposure, with severity-rated findings and a hashed evidence report.

## Legal disclaimer

For **lawful, authorized use only**: your own identifiers, or those of a person or organisation
that has given explicit permission (client engagements, victim support, DFIR/OSINT within scope).
Stalking, harassment, doxxing, or locating/exposing people without consent is illegal in most
jurisdictions (POPIA and the Cybercrimes Act in South Africa, GDPR, UK Online Safety Act, US NCII laws).
DiGIT-Scrape queries public sources and free APIs only, **never downloads explicit media** and
**never outputs plaintext passwords**. If you encounter content depicting minors, stop, do not save
or share it, and report it (IWF, NCMEC, local law enforcement). The authors accept no liability for
misuse. The tool shows this disclaimer on every run and asks for `I AGREE` on first use.

## Install

```bash
pip install aiohttp            # required
pip install phonenumbers       # optional: carrier/region analysis
export HIBP_API_KEY=...        # optional: adds HaveIBeenPwned to email checks
```

## Usage

```bash
python3 digit_scrape.py -t john@example.com                 # type auto-detected
python3 digit_scrape.py -t "John Smith" --permute           # name -> username guesses
python3 digit_scrape.py -t example.com
python3 digit_scrape.py -t +27821234567 --region ZA
python3 digit_scrape.py -t jsmith --type username
python3 digit_scrape.py -b targets.txt -o ./cases/case01    # batch list
python3 digit_scrape.py -t john@example.com --pivot         # also scan its username + domain
python3 digit_scrape.py -t john@example.com --exposure --consent-ref CLIENT-042
python3 digit_scrape.py --selftest                          # offline self-tests
```

Batch file: one target per line, `#` comments, optional `type:value` prefix (see `targets.example.txt`).

| Flag | Purpose |
|---|---|
| `-t / -b` | Target(s) / batch file |
| `--type` | Force identifier type (`email,username,name,domain,phone,ip`) |
| `--pivot` / `--permute` | Expand email into username+domain / name into likely usernames |
| `--exposure` + `--consent-ref` | Consent-gated personal exposure search (see below) |
| `--no-dorks` | Skip search-engine dorks (much faster) |
| `--sites-file` | Extra username sites as JSON (`[{"name","url","method","arg","cat","nf"}]`) |
| `--threads / --parallel / --timeout / --proxy` | Performance and network tuning |
| `-o` | Output directory (`results.json`, `report.md`, `SHA256SUMS.json`) |
| `--accept / --no-color / -v` | Non-interactive terms / plain output / debug logging |

## What it checks

| Identifier | Checks |
|---|---|
| Email | Breaches (XposedOrNot, LeakCheck public, HIBP if key set) with sensitive data-class and adult/dating-breach flagging, MX, Gravatar, paste/code/document dorks |
| Username | ~30 sites (dev, social, gaming) with status/marker/JSON detection, redirect-to-login and rate-limit awareness (`uncertain` is never guessed as found), dorks |
| Name | Indexed profile/paste/code/document/breach dorks, username permutations |
| Domain | DNS (DoH), SPF/DMARC, subdomains via certificate transparency, RDAP, Wayback-archived backup/dump/.env/.git candidates, dorks |
| Phone | Validity, carrier, region, number-format variants in paste/mention dorks |
| IP | Reverse DNS, RDAP ownership |

## Intimate-image exposure check (`--exposure`)

Built for victim support, e.g. a client asking whether their images are circulating. It requires
`--consent-ref` so the authorisation is recorded in the report. It runs keyword searches and
adult-platform username presence checks, and returns **links and titles only**. Nothing is
downloaded or stored, and hits are leads, not confirmed matches, so a human must review them.
Pivoted or guessed identifiers are excluded. The report includes takedown guidance:
StopNCII (hash-based, the image never leaves the client's device), Google's non-consensual
imagery removal form, Take It Down (if taken under 18), SAPS reporting, and evidence-hashing advice.
For hash-based image tracking, StopNCII is the right tool; a scraper cannot match images reliably or safely.

## Accuracy and limits

- Sites needing JavaScript or login (Instagram, TikTok, X) are excluded to avoid false positives.
- Free breach APIs are rate-limited; absence of results is not proof of absence.
- Search-engine dorks can be blocked; blocked queries are flagged, not reported as empty.
- No credential dumps or dark-web sources are accessed.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`. Copyright 2026 DezTheJackal.
