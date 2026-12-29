# ThreatLens

[![CI](https://github.com/deepakgudi-pixel/Threatlens/actions/workflows/ci.yml/badge.svg)](https://github.com/deepakgudi-pixel/Threatlens/actions/workflows/ci.yml)

Terminal IOC enrichment with a transparent, community-weighted verdict for IP addresses and domains.

Enter an IP or domain and ThreatLens queries several public threat-intelligence and registration sources concurrently, then combines the threat feeds into a single 0–100 consensus score with a confidence level based on feed coverage. Registration and geolocation details (WHOIS/RDAP, IPinfo) are shown as context and are never scored.

> **Use as a triage aid.** Reputation data can be stale, incomplete, or wrong. Corroborate before blocking, reporting, or making accusations. Missing API keys or unobserved indicators are **not** treated as clean results.

---

## Quick start

Requires Python 3.10+ (CI tests 3.10 through 3.13). Runtime dependencies are
`httpx` and `rich`.

```bash
git clone https://github.com/deepakgudi-pixel/Threatlens.git
cd Threatlens
uv sync --extra dev                                      # runtime + dev tooling

uv run threatlens config --init      # creates ~/.config/threatlens/.env (mode 600) if absent
# edit ~/.config/threatlens/.env and add VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY
uv run threatlens 8.8.8.8            # one-shot investigation
uv run threatlens                    # interactive console (TTY only)
```

Prefer plain pip?

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
threatlens --version
```

You can also build a wheel with `make build` (or `uv build`) and install
`dist/threatlens-0.1.0-py3-none-any.whl`.

ThreatLens works without any keys using the keyless sources (AlienVault OTX,
GreyNoise Community, IPinfo, WHOIS/RDAP), but the two highest-weight feeds —
VirusTotal and AbuseIPDB — require free API keys. Without them, coverage is
capped at 30% for IPs and 27% for domains, so confidence stays **Low**.

---

## API keys

| Variable | Needed for | Required? | Where to get it |
|---|---|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal (threat vote, 40%) | **Yes**, for VirusTotal | <https://www.virustotal.com/gui/my-apikey> |
| `ABUSEIPDB_API_KEY` | AbuseIPDB (threat vote, 30%, IPs only) | **Yes**, for AbuseIPDB | <https://www.abuseipdb.com/account/api> |
| `OTX_API_KEY` | AlienVault OTX (threat vote, 15%) | Optional — works keyless | <https://otx.alienvault.com/api> |
| `GREYNOISE_API_KEY` | GreyNoise Community (threat vote, 15%, IPs only) | Optional — works keyless | <https://viz.greynoise.io/account> |
| `IPINFO_TOKEN` | IPinfo (context only) | Optional — works keyless | <https://ipinfo.io/account/token> |

Notes:

- Keyless services share anonymous rate limits and can be slower. Keyless OTX can take 10–12 seconds on a single request, which is why the default per-request timeout is 20 seconds.
- A missing key produces the status `not_configured` for that source. It casts no vote, lowers coverage and confidence, and is listed under the report's **Coverage gap** / **NO KEY** labels.
- Keys are read from the environment and `.env` files only. They are sent only to their respective provider, are never written to the cache or history, and `threatlens config` prints only presence and origin, never values.

---

## Usage

### One-shot scans

```bash
threatlens <ioc> [--json] [--refresh] [--no-cache] [--timeout SECONDS]
```

`scan` is the default command, so `threatlens 8.8.8.8` and `threatlens scan 8.8.8.8` are equivalent. Only one indicator is analysed per invocation.

```bash
threatlens 8.8.8.8
threatlens example.com --json
threatlens 2606:4700:4700::1111
threatlens 'hxxps://evil[.]example[.]com/login'      # defanged input is cleaned automatically
threatlens example.com --refresh                      # ignore fresh cache entries
threatlens example.com --no-cache                     # neither read nor write the cache
threatlens example.com --timeout 30 --json
```

| Flag | Effect |
|---|---|
| `--json` | Print only the JSON report on stdout (no banner, tables, or live progress). Works with one-shot scans and `history`. |
| `--refresh` | Bypass fresh cache entries and query every source again. If a live query fails, a cached copy is still served and marked stale. |
| `--no-cache` | Disable cache reads and writes for this run. With `--json`, `cache_enabled` in the report is `false`. |
| `--timeout SECONDS` | Per-request HTTP timeout, 1–120 seconds. Default: 20 (or `THREATLENS_TIMEOUT`). |

Accepted indicator formats:

- IPv4 and IPv6 addresses, including bracketed IPv6 (`[2001:4860:4860::8888]`)
- Domain names, including IDNs (converted to punycode for lookups)
- URLs (`https://example.com/path`); the host is extracted
- `host:port` and scheme-less URLs (`example.com/path`)
- Defanged forms such as `hxxps://evil[.]example[.]com/login`, `evil(.)example(.)com`, `example[://]…`, `hxxp[:]//…`

Private, loopback, and bogon IPs are accepted; IPinfo marks them as bogon and threat feeds usually have no record. Wildcards, bare single labels (no TLD), userinfo (`user@example.com`), and non-http(s) scheme URLs are rejected with exit code 2.

### Subcommands

| Command | Description |
|---|---|
| `threatlens` (no arguments, TTY) | Launch the interactive console. With non-TTY stdin (pipes, scripts) it prints help instead. |
| `threatlens scan [ioc] [flags]` | Run one investigation, or open the interactive console if `ioc` is omitted on a TTY. |
| `threatlens sources` | Show each source's role, scope, weight, access model, key status, and cache TTL. |
| `threatlens config` | Show which variables are set, where each value came from, and config/cache/history paths. Secrets are never printed. |
| `threatlens config --init` | Create the commented `.env` template at the config path if it does not already exist (mode `600`). Never overwrites. |
| `threatlens history [--limit N] [--json]` | Show recent investigations, newest first. `N` is 1–500 (default 15). `--json` prints the summary records. |
| `threatlens clear-cache` | Delete all cached provider responses and report how many entries were removed. |
| `threatlens help [command]` | Root help, or `<command> --help` for a subcommand. |
| `threatlens --version` | Print the version. |

### Interactive console

Launch `threatlens` in a terminal. After the banner and a source-status panel, type an indicator or one of these commands:

| Command | Action |
|---|---|
| `help`, `?`, `h` | Show the command list and accepted indicator examples |
| `sources`, `source` | Show sources, roles, weights, key status, and cache TTLs |
| `config`, `status` | Show key presence, origins, and file paths |
| `history [n]` | Show recent investigations (default 10, range 1–100) |
| `clear`, `cls` | Clear the screen and redraw the banner/source panel |
| `quit`, `exit`, `q` | Leave ThreatLens |

Anything else is parsed as an indicator. Invalid input prints an inline error and returns to the prompt; scan failures and `Ctrl-C` during a scan do not exit the loop. `Ctrl-D` exits. Each successful interactive scan is appended to history. On a real terminal, a live progress panel shows each source moving from `querying…` to its final status.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (including `--help`, `--version`, and no-IOC invocation that prints help) |
| `1` | Unexpected investigation failure, or `config --init` / `clear-cache` failure |
| `2` | Invalid indicator, invalid flag value, or `--json` without an indicator |
| `130` | One-shot scan cancelled with `Ctrl-C` |

---

## Sources and signal normalisation

| Source | Role | Scope | Base weight | Access | Cache TTL | Vote signal (0–100) |
|---|---|---|---|---|---|---|
| VirusTotal | Threat vote | IP + domain | 40% | Key required (`VIRUSTOTAL_API_KEY`) | 15 min | `min(100, (malicious + 0.5 × suspicious) / 8 × 100)` from `last_analysis_stats` |
| AbuseIPDB | Threat vote | IP only | 30% | Key required (`ABUSEIPDB_API_KEY`) | 6 hours | `abuseConfidenceScore` (0–100) over the last 90 days (`maxAgeInDays=90`, `verbose=true`) |
| AlienVault OTX | Threat vote | IP + domain | 15% | Keyless; optional `OTX_API_KEY` | 1 hour | `100 × (1 − e^(−pulses/6))`, rounded to 1 decimal; whitelist / false-positive validation overrides to 0 |
| GreyNoise Community | Threat vote | IP only | 15% | Keyless; optional `GREYNOISE_API_KEY` | 1 hour | `100` when classified `malicious`, `0` when `benign`; 404 or unclassified casts **no vote** |
| IPinfo | Context only | IP only | — | Keyless; optional `IPINFO_TOKEN` | 24 hours | Never scored |
| WHOIS / RDAP | Context only | IP + domain | — | Keyless | 24 hours | Never scored |

Details worth knowing:

- **VirusTotal** uses API v3 (`/api/v3/ip_addresses/{ip}` and `/api/v3/domains/{domain}`) and its `last_analysis_stats`. Eight effective malicious detections (or equivalent with suspicious engines half-weighted) reaches 100. Context facts include engine verdicts, community votes, reputation, tags, categories, network/ASN/owner, registrar, and last-analysis date when present.
- **AbuseIPDB** uses API v2 (`/api/v2/check`). The score is AbuseIPDB's own confidence score, not a count of reports. Reports, reporters, last-reported date, ISP/usage/country, hostnames, and Tor/whitelist flags are shown as facts. A whitelist flag is displayed and recorded as a fact; the confidence score is not overridden locally.
- **AlienVault OTX** reads `pulse_info` from `/api/v1/indicators/{IPv4|IPv6|domain}/{ioc}/general`. Any validation entry whose source is `whitelist` or `false_positive`, or whose source/name/message mentions "whitelist" or "false positive", forces the score to 0 even when pulses exist. An accepted entry in the top-level `false_positive` list does the same. Rejected false-positive reports do not override. Zero pulses (with no such flags) is a clean vote of 0.
- **GreyNoise Community** uses `/v3/community/{ip}`. Only `malicious` and `benign` classifications vote. Many IPs are unobserved (HTTP 404) or unclassified; those return `not_found` and cast no vote, which lowers coverage rather than looking clean.
- **IPinfo** uses the legacy JSON endpoint (`https://ipinfo.io/{ip}/json`, Bearer token when set) and extracts organization, ASN (from `org` such as `AS15169 Google LLC`), location, hostname, coordinates, timezone, and access mode. Bogon addresses are labelled as such.
- **WHOIS / RDAP** first follows the port-43 chain: IANA (`whois.iana.org`) → referral registry → registrar WHOIS server when the registry names a different one. Responses from ARIN, RIPE, APNIC, and common registrar formats are normalised into comparable facts (network, range, organisation, country, origin AS, registrar, key dates, nameservers, status, registrant, abuse contact, DNSSEC). If port-43 WHOIS fails or yields no usable record, ThreatLens falls back to `https://rdap.org/{domain|ip}/{ioc}`. A definitive "no match" from the authoritative step is reported as `not_found`; failure of both paths with no definitive answer is `error`. WHOIS facts are not scored.

---

## How consensus works

1. **Applicable sources.** Only threat feeds (`category: "threat"`) can vote. Sources marked `not_applicable` for the target (IP-only feeds on a domain) are removed from the denominator entirely. Context sources (IPinfo, WHOIS/RDAP) are ignored by the consensus.
2. **Valid votes.** A threat feed votes only when its status is `ok` and it has a numeric score. `not_configured`, `not_found`, `rate_limited`, `auth_error`, and `error` never vote and are never converted into a 0.
3. **Weighted score.** If at least one vote exists:

   ```text
   score = round( Σ (base_weight_i × signal_i) / Σ base_weight_i )   over voting feeds only
   ```

   The result is an integer from 0 to 100. If no feed voted, `score` is `null`, verdict is `Insufficient data`, level is `unknown`, and confidence is `None`.
4. **Coverage.** `coverage = Σ base_weight of voting feeds / Σ base_weight of applicable feeds`, clamped to 0–1. For a domain, the applicable base weight is VirusTotal 0.40 + OTX 0.15 = 0.55 (IP-only feeds are excluded). For an IP it is 1.00 (0.40 + 0.30 + 0.15 + 0.15).
5. **Confidence.**

   | Coverage | Confidence |
   |---|---|
   | ≥ 80% | `High` |
   | ≥ 50% and < 80% | `Medium` |
   | < 50% | `Low` |
   | no votes | `None` |

6. **Verdict thresholds** (applied to the final rounded 0–100 score).

   | Score | Level | Verdict |
   |---|---|---|
   | ≥ 70 | `high` | High risk |
   | 35–69 | `elevated` | Elevated risk |
   | 12–34 | `low` | Low risk |
   | < 12 | `minimal` | Minimal risk |
   | no votes | `unknown` | Insufficient data |

Inside the JSON report, `consensus.breakdown` lists every applicable threat feed with its normalised weight (share of applicable weight), signal, contribution (share of voting weight × signal, in score points), availability, and status. The rendered report's **WEIGHT** column uses the normalised applicable weight; feeds without a usable vote show their status instead of a signal.

### Worked examples

- **Keyless IP with real signals** — `185.220.101.1` with no keys: OTX 100 and GreyNoise 100 vote; VirusTotal and AbuseIPDB are `not_configured`. Score = `(0.15×100 + 0.15×100) / 0.30 = 100`. Coverage = 0.30 / 1.00 = 30% → **High risk (100), confidence Low, votes 2/4**.
- **Keyless IP where only OTX votes** — `8.8.8.8` with no keys: OTX returns 0 because OTX validation flags it as whitelisted/false positive; GreyNoise returns `not_found` (unobserved). Score = 0, coverage = 15% → **Minimal risk (0), confidence Low, votes 1/4**. This is very different from a fully covered clean result.
- **All feeds available (illustrative)** — VirusTotal 50, AbuseIPDB 90, OTX 63.2, GreyNoise 100: `(0.40×50 + 0.30×90 + 0.15×63.2 + 0.15×100) = 71.48 → 71`; coverage 100% → **High risk (71), confidence High**.

---

## Statuses, failures, and stale cache

Each source result carries one of these statuses:

| Status | Meaning | Votes? | Cached? |
|---|---|---|---|
| `ok` | Usable response (a threat feed returns a 0–100 score) | Yes, for threat feeds | Yes |
| `not_configured` | Required API key is missing | No | No |
| `not_applicable` | Source does not cover this target type (IP-only source on a domain) | No | No |
| `not_found` | Definitive "no record" / unobserved / unclassified response (e.g. HTTP 404) | No | Yes |
| `rate_limited` | HTTP 429 (message includes `Retry-After` when provided) | No | No |
| `auth_error` | HTTP 401/403 from the provider | No | No |
| `error` | Timeout, network error, other non-2xx response, malformed payload, or unexpected exception | No | No |

- Source failures are isolated: a timeout or exception in one provider never aborts the others. Provider result order is fixed (VirusTotal, AbuseIPDB, OTX, GreyNoise, IPinfo, WHOIS/RDAP) regardless of completion order.
- **Stale fallback:** when a live request fails with `rate_limited`, `auth_error`, or `error` and an earlier cached entry exists for that source/target (even if expired, or when `--refresh` forced the live attempt), the cached result is served instead. It is labelled `(stale cache · <age>)` in the UI, carries `cached: true`, `stale: true`, and a `note` explaining that the live request failed. Because the stale result has status `ok`, it still votes — review stale tags before relying on a score. `not_configured`, `not_found`, and `not_applicable` never trigger stale fallback.
- A live success replaces the cached entry; a live failure never overwrites the last good entry. Errors are never cached.

---

## Configuration

ThreatLens reads configuration in this order, first value found wins:

1. Process environment variables
2. File named by `THREATLENS_ENV_FILE`
3. `./.env` in the current working directory
4. `~/.config/threatlens/.env` (or `$THREATLENS_CONFIG_DIR/.env`, or `$XDG_CONFIG_HOME/threatlens/.env`)

An empty value in a higher-precedence layer masks lower layers and counts as unset. `.env` parsing is deliberately simple and non-executing: `KEY=VALUE` lines, optional `export ` prefix, single/double quotes (double quotes understand `\n`, `\"`, `\\`), and unquoted ` #` inline comments. Values are never printed by `threatlens config`.

| Variable | Purpose |
|---|---|
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN`, `OTX_API_KEY`, `GREYNOISE_API_KEY` | Provider credentials (see [API keys](#api-keys)) |
| `THREATLENS_TIMEOUT` | Per-request timeout in seconds, 1–120. Invalid values fall back to the default 20. Overridden by `--timeout`. |
| `THREATLENS_ENV_FILE` | Explicit `.env` file to load before `./.env` and the global file |
| `THREATLENS_CONFIG_DIR` | Directory for the global `.env` (default `~/.config/threatlens`) |
| `THREATLENS_CACHE_DIR` | Directory for the SQLite cache (default `~/.cache/threatlens`) |
| `THREATLENS_DATA_DIR` | Directory for `history.jsonl` (default `~/.local/share/threatlens`) |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME` | Standard XDG bases used when the `THREATLENS_*_DIR` overrides are unset |

Default paths:

| Item | Path |
|---|---|
| `.env` | `~/.config/threatlens/.env` |
| Cache | `~/.cache/threatlens/cache.sqlite3` |
| History | `~/.local/share/threatlens/history.jsonl` |

`threatlens config --init` creates the template (including commented links to each key page) only if the file does not exist, and sets mode `600`.

---

## Caching and history

### Response cache

- SQLite database with one table: `cache(source, kind, target, payload, stored_at)` keyed by `(source, kind, target)`, where `kind` is `ip` or `domain` and `target` is the normalised IP or domain. The IOCs you investigate stay local.
- Per-source TTLs: VirusTotal 15 minutes, AbuseIPDB 6 hours, OTX 1 hour, GreyNoise 1 hour, IPinfo 24 hours, WHOIS/RDAP 24 hours.
- Only `ok` and `not_found` results are stored; secrets are never stored. `not_applicable` sources never touch the cache.
- A fresh cache hit skips the network entirely and is marked `cached` with `cache_age_seconds` and `(cached · <age>)` in the UI. Cached results keep their original `fetched_at` and `duration_ms`.
- `--refresh` skips fresh cache reads and queries live, replacing entries on success (and falling back to the cached entry, marked stale, on failure). `--no-cache` disables cache reads and writes for the run and sets `cache_enabled: false` in the report.
- If the cache database cannot be opened (permissions, corrupt path), investigations still work and `cache_enabled` reflects whether caching was effectively active. `threatlens clear-cache` reports an error and exits 1 if the database is unavailable.
- `threatlens clear-cache` deletes every cached entry.

### Investigation history

Every successful one-shot scan and interactive scan appends one compact JSON line to `history.jsonl` (the `data` directory is created if needed). History write failures do not fail a scan. Records contain only summary fields:

```json
{"timestamp":"2026-12-29T18:31:00Z","ioc":"example.com","type":"domain","ip_version":null,"score":47,"verdict":"Elevated risk","level":"elevated","confidence":"High","coverage":1.0,"votes":2,"applicable_sources":2}
```

`threatlens history` prints the newest records first (default 15, `--limit` 1–500); `threatlens history --json` prints the same records as a JSON array; interactive `history [n]` shows the newest `n` (default 10, max 100). Malformed or blank lines are skipped. Full source payloads and facts are not stored in history.

---

## JSON output

`threatlens <ioc> --json` writes a single UTF-8 JSON document to stdout and nothing else (no banner, no progress, no Rich markup). Human-readable errors go to stderr. Schema version is `1`. Abridged example (the `breakdown` and `sources` arrays are truncated here; real reports contain every applicable feed and all six sources):

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-29T18:30:00Z",
  "elapsed_ms": 740,
  "cache_enabled": true,
  "target": {
    "input": "hxxps://Example[.]COM/login",
    "value": "example.com",
    "type": "domain",
    "ip_version": null
  },
  "consensus": {
    "score": 29,
    "verdict": "Low risk",
    "level": "low",
    "confidence": "High",
    "coverage": 1.0,
    "votes": 2,
    "applicable_sources": 2,
    "explanation": "Weak or isolated signals: weighted score 29/100 from 2 of 2 applicable threat feeds (100% weight coverage).",
    "breakdown": [
      {"source": "virustotal", "name": "VirusTotal", "status": "ok", "weight": 0.7273, "signal": 25.0, "contribution": 18.2, "available": true}
    ]
  },
  "sources": [
    {
      "source": "virustotal",
      "name": "VirusTotal",
      "category": "threat",
      "status": "ok",
      "weight": 0.4,
      "score": 25.0,
      "summary": "5/80 engines flagged it — 3 malicious, 2 suspicious.",
      "facts": [{"label": "Engine verdicts", "value": "3 malicious · 2 suspicious · 60 harmless · 15 undetected"}],
      "note": "",
      "link": "https://www.virustotal.com/gui/domain/example.com",
      "cached": false,
      "stale": false,
      "cache_age_seconds": null,
      "fetched_at": "2026-12-29T18:30:00Z",
      "duration_ms": 420
    }
  ]
}
```

Key fields:

- `target`: the raw `input`, normalised `value`, `type` (`ip` or `domain`), and `ip_version` (`4`, `6`, or `null`).
- `consensus.score`: integer 0–100, or `null` when no feed voted. `level` is one of `high`, `elevated`, `low`, `minimal`, `unknown`. `confidence` is `High`, `Medium`, `Low`, or `None`. `coverage` is rounded to 4 decimals in JSON.
- `consensus.breakdown[]`: one entry per applicable threat feed, in display order. `weight` is that feed's share of applicable weight (4 decimals); `contribution` is its score-point contribution among votes; `available` is `true` only for valid votes.
- `sources[]`: all six sources in fixed order, including `not_applicable` and failed ones. `status` values are listed in [Statuses](#statuses-failures-and-stale-cache). `weight` is the base weight. Context sources have `score: null` and empty `consensus` participation.
- `cache_enabled`: whether caching was effectively active for this run (`false` with `--no-cache` or if the cache could not be opened).

---

## Timeouts and rate limits

- Default per-request timeout: **20 seconds** (`THREATLENS_TIMEOUT` or `--timeout` override; allowed range 1–120). Connect timeout is `min(5s, timeout)`. Redirects are followed; requests share one pooled `httpx.AsyncClient` with the `ThreatLens/<version>` User-Agent.
- Requests to all applicable sources run concurrently. The total scan time is bounded by the slowest source. Keyless OTX `/general` is often the slowest (commonly several seconds; occasionally ~10–12 seconds) and can be throttled; setting `OTX_API_KEY` usually speeds it up. Keyless IPinfo and GreyNoise are rate-limited as well.
- HTTP 429 responses include `Retry-After` when the provider sends it; HTTP 401/403 are reported as `auth_error` with a hint naming the relevant environment variable. Non-JSON or unexpected payload shapes are reported as `error` with a short explanation rather than causing a crash.

---

## Project layout

The code is organised as a layered `src/` package; each layer only depends on
the ones below it. See [ARCHITECTURE.md](ARCHITECTURE.md) for the dependency
rules and request flow.

```text
threatlens/
├── pyproject.toml              # hatchling build, deps, ruff/mypy/coverage/pytest config
├── uv.lock                     # reproducible dependency lock for uv
├── Makefile                    # install / test / coverage / lint / typecheck / check / build
├── .pre-commit-config.yaml     # ruff + file-hygiene hooks
├── .github/workflows/ci.yml    # CI: lint, format, mypy, coverage, build on Python 3.10–3.13
├── .env.example                # copy to .env or run `threatlens config --init`
├── LICENSE                     # MIT
├── README.md
├── ARCHITECTURE.md             # layers, dependency rules, request flow, adding a provider
├── CONTRIBUTING.md             # dev setup, quality gates, PR expectations
├── SECURITY.md                 # vulnerability reporting and secret/untrusted-data handling
├── CHANGELOG.md                # Keep a Changelog format
├── src/threatlens/
│   ├── __init__.py             # public exports + __version__
│   ├── __main__.py             # python -m threatlens
│   ├── config.py               # Settings, .env parsing/precedence, paths, config --init
│   ├── core/                   # pure domain — stdlib only
│   │   ├── models.py           # Target, SourceResult, Consensus, Report, statuses
│   │   ├── targeting.py        # refang, URL/host/IP parsing and validation
│   │   ├── consensus.py        # weights, normalisation, verdict, confidence, breakdown
│   │   ├── numbers.py          # safe_int / safe_float / clamp
│   │   ├── text.py             # squash / truncate / dedupe / clean_facts
│   │   └── time.py             # UTC timestamps, date formatting, cache ages
│   ├── providers/              # external adapters
│   │   ├── base.py             # BaseProvider, request_json, HTTP error translation
│   │   ├── virustotal.py       # API v3 IP/domain votes
│   │   ├── abuseipdb.py        # API v2 IP votes
│   │   ├── otx.py              # OTX pulses + whitelist/false-positive overrides
│   │   ├── greynoise.py        # Community API classifications
│   │   ├── ipinfo.py           # geolocation/ASN context
│   │   └── whois/              # registration context
│   │       ├── provider.py     # port-43 chain with RDAP fallback
│   │       ├── port43.py       # TCP/43 client + referral-host validation
│   │       ├── parsers.py      # WHOIS field extraction and normalisation
│   │       └── rdap.py         # RDAP lookup via rdap.org + parsing
│   ├── services/               # orchestration + persistence
│   │   ├── engine.py           # concurrent scans, caching, stale fallback, progress
│   │   ├── cache.py            # SQLite response cache
│   │   └── history.py          # JSONL summary history
│   ├── cli/                    # presentation — command line
│   │   ├── __init__.py         # main() dispatch and entry point
│   │   ├── parser.py           # argparse setup and argv normalisation
│   │   ├── commands.py         # one-shot subcommands
│   │   └── interactive.py      # REPL loop
│   └── ui/                     # presentation — Rich rendering
│       ├── theme.py            # palette, styles, status labels
│       ├── formatting.py       # pure formatting helpers
│       ├── progress.py         # live progress panel + execute_scan
│       ├── report.py           # investigation report rendering
│       └── screens.py          # banner, home, help, sources, config, history
└── tests/
    ├── conftest.py             # autouse isolated env + report fixtures
    ├── test_config.py          # .env parsing, precedence, paths, init
    ├── core/
    │   ├── test_targeting.py   # parsing, refanging, validation
    │   └── test_consensus.py   # weighting, thresholds, confidence, edge cases
    ├── providers/
    │   ├── test_providers.py   # mocked HTTP payloads, error mapping, RDAP parsing
    │   └── test_whois_port43.py# socket client, failure mapping, host validation
    ├── services/
    │   ├── test_engine.py      # caching, stale fallback, refresh, mocked full runs
    │   ├── test_cache.py       # SQLite cache behaviour and corruption handling
    │   └── test_history.py     # JSONL history behaviour
    ├── ui/
    │   └── test_ui.py          # Rich rendering, escaping, live progress, panels
    └── cli/
        └── test_cli.py         # argv normalisation, subcommands, REPL, entry point
```

Also runnable as `python -m threatlens`.

---

## Testing and tooling

```bash
make install        # uv sync --extra dev
make test           # pytest — 330 offline tests
make coverage       # pytest --cov (branch coverage, 90% floor)
make lint           # ruff check + ruff format --check
make typecheck      # strict mypy over src/
make check          # lint + typecheck + coverage (what CI runs)
make build          # uv build -> dist/
```

The test suite is fully offline:

- Provider HTTP behaviour is exercised with `httpx.MockTransport` payloads for
  success, 404, 401/403, 429, 5xx, malformed JSON, and unusable payload shapes.
- The engine is tested both with fake providers (caching, TTL expiry,
  `--refresh`, `--no-cache`, stale fallback, progress ordering, exception
  isolation) and end-to-end with the real providers wired to a mock transport.
- WHOIS port-43 chains are tested by monkeypatching
  `threatlens.providers.whois.port43.query_whois` and mocking the RDAP
  transport; the socket client and referral-host validation have their own
  tests.
- CLI tests stub the engine and drive `main()` and the interactive loop with
  scripted input and `isolated_env` (`THREATLENS_CONFIG_DIR`,
  `THREATLENS_CACHE_DIR`, `THREATLENS_DATA_DIR` pointed into `tmp_path`, all
  relevant env vars cleared), so they never touch your home directory, cache,
  history, or real network.
- UI tests capture plain text output and verify that untrusted provider strings
  containing markup-like brackets are rendered literally.

Quality tooling:

- **ruff** for linting (`E`, `F`, `I`, `B`, `C4`, `UP`, `RUF`) and formatting.
- **mypy** in strict mode across `src/`.
- **pytest-cov** with branch coverage reported per module; the build fails
  below 90%.
- **pre-commit** hooks run ruff and basic file hygiene before each commit.
- **GitHub Actions** runs lint, format check, type check, coverage, and package
  build on Python 3.10–3.13.

During development the keyless paths were also checked live: OTX, GreyNoise,
IPinfo, WHOIS/RDAP, caching, stale-free re-runs, history, and the interactive
console on a PTY. No VirusTotal or AbuseIPDB API keys were available in the
build environment, so those two live endpoints are covered by mocked payload
tests matching their documented API shapes; do a quick real-key check with
`threatlens config` and a first scan such as `threatlens 8.8.8.8` after adding
keys.

---

## Limitations and notes

- **Consensus is a heuristic triage aid, not proof of malice.** Weights are fixed editorial choices; they are transparent and visible in every report, not learned or authoritative.
- **Missing data is not clean data.** Only voting feeds set the score. A `Minimal risk` score based on a single OTX vote at 15% coverage is labelled `Low` confidence for that reason. A score of `Insufficient data` means no threat feed produced a usable vote.
- **Keyless coverage is limited.** Without VirusTotal and AbuseIPDB keys, IP coverage is at most 30% and domain coverage at most 27%, so confidence is always `Low`. A domain with a keyed VirusTotal still cannot reach 80% coverage (0.40 / 0.55 = 73% → `Medium`).
- **Stale data can persist.** If a provider keeps failing, its last cached success is served indefinitely and marked stale. Check `stale` / `(stale cache …)` markers before relying on results.
- **Provider behaviour varies.** GreyNoise Community returns 404 for many unobserved IPs and only classifies malicious/benign, not all scanner noise. OTX pulse counts are community-contributed and noisy, which is why whitelist/false-positive validations override them. AbuseIPDB covers a 90-day window and is IP-only. IPinfo's keyless tier is rate-limited and coordinates approximate city-level geolocation.
- **WHOIS is messy.** Port-43 formats differ by registry/registrar; ThreatLens normalises common fields (ARIN, RIPE, APNIC, common registrar formats) and falls back to RDAP, but some registrations publish little or no public data. IDN domains are looked up in their ASCII/punycode form. Some registries rate-limit or block port 43; RDAP fallback may also fail, in which case the source shows `ERROR` or `NO RECORD`.
- **IDN input** is converted to punycode before display as the normalised target; the original input is preserved in `target.input` and shown in the report when it differs.
- **Single indicator per scan**, local-only cache/history, no proxy configuration, no bulk scanning, and no configurable scoring weights in this version.
- **Platform:** developed on macOS with pure-Python dependencies; WHOIS uses an outbound TCP connection to port 43, so networks that block port 43 will rely on the RDAP fallback.

---

## License

MIT — see [LICENSE](LICENSE).
