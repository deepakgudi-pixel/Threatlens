# ThreatLens

[![CI](https://github.com/deepakgudi-pixel/Threatlens/actions/workflows/ci.yml/badge.svg)](https://github.com/deepakgudi-pixel/Threatlens/actions/workflows/ci.yml)
![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%E2%80%933.13-3776ab?style=flat)
![License: MIT](https://img.shields.io/badge/license-MIT-4ade80?style=flat)

**Terminal IOC enrichment with a transparent, community-weighted verdict for IP addresses and domains.**

Give ThreatLens an IP, domain, URL, or defanged indicator and it queries six public threat-intelligence and registration sources concurrently, combining threat feeds into a single `0–100` consensus score with coverage-based confidence. Registration and geolocation lookups (IPinfo, WHOIS/RDAP) are shown strictly as context and never affect the score.

<p align="center">
  <img src="docs/preview.svg" alt="ThreatLens terminal report for 203.0.113.99" width="900">
  <br>
  <sub><em>Sample report rendered from illustrative RFC 5737 data (<code>203.0.113.99</code>).</em></sub>
</p>

> **Use as a triage aid.** Reputation data can be stale, incomplete, or wrong. Corroborate before blocking, reporting, or making accusations.

---

## Highlights

- **Concurrent enrichment** — queries all applicable sources in parallel over a pooled `httpx.AsyncClient` with isolated failure handling and a live Rich progress panel on TTYs.
- **Honest scoring semantics** — *missing data is never treated as clean*. Unconfigured, unobserved, or failed feeds cast no vote and reduce confidence instead.
- **Defang-aware input parsing** — accepts IPv4/IPv6 (including bracketed), domains and IDNs (converted to punycode), URLs, `host:port`, and defanged forms such as `hxxps://evil[.]example[.]com/login`.
- **Resilient local caching** — SQLite cache with per-source TTLs, stale-on-error fallback, and compact JSONL investigation history.
- **Minimal, disciplined stack** — only two runtime dependencies (`httpx`, `rich`), layered `src/` architecture, 330 offline tests (≥90% branch coverage), `ruff`, strict `mypy`, and CI on Python 3.10–3.13.

---

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/deepakgudi-pixel/Threatlens.git
cd Threatlens
uv sync --extra dev

uv run threatlens config --init      # creates ~/.config/threatlens/.env (mode 600)
# Add VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY to ~/.config/threatlens/.env

uv run threatlens 8.8.8.8            # one-shot scan
uv run threatlens                    # interactive console (TTY)
```

With plain `pip`:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
threatlens --version
```

ThreatLens runs out of the box using keyless sources (AlienVault OTX, GreyNoise Community, IPinfo, WHOIS/RDAP). Adding free [VirusTotal](https://www.virustotal.com/gui/my-apikey) and [AbuseIPDB](https://www.abuseipdb.com/account/api) keys unlocks full coverage and confidence.

---

## Data sources

| Source | Role | Scope | Weight | Credentials | TTL | Signal (`0–100`) |
| --- | --- | --- | ---: | --- | ---: | --- |
| **VirusTotal** | Threat vote | IP + domain | 40% | `VIRUSTOTAL_API_KEY` (required) | 15m | `min(100, (malicious + 0.5 × suspicious) / 8 × 100)` |
| **AbuseIPDB** | Threat vote | IP only | 30% | `ABUSEIPDB_API_KEY` (required) | 6h | `abuseConfidenceScore` (90-day window) |
| **AlienVault OTX** | Threat vote | IP + domain | 15% | Optional `OTX_API_KEY` | 1h | `100 × (1 − e^(−pulses / 6))`; whitelist/FP overrides to `0` |
| **GreyNoise** | Threat vote | IP only | 15% | Optional `GREYNOISE_API_KEY` | 1h | `100` malicious, `0` benign; 404/unclassified casts no vote |
| **IPinfo** | Context | IP only | — | Optional `IPINFO_TOKEN` | 24h | Never scored (ASN, org, geo, bogon) |
| **WHOIS / RDAP** | Context | IP + domain | — | Keyless (TCP/43 + RDAP) | 24h | Never scored (IANA → registry → registrar, `rdap.org` fallback) |

---

## How consensus works

Threat-feed weights are re-normalised over feeds that return a valid `ok` vote. IP-only feeds are excluded from the denominator on domain scans.

```text
score    = round( Σ (weight_i × signal_i) / Σ weight_i )   # voting feeds only
coverage = Σ weight (voting) / Σ weight (applicable)       # clamped to 0.0–1.0
```

| Score | Verdict | Level | | Coverage | Confidence |
| --- | --- | --- | --- | --- | --- |
| `70–100` | High risk | `high` | | `≥ 80%` | `High` |
| `35–69` | Elevated risk | `elevated` | | `50–79%` | `Medium` |
| `12–34` | Low risk | `low` | | `< 50%` | `Low` |
| `0–11` | Minimal risk | `minimal` | | no votes | `None` |
| no votes | Insufficient data | `unknown` | | | |

- **Missing ≠ clean:** unconfigured, `not_found`, `rate_limited`, `auth_error`, and `error` sources cast no vote and reduce coverage. Without VirusTotal and AbuseIPDB keys, coverage caps at **30%** (IP) and **27%** (domain), keeping confidence **Low**.
- **Stale fallback:** when a live request fails (`error`, `rate_limited`, `auth_error`), any cached prior result is served with `cached: true`, `stale: true`, and an explanatory note. Errors are never cached.

---

## Usage

```bash
threatlens 8.8.8.8                                 # one-shot scan (`scan` is default)
threatlens 'hxxps://evil[.]example[.]com/login'    # auto-refangs & extracts host
threatlens 2606:4700:4700::1111                    # IPv6 supported
threatlens example.com --json                      # machine-readable report on stdout
threatlens example.com --refresh                   # bypass fresh cache entries
threatlens example.com --no-cache                  # disable cache reads & writes
threatlens example.com --timeout 30                # per-request timeout (1–120s, default 20)

threatlens                                         # interactive console (help, sources, config, history [n], clear, quit)
threatlens sources                                 # list feeds, weights, TTLs, and key status
threatlens config [--init]                         # inspect key presence/origins (never values) or create .env
threatlens history [--limit N] [--json]            # recent investigations (default 15, max 500)
threatlens clear-cache                             # purge the SQLite cache
```

- **Exit codes:** `0` success · `1` runtime/config failure · `2` invalid input or usage · `130` interrupted (`Ctrl-C`).
- **Accepted inputs:** IPv4, IPv6, domains/IDNs, http(s) URLs, `host:port`, and common defanged forms. Wildcards, bare single labels, and non-http(s) URL schemes are rejected.

<details>
<summary><strong>JSON output schema</strong> (<code>--json</code>, <code>schema_version: 1</code>)</summary>

Stdout emits only valid UTF-8 JSON; diagnostics go to stderr.

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-29T18:30:00Z",
  "elapsed_ms": 740,
  "cache_enabled": true,
  "target": { "input": "203.0.113.99", "value": "203.0.113.99", "type": "ip", "ip_version": 4 },
  "consensus": {
    "score": 89,
    "verdict": "High risk",
    "level": "high",
    "confidence": "High",
    "coverage": 1.0,
    "votes": 4,
    "applicable_sources": 4,
    "explanation": "Strong malicious consensus: weighted score 89/100 from 4 of 4 applicable threat feeds (100% weight coverage).",
    "breakdown": [
      { "source": "virustotal", "name": "VirusTotal", "status": "ok", "weight": 0.4, "signal": 87.5, "contribution": 35.0, "available": true }
    ]
  },
  "sources": [
    {
      "source": "virustotal",
      "name": "VirusTotal",
      "category": "threat",
      "status": "ok",
      "weight": 0.4,
      "score": 87.5,
      "summary": "8/94 engines flagged it — 6 malicious, 2 suspicious.",
      "facts": [{ "label": "Engine verdicts", "value": "6 malicious · 2 suspicious · 70 harmless · 16 undetected" }],
      "note": "",
      "link": "https://www.virustotal.com/gui/ip-address/203.0.113.99",
      "cached": false,
      "stale": false,
      "cache_age_seconds": null,
      "fetched_at": "2026-12-29T18:30:00Z",
      "duration_ms": 420
    }
  ]
}
```

</details>

---

## Configuration

Settings load in order (first value wins): **process environment → `THREATLENS_ENV_FILE` → `./.env` → `~/.config/threatlens/.env`**. Secret values are never printed, cached, or logged to history.

| Item | Default path | Override |
| --- | --- | --- |
| `.env` file | `~/.config/threatlens/.env` | `THREATLENS_CONFIG_DIR` / `XDG_CONFIG_HOME` |
| SQLite cache | `~/.cache/threatlens/cache.sqlite3` | `THREATLENS_CACHE_DIR` / `XDG_CACHE_HOME` |
| History JSONL | `~/.local/share/threatlens/history.jsonl` | `THREATLENS_DATA_DIR` / `XDG_DATA_HOME` |

Set `THREATLENS_TIMEOUT` (`1–120`, default `20`) to change the default HTTP timeout.

---

## Architecture & development

```text
cli/ · ui/  ──▶  services/ (engine, cache, history)  ──▶  providers/ (HTTP + WHOIS/RDAP)  ──▶  core/ (pure stdlib)
```

Deep-dive docs: [ARCHITECTURE.md](ARCHITECTURE.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)

```bash
make test       # 330 offline tests (pytest)
make lint       # ruff check + format check
make typecheck  # strict mypy across src/
make check      # lint + typecheck + branch coverage (≥90% floor) — matches CI
make build      # build sdist and wheel via uv
```

All tests run offline: HTTP providers use `httpx.MockTransport`, WHOIS port-43 lookups are stubbed, and CLI tests run under an isolated temp environment. Keyless endpoints (OTX, GreyNoise, IPinfo, WHOIS/RDAP) were also verified live; VirusTotal and AbuseIPDB are covered against mocked payloads matching their documented API schemas.

---

## Limitations

- **Heuristic scoring:** weights are transparent editorial choices, not statistical ground truth.
- **Single indicator per run:** no bulk/stdin batching, proxy flags, or configurable weights in `0.1.0`.
- **URLs collapse to hosts:** URL reputation is not queried separately; only the extracted hostname/IP is enriched.
- **Provider variance:** GreyNoise Community returns 404 for unobserved IPs, OTX pulse counts can be noisy, and some registries throttle or block TCP/43 (falling back to RDAP).

---

## License

MIT — see [LICENSE](LICENSE).
