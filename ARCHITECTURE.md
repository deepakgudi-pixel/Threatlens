# Architecture

ThreatLens is a small, layered Python application. The goal of the layout is
that each layer only depends on the layer beneath it, so parsing, scoring, and
provider behaviour can be tested without a terminal, a database, or a network.

```text
                    ┌────────────────────────────────────────────┐
                    │  Presentation    cli/  ·  ui/              │
                    │  argparse, commands, REPL, Rich renderers  │
                    └──────────────────────┬─────────────────────┘
                                           │ calls
                    ┌──────────────────────▼─────────────────────┐
                    │  Services        services/                 │
                    │  EnrichmentEngine · Cache · HistoryStore   │
                    │  config.py (settings + path resolution)    │
                    └───────────┬──────────────────┬─────────────┘
                                │ uses             │ uses
              ┌─────────────────▼──────┐   ┌───────▼─────────────────┐
              │  Providers  providers/ │   │  Core   core/           │
              │  HTTP adapters + WHOIS │──▶│  pure domain + scoring  │
              └────────────────────────┘   └─────────────────────────┘
```

## Layers and dependency rules

| Layer | Package(s) | Responsibility | May import |
| --- | --- | --- | --- |
| Core | `threatlens.core` | `Target`, `SourceResult`, `Consensus`, `Report`, indicator normalisation, consensus scoring, numeric/text/time helpers | stdlib only |
| Config | `threatlens.config` | Environment/file precedence, settings, default paths | core |
| Providers | `threatlens.providers` | One module per external source; translate payloads into `SourceResult` or `ProviderError` | core, config, stdlib, `httpx` |
| Services | `threatlens.services` | Concurrent orchestration, TTL cache, stale fallback, JSONL history | core, providers, config |
| Presentation | `threatlens.cli`, `threatlens.ui` | Argument parsing, one-shot commands, interactive loop, Rich screens | everything below |
| Entry points | `threatlens/__init__.py`, `__main__.py` | Minimal public library surface and `python -m threatlens` | core, cli |

Rules enforced by review and tooling:

- `core` has no I/O, HTTP, persistence, or Rich imports.
- Providers never read environment variables directly; they receive `Settings`.
- Providers do not persist anything; the engine decides what is cached.
- Only `services.engine` computes a `Report` from provider results.
- `ui` functions take plain data and render it; they do not fetch or score.
- The JSON report schema is produced by `Report.to_dict()` in `core.models` and
  is independent of the Rich presentation.

## Package layout

```text
src/threatlens/
├── __init__.py            # public library exports + __version__
├── __main__.py            # python -m threatlens
├── config.py              # Settings, .env precedence, paths, config --init
├── core/
│   ├── models.py          # Target, SourceResult, Consensus, Report, statuses
│   ├── targeting.py       # refang + URL/host/IP extraction and validation
│   ├── consensus.py       # weights, normalisation, verdict, confidence
│   ├── numbers.py         # safe_int / safe_float / clamp
│   ├── text.py            # squash / truncate / dedupe / clean_facts
│   └── time.py            # UTC helpers, date formatting, cache ages
├── providers/
│   ├── base.py            # BaseProvider, request_json, HTTP error mapping
│   ├── virustotal.py      # VirusTotal API v3 (IP + domain)
│   ├── abuseipdb.py       # AbuseIPDB API v2 (IP)
│   ├── otx.py             # AlienVault OTX (IP + domain)
│   ├── greynoise.py       # GreyNoise Community (IP)
│   ├── ipinfo.py          # IPinfo context (IP)
│   └── whois/
│       ├── port43.py      # TCP/43 client and referral-host validation
│       ├── parsers.py     # WHOIS field extraction and normalisation
│       ├── rdap.py        # RDAP fallback via rdap.org + RDAP parsing
│       └── provider.py    # WHOIS chain with RDAP fallback
├── services/
│   ├── engine.py          # EnrichmentEngine: concurrency, cache, stale fallback
│   ├── cache.py           # SQLite response cache
│   └── history.py         # JSONL history store
├── cli/
│   ├── __init__.py        # main() dispatch and entry point
│   ├── parser.py          # parser construction and argv normalisation
│   ├── commands.py        # one-shot subcommands
│   └── interactive.py     # REPL loop
└── ui/
    ├── theme.py           # palette, styles, status labels
    ├── formatting.py      # pure formatting helpers
    ├── progress.py        # live progress panel + execute_scan
    ├── report.py          # investigation report rendering
    └── screens.py         # banner, home, help, sources, config, history
```

## Request flow

1. `cli.main()` normalises `argv`. A bare IOC is routed to the implicit `scan`
   command; an empty TTY invocation starts the interactive console.
2. `core.targeting.parse_target()` refangs the input and extracts either an IP
   address (v4/v6) or a validated hostname (IDNA/punycode for IDNs).
3. `cli.commands.cmd_scan()` builds `Settings`, creates an `EnrichmentEngine`,
   and calls `ui.execute_scan()`.
4. `EnrichmentEngine.enrich()` builds all providers, then runs them
   concurrently with a shared `httpx.AsyncClient`. Each provider follows the
   same contract:
   - read-only cache hits are returned immediately unless `refresh=True`;
   - `ok` and `not_found` results are cached;
   - `error`, `rate_limited`, and `auth_error` may fall back to a stale cached
     success (marked `stale=True`);
   - unexpected exceptions are isolated into an `error` result so one broken
     source cannot abort the scan.
5. `core.consensus.compute_consensus()` re-normalises threat-feed weights over
   the feeds that returned a valid vote, computes the 0-100 score, coverage,
   confidence, and a per-source breakdown. Context feeds never vote.
6. The engine returns a `Report`. The CLI renders it with Rich or serialises it
   with `Report.to_dict()`, then appends a summary record to `HistoryStore`.

## Design decisions worth knowing

- **Missing data is not clean data.** A feed that is not configured, not
  applicable, or failed contributes no vote and reduces coverage. This is why a
  keyless scan can produce `Minimal risk` with `Low` confidence.
- **Weights are public constants.** `WEIGHTS` and `VERDICTS` live in
  `core.consensus` and are shown in the UI breakdown; they are deliberately not
  configurable in v0.1.0.
- **Cache entries store `SourceResult` JSON**, not raw provider payloads, so a
  change to a parser only affects new fetches. Stale entries store the original
  `fetched_at` so the UI can show their age.
- **WHOIS is split by protocol step.** Port-43 I/O (`port43`), text parsing
  (`parsers`), and RDAP (`rdap`) are independently testable; the provider tries
  native WHOIS first and falls back to RDAP.
- **Untrusted strings are escaped at the rendering boundary.** Provider text is
  passed through `rich.markup.escape` before entering Rich markup.
- **Output contracts are stable.** `--json` emits only JSON on stdout; errors
  go to stderr. Exit codes are `0` success, `1` runtime/config failure, `2`
  usage error, `130` interrupted scan.

## Adding a provider

1. Create `src/threatlens/providers/<name>.py` subclassing `BaseProvider`.
2. Declare `key`, `name`, `category`, `weight` (0 for context sources),
   `ttl_seconds`, `order`, `scope`, `access`, `env_var`, and implement `fetch`.
3. Raise `ProviderError(status, message)` for expected failures; use
   `request_json` for authenticated JSON endpoints so 401/403/429 map
   consistently.
4. Add the provider to `build_providers()` in `providers/__init__.py`.
5. If it votes, add its base weight to `WEIGHTS` in `core/consensus.py` and
   cover its payload parsing, error mapping, and scoring in
   `tests/providers/test_providers.py`.
6. Update `Settings` if it needs a new key, and add the variable to
   `.env.example`, `ui/screens.py`, and the README.
