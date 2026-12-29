# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

### Added

- One-shot and interactive terminal IOC investigation for IP addresses and
  domains, including URL extraction, refanging, IDN/punycode normalisation, and
  IPv4/IPv6 validation.
- Concurrent enrichment through six sources:
  - VirusTotal API v3 (IP + domain, threat vote, weight 0.40)
  - AbuseIPDB API v2 (IP, threat vote, weight 0.30)
  - AlienVault OTX (IP + domain, threat vote, weight 0.15, keyless, whitelist
    and false-positive overrides)
  - GreyNoise Community (IP, threat vote, weight 0.15, keyless)
  - IPinfo (IP, context-only, keyless or optional token)
  - WHOIS over port 43 with an RDAP fallback via rdap.org (IP + domain,
    context-only, keyless)
- Transparent weighted consensus score (0–100), verdict levels, coverage-based
  confidence, per-source breakdown, and "missing is not clean" semantics.
- SQLite response cache with per-source TTLs, stale fallback on provider
  failures, `--refresh`, and `--no-cache`.
- JSONL investigation history and `history` / `clear-cache` subcommands.
- Configurable timeout (`--timeout` / `THREATLENS_TIMEOUT`), structured
  `--json` report output, and explicit exit codes.
- Layered `src/` package layout (`core`, `providers`, `services`, `cli`, `ui`).
- Offline test suite (330 tests, 90%+ branch coverage), `ruff`, strict `mypy`,
  pre-commit hooks, and GitHub Actions CI across Python 3.10–3.13.

