# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
**private vulnerability reporting** (Security → Report a vulnerability) on the
repository. Include:

- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- affected version and Python/platform details.

You can expect an acknowledgement within a few days and a coordinated fix and
advisory where appropriate.

## Handling of secrets

- API keys are read from the process environment or from `.env` files
  (`THREATLENS_ENV_FILE`, `./.env`, or `~/.config/threatlens/.env`).
- `threatlens config --init` creates the config file with mode `600`.
- Key values are never printed by the CLI, written to cache entries, written to
  history, or included in JSON reports. `threatlens config` and `threatlens
  sources` show only presence, source, and whether the variable is set.
- Keys are sent only to their respective provider over HTTPS. ThreatLens does
  not use a proxy by default; if you set one in your environment, it applies to
  provider requests as usual.

## Handling of untrusted data

ThreatLens treats everything returned by providers and everything typed by the
user as untrusted text:

- Provider messages are length-limited and stripped of control characters
  before storage/display.
- All dynamic values rendered through Rich markup are escaped, so a malicious
  provider payload cannot inject terminal styling or markup.
- The WHOIS client validates referral hostnames and only connects to public
  DNS names on port 43; responses are capped at 256 KiB.
- JSON reports are written to stdout only; diagnostics go to stderr.

## Scope

In scope: code execution, secret disclosure, cache/history leakage across
scans, terminal escape injection, SSRF through WHOIS/RDAP, and denial of
service caused by a malicious provider response.

Out of scope: the accuracy of third-party reputation data, missing API keys,
rate limits imposed by providers, and vulnerabilities in dependencies that are
already publicly disclosed and fixed in a supported release.
