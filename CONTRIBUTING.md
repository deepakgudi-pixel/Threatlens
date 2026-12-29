# Contributing to ThreatLens

Thanks for taking a look. ThreatLens is a small, focused tool; contributions
that keep it readable, well-tested, and honest about its data are welcome.

## Development setup

Requirements: Python 3.10+ and [uv](https://docs.astral.sh/uv/) (recommended),
or a plain virtual environment with pip.

```bash
git clone <your-fork-url> threatlens
cd threatlens
uv sync --extra dev          # creates .venv and installs runtime + dev tools
pre-commit install           # optional: run the hooks on every commit
```

With plain pip:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

## Everyday commands

| Task | Command |
| --- | --- |
| Run the test suite | `make test` or `pytest` |
| Tests with coverage gate | `make coverage` |
| Lint + format check | `make lint` |
| Auto-fix lint / format | `make format` |
| Static type check | `make typecheck` |
| Everything CI runs | `make check` |
| Build sdist + wheel | `make build` |
| Run the CLI from source | `uv run threatlens --version` |

The suite is fully offline. Never add tests that call real provider APIs;
use `httpx.MockTransport` (providers/engine) or inject a fake provider. All
tests run with an autouse `isolated_env` fixture that points config, cache, and
history at `tmp_path`, so nothing touches the real home directory.

## Quality gates

CI runs the same checks on Python 3.10 through 3.13:

- `ruff check .` and `ruff format --check .`
- `mypy` in strict mode over `src/`
- `pytest --cov --cov-report=term-missing` with a 90% branch-coverage floor
- `uv build` to verify the wheel and sdist build cleanly

## Making a change

1. Open an issue or start a short discussion for anything larger than a bug fix
   or docs tweak.
2. Keep changes scoped. Match the layer boundaries in
   [ARCHITECTURE.md](ARCHITECTURE.md): `core` stays pure, providers do not
   persist, and rendering lives in `ui`.
3. Add or update tests next to the code they cover (`tests/core`,
   `tests/providers`, `tests/services`, `tests/ui`, `tests/cli`).
4. Update docs when behaviour or output changes: `README.md`, `CHANGELOG.md`,
   and the relevant `--help` text live with the feature.
5. Run `make check` before opening the pull request.

## Adding a provider

See "Adding a provider" in [ARCHITECTURE.md](ARCHITECTURE.md). In short: add a
`BaseProvider` subclass, register it in `build_providers()`, add tests with
mocked HTTP payloads, and update the sources table, `.env.example`, and README.

Provider payloads are untrusted input. Parse defensively, keep the `status`
vocabulary (`ok`, `not_found`, `not_configured`, `not_applicable`,
`rate_limited`, `auth_error`, `error`), and never log or render secrets.

## Commit and PR style

- Small, focused commits with imperative subjects
  (`add GreyNoise 404 handling`, not `fixed stuff`).
- Describe what changed and why in the PR; include sample output for
  user-visible changes.
- Do not commit `.env`, API keys, or generated caches.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
