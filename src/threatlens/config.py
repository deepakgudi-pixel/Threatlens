"""Configuration loading: environment variables and .env files, never printed."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

APP_NAME = "threatlens"
DEFAULT_TIMEOUT = 20.0

ENV_TEMPLATE = """# ThreatLens configuration
# Process environment variables take precedence over this file.
# Never commit your real .env file.

# VirusTotal API v3 — https://www.virustotal.com/gui/my-apikey
VIRUSTOTAL_API_KEY=

# AbuseIPDB API v2 — https://www.abuseipdb.com/account/api
ABUSEIPDB_API_KEY=

# IPinfo token (optional) — https://ipinfo.io/account/token
IPINFO_TOKEN=

# AlienVault OTX (optional) — https://otx.alienvault.com/api
OTX_API_KEY=

# GreyNoise (optional) — https://viz.greynoise.io/account
GREYNOISE_API_KEY=

# Per-provider HTTP timeout in seconds (optional).
# THREATLENS_TIMEOUT=20
"""

_KEY_LINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOUBLE_QUOTE_ESCAPES = {"\\n": "\n", '\\"': '"', "\\\\": "\\"}
_DOUBLE_QUOTE_ESCAPE_RE = re.compile(r'\\([n"\\])')


def _xdg_dir(env: Mapping[str, str], variable: str, fallback: str) -> Path:
    raw = env.get(variable, "").strip()
    base = Path(raw).expanduser() if raw else Path(fallback).expanduser()
    return base / APP_NAME


def config_env_path(env: Mapping[str, str] | None = None) -> Path:
    environment = os.environ if env is None else env
    override = environment.get("THREATLENS_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser() / ".env"
    return _xdg_dir(environment, "XDG_CONFIG_HOME", "~/.config") / ".env"


def cache_dir_path(env: Mapping[str, str] | None = None) -> Path:
    environment = os.environ if env is None else env
    override = environment.get("THREATLENS_CACHE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return _xdg_dir(environment, "XDG_CACHE_HOME", "~/.cache")


def data_dir_path(env: Mapping[str, str] | None = None) -> Path:
    environment = os.environ if env is None else env
    override = environment.get("THREATLENS_DATA_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return _xdg_dir(environment, "XDG_DATA_HOME", "~/.local/share")


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file without executing anything."""
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return values
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not _KEY_LINE.match(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            quote = value[0]
            value = value[1:-1]
            if quote == '"':
                value = _DOUBLE_QUOTE_ESCAPE_RE.sub(
                    lambda match: _DOUBLE_QUOTE_ESCAPES[match.group(0)],
                    value,
                )
        else:
            # Strip unquoted inline comments introduced by whitespace + '#'.
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        values[key] = value
    return values


def init_config_file(path: Path | None = None) -> tuple[Path, bool]:
    """Create a commented .env template if absent. Returns (path, created)."""
    target = path or config_env_path()
    if target.exists():
        return target, False
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(ENV_TEMPLATE, encoding="utf-8")
    try:
        target.chmod(0o600)
    except OSError:
        pass
    return target, True


@dataclass
class Settings:
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    ipinfo_token: str | None = None
    otx_api_key: str | None = None
    greynoise_api_key: str | None = None
    timeout: float = DEFAULT_TIMEOUT
    cache_enabled: bool = True
    cache_path: Path = field(default_factory=lambda: cache_dir_path() / "cache.sqlite3")
    history_path: Path = field(default_factory=lambda: data_dir_path() / "history.jsonl")
    config_env_path: Path = field(default_factory=lambda: config_env_path())
    loaded_env_files: list[Path] = field(default_factory=list)
    env_origins: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        cache_enabled: bool = True,
    ) -> Settings:
        process_env = dict(os.environ if env is None else env)
        explicit = process_env.get("THREATLENS_ENV_FILE", "").strip()
        cwd_file = Path.cwd() / ".env"
        global_file = config_env_path(process_env)

        candidates: list[Path] = []
        if explicit:
            candidates.append(Path(explicit).expanduser())
        candidates.extend([cwd_file, global_file])

        file_values: dict[str, str] = {}
        origins: dict[str, str] = {}
        loaded: list[Path] = []
        seen: set[Path] = set()
        # Earlier files win: explicit env file, then ./.env, then global.
        for path in candidates:
            try:
                resolved = path.resolve()
            except OSError:
                resolved = path
            if resolved in seen:
                continue
            seen.add(resolved)
            if not path.is_file():
                continue
            loaded.append(path)
            parsed = parse_env_file(path)
            for key, value in parsed.items():
                if key not in file_values:
                    file_values[key] = value
                    origins[key] = str(path)

        merged = dict(file_values)
        for key, value in process_env.items():
            if key in {
                "VIRUSTOTAL_API_KEY",
                "ABUSEIPDB_API_KEY",
                "IPINFO_TOKEN",
                "OTX_API_KEY",
                "GREYNOISE_API_KEY",
                "THREATLENS_TIMEOUT",
            }:
                merged[key] = value
                origins[key] = "environment"

        effective_timeout = timeout
        if effective_timeout is None:
            raw_timeout = merged.get("THREATLENS_TIMEOUT", "")
            try:
                parsed_timeout = float(raw_timeout) if raw_timeout else DEFAULT_TIMEOUT
            except ValueError:
                parsed_timeout = DEFAULT_TIMEOUT
            effective_timeout = (
                parsed_timeout if 1.0 <= parsed_timeout <= 120.0 else DEFAULT_TIMEOUT
            )

        def value_for(key: str) -> str | None:
            raw = str(merged.get(key, "")).strip()
            return raw or None

        return cls(
            virustotal_api_key=value_for("VIRUSTOTAL_API_KEY"),
            abuseipdb_api_key=value_for("ABUSEIPDB_API_KEY"),
            ipinfo_token=value_for("IPINFO_TOKEN"),
            otx_api_key=value_for("OTX_API_KEY"),
            greynoise_api_key=value_for("GREYNOISE_API_KEY"),
            timeout=float(effective_timeout if effective_timeout is not None else DEFAULT_TIMEOUT),
            cache_enabled=cache_enabled,
            cache_path=cache_dir_path(process_env) / "cache.sqlite3",
            history_path=data_dir_path(process_env) / "history.jsonl",
            config_env_path=global_file,
            loaded_env_files=loaded,
            env_origins=origins,
        )

    def configured(self, env_var: str) -> bool:
        mapping = {
            "VIRUSTOTAL_API_KEY": self.virustotal_api_key,
            "ABUSEIPDB_API_KEY": self.abuseipdb_api_key,
            "IPINFO_TOKEN": self.ipinfo_token,
            "OTX_API_KEY": self.otx_api_key,
            "GREYNOISE_API_KEY": self.greynoise_api_key,
        }
        return bool(mapping.get(env_var))
