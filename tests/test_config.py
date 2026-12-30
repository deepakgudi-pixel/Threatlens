"""Configuration loading, .env parsing, and path resolution tests."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from threatlens.config import (
    DEFAULT_TIMEOUT,
    ENV_TEMPLATE,
    Settings,
    cache_dir_path,
    config_env_path,
    data_dir_path,
    init_config_file,
    parse_env_file,
)


def test_parse_env_file_handles_quotes_comments_and_exports(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        "# a comment\n"
        "\n"
        "VIRUSTOTAL_API_KEY=abc123\n"
        "export ABUSEIPDB_API_KEY = 'single quoted'\n"
        'IPINFO_TOKEN="doubled \\"quote\\" and \\\\ slash"\n'
        "OTX_API_KEY=plain value # trailing comment\n"
        'GREYNOISE_API_KEY="#not-a-comment # still value"\n'
        "KEY_WITH_HASH=abc#def\n"
        "THREATLENS_TIMEOUT=15 # seconds\n"
        "EMPTY=\n"
        "WHITESPACE=   padded value   \n"
        "not a valid line\n"
        "9BAD=x\n"
        "BAD-KEY=y\n"
        "NO_EQUALS\n",
        encoding="utf-8",
    )
    values = parse_env_file(path)
    assert values == {
        "VIRUSTOTAL_API_KEY": "abc123",
        "ABUSEIPDB_API_KEY": "single quoted",
        "IPINFO_TOKEN": 'doubled "quote" and \\ slash',
        "OTX_API_KEY": "plain value",
        "GREYNOISE_API_KEY": "#not-a-comment # still value",
        "KEY_WITH_HASH": "abc#def",
        "THREATLENS_TIMEOUT": "15",
        "EMPTY": "",
        "WHITESPACE": "padded value",
    }


def test_parse_env_file_handles_escaped_newline_and_duplicate_keys(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        'A="line1\\nline2"\n'
        'ESCAPED="\\\\n"\n'
        'QUOTE="\\\\\\"q"\n'
        'SLASHES="\\\\\\\\"\n'
        "B=first\n"
        "B=second\n",
        encoding="utf-8",
    )
    values = parse_env_file(path)
    assert values["A"] == "line1\nline2"
    assert values["ESCAPED"] == "\\n"
    assert values["QUOTE"] == '\\"q'
    assert values["SLASHES"] == "\\\\"
    assert values["B"] == "second"  # last assignment in the same file wins


def test_parse_env_file_returns_empty_for_missing_or_unreadable(tmp_path):
    assert parse_env_file(tmp_path / "missing.env") == {}
    assert parse_env_file(tmp_path) == {}  # a directory is not a file
    bad = tmp_path / "bad.env"
    bad.write_bytes(b"\xff\xfe\x00VIRUSTOTAL_API_KEY=x\n")
    assert parse_env_file(bad) == {}


def test_xdg_paths_and_overrides(tmp_path):
    xdg = {
        "XDG_CONFIG_HOME": str(tmp_path / "xdg-config"),
        "XDG_CACHE_HOME": str(tmp_path / "xdg-cache"),
        "XDG_DATA_HOME": str(tmp_path / "xdg-data"),
    }
    assert config_env_path(xdg) == tmp_path / "xdg-config" / "threatlens" / ".env"
    assert cache_dir_path(xdg) == tmp_path / "xdg-cache" / "threatlens"
    assert data_dir_path(xdg) == tmp_path / "xdg-data" / "threatlens"

    overrides = {
        **xdg,
        "THREATLENS_CONFIG_DIR": str(tmp_path / "cfg"),
        "THREATLENS_CACHE_DIR": str(tmp_path / "cache"),
        "THREATLENS_DATA_DIR": str(tmp_path / "data"),
    }
    assert config_env_path(overrides) == tmp_path / "cfg" / ".env"
    assert cache_dir_path(overrides) == tmp_path / "cache"
    assert data_dir_path(overrides) == tmp_path / "data"

    # Without XDG variables the conventional dot-directories are used.
    assert config_env_path({}) == Path.home() / ".config" / "threatlens" / ".env"
    assert cache_dir_path({}) == Path.home() / ".cache" / "threatlens"
    assert data_dir_path({}) == Path.home() / ".local" / "share" / "threatlens"

    assert (
        cache_dir_path({"THREATLENS_CACHE_DIR": "~/custom-cache"}) == Path.home() / "custom-cache"
    )


def test_defaults_when_nothing_is_configured(isolated_env):
    settings = Settings.from_env()
    assert settings.virustotal_api_key is None
    assert settings.abuseipdb_api_key is None
    assert settings.ipinfo_token is None
    assert settings.otx_api_key is None
    assert settings.greynoise_api_key is None
    assert settings.timeout == DEFAULT_TIMEOUT == 20.0
    assert settings.cache_enabled is True
    assert settings.cache_path == isolated_env / "cache" / "cache.sqlite3"
    assert settings.history_path == isolated_env / "data" / "history.jsonl"
    assert settings.config_env_path == isolated_env / "config" / ".env"
    assert settings.loaded_env_files == []
    assert settings.env_origins == {}
    assert not settings.configured("VIRUSTOTAL_API_KEY")
    assert not settings.configured("NOT_A_REAL_VARIABLE")


def test_precedence_process_env_over_explicit_over_cwd_over_global(isolated_env, monkeypatch):
    tmp = isolated_env
    global_file = tmp / "config" / ".env"
    global_file.parent.mkdir(parents=True, exist_ok=True)
    global_file.write_text(
        "VIRUSTOTAL_API_KEY=global-vt\n"
        "ABUSEIPDB_API_KEY=global-abuse\n"
        "IPINFO_TOKEN=global-ipinfo\n"
        "OTX_API_KEY=global-otx\n"
        "THREATLENS_TIMEOUT=25\n"
    )
    cwd_file = tmp / ".env"
    cwd_file.write_text("VIRUSTOTAL_API_KEY=cwd-vt\nABUSEIPDB_API_KEY=cwd-abuse\nOTX_API_KEY=\n")
    explicit = tmp / "explicit.env"
    explicit.write_text("VIRUSTOTAL_API_KEY=explicit-vt\nGREYNOISE_API_KEY=explicit-gn\n")
    monkeypatch.setenv("THREATLENS_ENV_FILE", str(explicit))
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "env-abuse")

    settings = Settings.from_env()
    assert settings.virustotal_api_key == "explicit-vt"
    assert settings.abuseipdb_api_key == "env-abuse"
    assert settings.ipinfo_token == "global-ipinfo"
    assert settings.otx_api_key is None  # empty value in the earlier file wins
    assert settings.greynoise_api_key == "explicit-gn"
    assert settings.timeout == 25.0
    assert settings.cache_enabled is True

    assert [path.resolve() for path in settings.loaded_env_files] == [
        path.resolve() for path in (explicit, cwd_file, global_file)
    ]
    assert settings.env_origins["VIRUSTOTAL_API_KEY"] == str(explicit)
    assert settings.env_origins["ABUSEIPDB_API_KEY"] == "environment"
    assert settings.env_origins["IPINFO_TOKEN"] == str(global_file)
    assert settings.env_origins["OTX_API_KEY"] == str(cwd_file)
    assert settings.env_origins["GREYNOISE_API_KEY"] == str(explicit)

    # An explicitly empty process variable masks file values too.
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "   ")
    masked = Settings.from_env()
    assert masked.virustotal_api_key is None
    assert masked.env_origins["VIRUSTOTAL_API_KEY"] == "environment"
    assert not masked.configured("VIRUSTOTAL_API_KEY")


def test_missing_explicit_env_file_falls_back(isolated_env, monkeypatch):
    global_file = isolated_env / "config" / ".env"
    global_file.parent.mkdir(parents=True, exist_ok=True)
    global_file.write_text("VIRUSTOTAL_API_KEY=global-vt\n")
    monkeypatch.setenv("THREATLENS_ENV_FILE", str(isolated_env / "does-not-exist.env"))

    settings = Settings.from_env()
    assert settings.virustotal_api_key == "global-vt"
    assert [path.resolve() for path in settings.loaded_env_files] == [global_file.resolve()]


def test_explicit_env_file_wins_without_cwd_env(isolated_env, monkeypatch):
    explicit = isolated_env / "custom.env"
    explicit.write_text('IPINFO_TOKEN="token-with-\\"quote\\""\n')
    monkeypatch.setenv("THREATLENS_ENV_FILE", str(explicit))
    settings = Settings.from_env()
    assert settings.ipinfo_token == 'token-with-"quote"'
    assert settings.configured("IPINFO_TOKEN")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("12", 12.0),
        ("1", 1.0),
        ("120", 120.0),
        ("0", DEFAULT_TIMEOUT),
        ("-5", DEFAULT_TIMEOUT),
        ("121", DEFAULT_TIMEOUT),
        ("abc", DEFAULT_TIMEOUT),
        ("", DEFAULT_TIMEOUT),
        ("nan", DEFAULT_TIMEOUT),
        ("inf", DEFAULT_TIMEOUT),
    ],
)
def test_timeout_resolution_from_environment(isolated_env, monkeypatch, raw, expected):
    monkeypatch.setenv("THREATLENS_TIMEOUT", raw)
    assert Settings.from_env().timeout == expected


def test_timeout_explicit_argument_overrides_environment(isolated_env, monkeypatch):
    monkeypatch.setenv("THREATLENS_TIMEOUT", "30")
    assert Settings.from_env().timeout == 30.0
    assert Settings.from_env(timeout=7.5).timeout == 7.5


def test_cache_enabled_flag_can_be_disabled(isolated_env):
    settings = Settings.from_env(cache_enabled=False)
    assert settings.cache_enabled is False


def test_init_config_file_creates_private_template_once(tmp_path):
    path = tmp_path / "nested" / "config" / ".env"
    target, created = init_config_file(path)
    assert target == path
    assert created is True
    assert path.read_text(encoding="utf-8") == ENV_TEMPLATE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "VIRUSTOTAL_API_KEY=" in ENV_TEMPLATE
    assert "ABUSEIPDB_API_KEY=" in ENV_TEMPLATE
    assert "IPINFO_TOKEN=" in ENV_TEMPLATE

    path.write_text("VIRUSTOTAL_API_KEY=keep-me\n", encoding="utf-8")
    target, created = init_config_file(path)
    assert target == path
    assert created is False
    assert path.read_text(encoding="utf-8") == "VIRUSTOTAL_API_KEY=keep-me\n"
