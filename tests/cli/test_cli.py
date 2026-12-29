"""CLI dispatch, subcommands, and interactive console tests."""

from __future__ import annotations

import io
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from rich.console import Console

from threatlens import __version__, cli
from threatlens.config import Settings
from threatlens.providers import build_providers
from threatlens.services.cache import Cache
from threatlens.services.history import HistoryStore


@pytest.fixture(autouse=True)
def wide_output(monkeypatch):
    """Keep CLI tables unwrapped regardless of the terminal used to run pytest."""
    monkeypatch.setenv("COLUMNS", "240")


# ---------------------------------------------------------------------------
# Test doubles and helpers
# ---------------------------------------------------------------------------


class FakeCache:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class FakeEngine:
    def __init__(
        self,
        settings: Settings,
        *,
        report=None,
        error: BaseException | None = None,
        on_call: Callable[[], None] | None = None,
    ) -> None:
        self.settings = settings
        self.providers = build_providers(settings)
        self.cache = FakeCache()
        self.report = report
        self.error = error
        self.on_call = on_call
        self.calls: list[SimpleNamespace] = []

    async def enrich(
        self,
        target,
        *,
        refresh: bool = False,
        use_cache: bool | None = None,
        on_progress=None,
    ):
        self.calls.append(
            SimpleNamespace(
                target=target,
                refresh=refresh,
                use_cache=use_cache,
                on_progress=on_progress,
            )
        )
        if self.on_call is not None:
            self.on_call()
        if self.error is not None:
            raise self.error
        if self.report is not None:
            return replace(self.report, target=target)
        raise AssertionError("FakeEngine has neither a report nor an error")


def patch_engine(
    monkeypatch,
    report=None,
    *,
    error: BaseException | None = None,
    on_call: Callable[[], None] | None = None,
) -> list[FakeEngine]:
    engines: list[FakeEngine] = []

    def factory(settings: Settings) -> FakeEngine:
        engine = FakeEngine(settings, report=report, error=error, on_call=on_call)
        engines.append(engine)
        return engine

    monkeypatch.setattr("threatlens.cli.commands.EnrichmentEngine", factory)
    monkeypatch.setattr("threatlens.cli.interactive.EnrichmentEngine", factory)
    return engines


class FakeTTY(io.StringIO):
    def isatty(self) -> bool:  # pragma: no cover - trivial
        return True


def set_stdin(monkeypatch, *, tty: bool) -> None:
    monkeypatch.setattr(sys, "stdin", FakeTTY() if tty else io.StringIO())


class ScriptedInput:
    """Callable replacement for ``Console.input``."""

    def __init__(self, responses: Sequence[Any]) -> None:
        self.responses = list(responses)
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if not self.responses:
            raise EOFError
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, type) and issubclass(item, BaseException):
            raise item()
        return item


def make_console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    console = Console(
        file=buffer,
        width=220,
        color_system=None,
        highlight=False,
        emoji=False,
        legacy_windows=False,
    )
    return console, buffer


def history_file(isolated_env) -> Path:
    return isolated_env / "data" / "history.jsonl"


# ---------------------------------------------------------------------------
# Parser and argv normalisation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ([], []),
        (["-h"], ["-h"]),
        (["--help"], ["--help"]),
        (["--version"], ["--version"]),
        (["help"], ["--help"]),
        (["help", "scan"], ["scan", "--help"]),
        (["help", "sources"], ["sources", "--help"]),
        (["help", "config"], ["config", "--help"]),
        (["help", "history"], ["history", "--help"]),
        (["help", "clear-cache"], ["clear-cache", "--help"]),
        (["help", "nonsense"], ["--help"]),
        (["help", "--json"], ["--help"]),
        (["scan"], ["scan"]),
        (["scan", "8.8.8.8"], ["scan", "8.8.8.8"]),
        (["sources"], ["sources"]),
        (["config"], ["config"]),
        (["config", "--init"], ["config", "--init"]),
        (["history", "--json"], ["history", "--json"]),
        (["clear-cache"], ["clear-cache"]),
        (["8.8.8.8"], ["scan", "8.8.8.8"]),
        (["example.com", "--json", "--refresh"], ["scan", "example.com", "--json", "--refresh"]),
        (["--json", "8.8.8.8"], ["scan", "--json", "8.8.8.8"]),
        (["--timeout", "5", "1.1.1.1"], ["scan", "--timeout", "5", "1.1.1.1"]),
    ],
)
def test_normalise_argv(argv, expected):
    assert cli._normalise_argv(argv) == expected


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"threatlens {__version__}"
    assert __version__ == "0.1.0"


def test_root_help_includes_examples_and_epilog(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "usage: threatlens" in output
    assert "examples:" in output
    assert "threatlens example.com --json" in output
    assert "--refresh" in output
    assert "THREATLENS" not in output
    assert "COMMAND" in output


@pytest.mark.parametrize("command", ["scan", "sources", "config", "history", "clear-cache"])
def test_help_command_maps_to_subcommand_help(capsys, command):
    with pytest.raises(SystemExit) as exc:
        cli.main(["help", command])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert f"usage: threatlens {command}" in output


def test_scan_help_documents_flags_and_default_timeout(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    for flag in ("--json", "--refresh", "--no-cache", "--timeout"):
        assert flag in output
    assert "default 20" in output


def test_invalid_option_exits_two(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["8.8.8.8", "--bogus"])
    assert exc.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_positional_word_after_scan_is_treated_as_ioc(capsys, monkeypatch):
    # A word that is not a subcommand and not a valid IOC fails validation (exit 2),
    # not argparse's invalid-choice error.
    engines = patch_engine(monkeypatch, error=AssertionError("should not run"))
    assert cli.main(["frobnicate"]) == 2
    assert engines == []
    assert "Invalid indicator" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Empty / no-IOC behaviour
# ---------------------------------------------------------------------------


def test_no_args_non_tty_prints_help(monkeypatch, capsys):
    set_stdin(monkeypatch, tty=False)
    engines = patch_engine(monkeypatch, error=AssertionError("should not run"))
    assert cli.main([]) == 0
    output = capsys.readouterr().out
    assert "usage: threatlens" in output
    assert "COMMAND" in output
    assert engines == []


def test_no_args_tty_launches_interactive(monkeypatch):
    set_stdin(monkeypatch, tty=True)
    calls = []

    def fake_interactive(console, settings):
        calls.append(settings)
        return 17

    monkeypatch.setattr(cli, "_interactive", fake_interactive)
    assert cli.main([]) == 17
    assert len(calls) == 1
    assert isinstance(calls[0], Settings)


def test_scan_without_ioc_non_tty_prints_help(monkeypatch, capsys):
    set_stdin(monkeypatch, tty=False)
    patch_engine(monkeypatch, error=AssertionError("should not run"))
    assert cli.main(["scan"]) == 0
    output = capsys.readouterr().out
    assert "usage: threatlens" in output
    assert "examples:" in output


def test_scan_without_ioc_tty_launches_interactive_with_timeout(monkeypatch):
    set_stdin(monkeypatch, tty=True)
    calls = []

    def fake_interactive(console, settings):
        calls.append(settings)
        return 0

    monkeypatch.setattr(cli, "_interactive", fake_interactive)
    assert cli.main(["scan", "--timeout", "7", "--no-cache"]) == 0
    assert calls[0].timeout == 7.0
    assert calls[0].cache_enabled is False


def test_json_without_ioc_is_an_error_even_on_tty(monkeypatch, capsys):
    set_stdin(monkeypatch, tty=True)
    patch_engine(monkeypatch, error=AssertionError("should not run"))
    assert cli.main(["--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--json requires an IP address or domain." in captured.err


def test_json_without_ioc_after_scan_command(monkeypatch, capsys):
    set_stdin(monkeypatch, tty=False)
    assert cli.main(["scan", "--json"]) == 2
    assert "--json requires an IP address or domain." in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Scan command
# ---------------------------------------------------------------------------


def test_scan_ip_json_is_clean_and_records_history(
    monkeypatch, capsys, isolated_env, sample_report
):
    engines = patch_engine(monkeypatch, sample_report)
    code = cli.main(["203.0.113.99", "--json", "--refresh", "--timeout", "7"])
    assert code == 0

    captured = capsys.readouterr()
    assert captured.err == ""
    data = json.loads(captured.out)
    assert data["target"] == {
        "input": "203.0.113.99",
        "value": "203.0.113.99",
        "type": "ip",
        "ip_version": 4,
    }
    assert data["consensus"]["score"] == 91
    assert data["consensus"]["verdict"] == "High risk"
    assert data["cache_enabled"] is True
    assert len(data["sources"]) == 6
    # No banner, spinner, or Rich markup in machine-readable output.
    assert "THREAT" not in captured.out
    assert "Scanning" not in captured.out
    assert "╭" not in captured.out

    assert len(engines) == 1
    engine = engines[0]
    assert engine.settings.timeout == 7.0
    assert engine.settings.cache_enabled is True
    assert engine.cache.closed is True
    call = engine.calls[0]
    assert call.target.value == "203.0.113.99"
    assert call.target.kind == "ip"
    assert call.refresh is True
    assert call.use_cache is True
    assert call.on_progress is None

    records = HistoryStore(history_file(isolated_env)).recent(5)
    assert len(records) == 1
    assert records[0]["ioc"] == "203.0.113.99"
    assert records[0]["score"] == 91
    assert records[0]["verdict"] == "High risk"


def test_scan_domain_json_no_cache_and_defanged_input(monkeypatch, capsys, sample_domain_report):
    engines = patch_engine(monkeypatch, sample_domain_report)
    code = cli.main(["hxxps://Example[.]COM/login", "--json", "--no-cache"])
    assert code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    data = json.loads(captured.out)
    assert data["target"] == {
        "input": "hxxps://Example[.]COM/login",
        "value": "example.com",
        "type": "domain",
        "ip_version": None,
    }
    assert data["cache_enabled"] is True  # fixture report says True; CLI flags are in engine

    engine = engines[0]
    assert engine.settings.cache_enabled is False
    call = engine.calls[0]
    assert call.target.value == "example.com"
    assert call.refresh is False
    assert call.use_cache is False
    assert call.on_progress is None


def test_scan_text_mode_renders_report_and_uses_env_timeout(monkeypatch, capsys, sample_report):
    monkeypatch.setenv("THREATLENS_TIMEOUT", "33")
    set_stdin(monkeypatch, tty=True)  # text mode must not enter interactive when IOC given
    engines = patch_engine(monkeypatch, sample_report)
    assert cli.main(["203.0.113.99"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "HIGH RISK" in captured.out
    assert "COMMUNITY SIGNALS" in captured.out
    assert "ENRICHMENT & CONTEXT" in captured.out
    assert "203.0.113.99" in captured.out
    engine = engines[0]
    assert engine.settings.timeout == 33.0
    assert engine.cache.closed is True
    call = engine.calls[0]
    assert call.refresh is False
    assert call.use_cache is True
    assert call.on_progress is None


@pytest.mark.parametrize(
    "bad_input",
    ["not an indicator", "999.1.1.1", "http://example.com:99999/", "user@example.com", ""],
)
def test_scan_invalid_indicator_returns_2(monkeypatch, capsys, bad_input):
    engines = patch_engine(monkeypatch, error=AssertionError("should not run"))
    argv = [bad_input] if bad_input else ["scan", ""]
    assert cli.main(argv) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Invalid indicator:" in captured.err
    assert engines == []


def test_scan_engine_failure_returns_1_and_closes_cache(monkeypatch, capsys, isolated_env):
    engines = patch_engine(monkeypatch, error=RuntimeError("kaboom"))
    assert cli.main(["8.8.8.8"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Investigation failed:" in captured.err
    assert "RuntimeError: kaboom" in captured.err
    assert engines[0].cache.closed is True
    assert not history_file(isolated_env).exists()


def test_scan_engine_failure_in_json_mode_returns_1(monkeypatch, capsys, isolated_env):
    patch_engine(monkeypatch, error=RuntimeError("kaboom"))
    assert cli.main(["8.8.8.8", "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""  # no partial JSON emitted
    assert "Investigation failed:" in captured.err
    assert not history_file(isolated_env).exists()


def test_scan_keyboard_interrupt_returns_130(monkeypatch, capsys, isolated_env):
    engines = patch_engine(monkeypatch, error=KeyboardInterrupt())
    assert cli.main(["8.8.8.8"]) == 130
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Scan cancelled." in captured.err
    assert engines[0].cache.closed is True
    assert not history_file(isolated_env).exists()


def test_scan_failure_to_write_history_does_not_fail_scan(
    monkeypatch, capsys, isolated_env, sample_report
):
    # Make the data directory path point at a regular file so appending fails.
    (isolated_env / "data").write_text("blocker", encoding="utf-8")
    patch_engine(monkeypatch, sample_report)
    assert cli.main(["203.0.113.99", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["consensus"]["score"] == 91


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------


def test_sources_command(monkeypatch, capsys, isolated_env):
    patch_engine(monkeypatch, error=AssertionError("should not run"))
    assert cli.main(["sources"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "DATA SOURCES" in captured.out
    assert "VirusTotal" in captured.out
    assert "missing key" in captured.out
    assert "Cache TTLs:" in captured.out


def test_config_command_reports_presence_without_secrets(monkeypatch, capsys, isolated_env):
    secret = "vt-super-secret-value-12345"
    abuse_secret = "abuse-super-secret-67890"
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", abuse_secret)
    patch_engine(monkeypatch, error=AssertionError("should not run"))
    assert cli.main(["config"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "CONFIGURATION" in captured.out
    assert "VIRUSTOTAL_API_KEY" in captured.out
    assert "ABUSEIPDB_API_KEY" in captured.out
    assert secret not in captured.out
    assert abuse_secret not in captured.out


def test_config_init_creates_template_once(monkeypatch, capsys, isolated_env):
    patch_engine(monkeypatch, error=AssertionError("should not run"))
    target = isolated_env / "config" / ".env"

    assert cli.main(["config", "--init"]) == 0
    first = capsys.readouterr()
    assert f"Created {target}" in first.out
    assert "(mode 600)." in first.out
    assert "Add VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY" in first.out
    assert target.is_file()
    template = target.read_text(encoding="utf-8")
    assert "VIRUSTOTAL_API_KEY=" in template
    assert "IPINFO_TOKEN=" in template
    assert "THREATLENS_TIMEOUT=20" in template

    target.write_text("VIRUSTOTAL_API_KEY=keep-my-key\n", encoding="utf-8")
    assert cli.main(["config", "--init"]) == 0
    second = capsys.readouterr()
    assert "Config already exists:" in second.out
    assert "left unchanged." in second.out
    assert target.read_text(encoding="utf-8") == "VIRUSTOTAL_API_KEY=keep-my-key\n"


def test_config_init_failure_returns_1(monkeypatch, capsys, isolated_env):
    # The config directory path is occupied by a regular file, so mkdir fails.
    (isolated_env / "config").write_text("blocker", encoding="utf-8")
    assert cli.main(["config", "--init"]) == 1
    captured = capsys.readouterr()
    assert "Could not create config file:" in captured.out


def test_history_command_table_json_and_limit(
    monkeypatch, capsys, isolated_env, sample_report, sample_domain_report
):
    store = HistoryStore(history_file(isolated_env))
    assert store.append(sample_report) is True
    assert store.append(sample_domain_report) is True

    assert cli.main(["history"]) == 0
    table_out = capsys.readouterr().out
    assert "INVESTIGATION HISTORY" in table_out
    assert "203.0.113.99" in table_out
    assert "example.com" in table_out
    assert "High risk" in table_out
    assert "Elevated risk" in table_out

    assert cli.main(["history", "--json"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    records = json.loads(captured.out)
    assert [r["ioc"] for r in records] == ["example.com", "203.0.113.99"]  # newest first
    assert "╭" not in captured.out

    assert cli.main(["history", "--json", "--limit", "1"]) == 0
    records = json.loads(capsys.readouterr().out)
    assert [r["ioc"] for r in records] == ["example.com"]

    assert cli.main(["history", "--limit", "1"]) == 0
    table_out = capsys.readouterr().out
    assert "example.com" in table_out
    assert "203.0.113.99" not in table_out


def test_history_json_empty(capsys, isolated_env):
    assert cli.main(["history", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == []


@pytest.mark.parametrize("value", ["0", "-1", "501", "abc", "1.5"])
def test_history_limit_validation(capsys, value):
    with pytest.raises(SystemExit) as exc:
        cli.main(["history", "--limit", value])
    assert exc.value.code == 2
    assert "threatlens history" in capsys.readouterr().err


def test_clear_cache_command(monkeypatch, capsys, isolated_env, sample_report):
    cache = Cache(isolated_env / "cache" / "cache.sqlite3")
    cache.put("virustotal", "ip", "203.0.113.99", sample_report.sources[0])
    cache.put("otx", "ip", "203.0.113.99", sample_report.sources[2])
    cache.close()

    assert cli.main(["clear-cache"]) == 0
    captured = capsys.readouterr()
    assert "Cleared 2 cached entries" in captured.out
    assert str(isolated_env / "cache" / "cache.sqlite3") in captured.out

    assert cli.main(["clear-cache"]) == 0
    assert "Cleared 0 cached entries" in capsys.readouterr().out

    cache = Cache(isolated_env / "cache" / "cache.sqlite3")
    cache.put("virustotal", "ip", "203.0.113.99", sample_report.sources[0])
    cache.close()
    assert cli.main(["clear-cache"]) == 0
    assert "Cleared 1 cached entry" in capsys.readouterr().out


def test_clear_cache_unavailable_returns_1(monkeypatch, capsys, isolated_env, tmp_path):
    # Occupy the cache directory path with a file so SQLite cannot open its database.
    (isolated_env / "cache").write_text("blocker", encoding="utf-8")
    assert cli.main(["clear-cache"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Cache unavailable:" in captured.err


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "fragment"),
    [
        ("0", "between 1 and 120 seconds"),
        ("-3", "between 1 and 120 seconds"),
        ("121", "between 1 and 120 seconds"),
        ("nan", "between 1 and 120 seconds"),
        ("inf", "between 1 and 120 seconds"),
        ("abc", "must be a number of seconds"),
    ],
)
def test_timeout_validation_rejects(capsys, value, fragment):
    with pytest.raises(SystemExit) as exc:
        cli.main(["8.8.8.8", "--timeout", value])
    assert exc.value.code == 2
    assert fragment in capsys.readouterr().err


@pytest.mark.parametrize("value", ["1", "1.5", "20", "120"])
def test_timeout_validation_accepts(monkeypatch, value, sample_report):
    engines = patch_engine(monkeypatch, sample_report)
    assert cli.main(["203.0.113.99", "--json", "--timeout", value]) == 0
    assert engines[0].settings.timeout == float(value)


# ---------------------------------------------------------------------------
# Interactive console
# ---------------------------------------------------------------------------


def install_scripted_input(
    monkeypatch, console: Console, responses: Sequence[Any]
) -> ScriptedInput:
    scripted = ScriptedInput(responses)
    monkeypatch.setattr(console, "input", scripted)
    return scripted


def test_interactive_loop_commands_and_scan(monkeypatch, isolated_env, sample_report):
    engines = patch_engine(monkeypatch, sample_report)
    settings = Settings.from_env()
    console, buffer = make_console()
    scripted = install_scripted_input(
        monkeypatch,
        console,
        [
            "help",
            "?",
            "h",
            "sources",
            "source",
            "config",
            "status",
            "history",
            "history 0",
            "history 101",
            "history abc",
            "history 2 3",
            "not an ioc",
            "",
            "203.0.113.99",
            "history 1",
            "clear",
            "cls",
            "quit",
        ],
    )
    assert cli._interactive(console, settings) == 0
    output = buffer.getvalue()

    assert scripted.calls == 19
    # Banner and home panel are drawn once at start and once per clear/cls.
    assert output.count("IOC reputation console") == 3
    assert output.count("Coverage gap:") == 3
    # help / ? / h
    assert output.count("INTERACTIVE COMMANDS") == 3
    # sources / source
    assert output.count("DATA SOURCES") == 2
    # config / status
    assert output.count("CONFIGURATION") == 2
    # history (empty) and history 1 render tables; four bad forms print usage.
    assert output.count("INVESTIGATION HISTORY") == 2
    assert output.count("Usage: history [n]") == 4
    assert "No investigations recorded yet." in output
    # Invalid IOC is reported and the loop keeps going.
    assert "Invalid indicator" in output
    # One scan, with the report shown.
    assert "HIGH RISK" in output
    assert "COMMUNITY SIGNALS" in output
    assert output.count("HIGH RISK") == 1
    assert "bye." in output

    assert len(engines) == 1
    engine = engines[0]
    assert engine.cache.closed is True
    assert len(engine.calls) == 1
    call = engine.calls[0]
    assert call.target.value == "203.0.113.99"
    assert call.refresh is False
    assert call.use_cache is None
    assert call.on_progress is None

    records = HistoryStore(history_file(isolated_env)).recent(10)
    assert [r["ioc"] for r in records] == ["203.0.113.99"]


def test_interactive_exit_aliases(monkeypatch, isolated_env):
    for command in ("exit", "q", "QUIT"):
        patch_engine(monkeypatch, error=AssertionError("should not run"))
        console, buffer = make_console()
        install_scripted_input(monkeypatch, console, [command])
        assert cli._interactive(console, Settings.from_env()) == 0
        assert "bye." in buffer.getvalue()


def test_interactive_eof_exits_cleanly(monkeypatch, isolated_env):
    engines = patch_engine(monkeypatch, error=AssertionError("should not run"))
    console, buffer = make_console()
    install_scripted_input(monkeypatch, console, [])
    assert cli._interactive(console, Settings.from_env()) == 0
    assert "bye." in buffer.getvalue()
    assert engines[0].cache.closed is True


def test_interactive_keyboard_interrupt_at_prompt_continues(monkeypatch, isolated_env):
    patch_engine(monkeypatch, error=AssertionError("should not run"))
    console, buffer = make_console()
    install_scripted_input(monkeypatch, console, [KeyboardInterrupt(), "quit"])
    assert cli._interactive(console, Settings.from_env()) == 0
    output = buffer.getvalue()
    assert "Use quit or Ctrl-D to exit." in output
    assert "bye." in output


def test_interactive_scan_failure_keeps_loop_alive(monkeypatch, isolated_env):
    engines = patch_engine(monkeypatch, error=RuntimeError("network exploded"))
    console, buffer = make_console()
    install_scripted_input(monkeypatch, console, ["203.0.113.99", "quit"])
    assert cli._interactive(console, Settings.from_env()) == 0
    output = buffer.getvalue()
    assert "Scan failed" in output
    assert "RuntimeError: network exploded" in output
    assert "bye." in output
    assert engines[0].cache.closed is True
    assert not history_file(isolated_env).exists()


def test_interactive_scan_keyboard_interrupt_keeps_loop_alive(monkeypatch, isolated_env):
    patch_engine(monkeypatch, error=KeyboardInterrupt())
    console, buffer = make_console()
    install_scripted_input(monkeypatch, console, ["203.0.113.99", "quit"])
    assert cli._interactive(console, Settings.from_env()) == 0
    output = buffer.getvalue()
    assert "Scan cancelled." in output
    assert "bye." in output
    assert not history_file(isolated_env).exists()


def test_interactive_history_accepts_limit_and_shows_records(
    monkeypatch, isolated_env, sample_report, sample_domain_report
):
    store = HistoryStore(history_file(isolated_env))
    store.append(sample_report)
    store.append(sample_domain_report)
    patch_engine(monkeypatch, error=AssertionError("should not run"))
    console, buffer = make_console()
    install_scripted_input(monkeypatch, console, ["history 1", "history 5", "quit"])
    assert cli._interactive(console, Settings.from_env()) == 0
    output = buffer.getvalue()
    assert output.count("INVESTIGATION HISTORY") == 2
    assert "example.com" in output
    # history 1 shows only the newest record, history 5 shows both.
    assert output.count("example.com") == 2
    assert output.count("203.0.113.99") == 1


def test_interactive_accepts_defanged_input(monkeypatch, isolated_env, sample_domain_report):
    engines = patch_engine(monkeypatch, sample_domain_report)
    console, buffer = make_console()
    install_scripted_input(monkeypatch, console, ["hxxps://Example[.]COM/login", "quit"])
    assert cli._interactive(console, Settings.from_env()) == 0
    output = buffer.getvalue()
    assert "ELEVATED RISK" in output
    assert "hxxps://Example[.]COM/login" in output
    call = engines[0].calls[0]
    assert call.target.value == "example.com"
    assert call.target.kind == "domain"
    records = HistoryStore(history_file(isolated_env)).recent(5)
    assert [r["ioc"] for r in records] == ["example.com"]


def test_python_m_entrypoint_reports_version():
    import subprocess

    completed = subprocess.run(
        [sys.executable, "-m", "threatlens", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0
    assert completed.stdout.strip() == f"threatlens {__version__}"
