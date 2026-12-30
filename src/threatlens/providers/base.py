"""Provider interface and HTTP helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from urllib.parse import urlsplit

import httpx

from .. import __version__
from ..config import Settings
from ..core.models import (
    CATEGORY_CONTEXT,
    STATUS_NOT_APPLICABLE,
    STATUS_OK,
    SourceResult,
    Target,
)
from ..core.text import clean_facts, squash

USER_AGENT = f"ThreatLens/{__version__} (terminal IOC enrichment)"


class ProviderError(Exception):
    """A provider failure carrying a UI/JSON-friendly status and message."""

    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _extract_api_error(response: httpx.Response) -> str:
    """Best-effort extraction of a human-readable API error message."""
    try:
        data = response.json()
    except ValueError:
        text = (response.text or "").strip()
        if not text or text.lstrip().startswith("<"):
            return ""
        return squash(text, 160)
    if not isinstance(data, dict):
        return ""
    err = data.get("error")
    if isinstance(err, dict):
        for key in ("message", "detail", "title", "code"):
            if err.get(key):
                return squash(err[key], 180)
    elif isinstance(err, str) and err:
        return squash(err, 180)
    errors = data.get("errors")
    if isinstance(errors, list) and errors:
        first = errors[0]
        if isinstance(first, dict) and first.get("detail"):
            return squash(first["detail"], 180)
    for key in ("message", "detail", "title", "description"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return squash(value, 180)
        if isinstance(value, list) and value:
            return squash("; ".join(str(v) for v in value[:3]), 180)
    return ""


async def request_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    not_found_message: str | None = None,
    auth_hint: str | None = None,
    timeout: float | None = None,
    follow_redirects: bool = False,
) -> Any:
    """Perform a JSON request and translate HTTP failures into ProviderError."""
    host = urlsplit(url).netloc or "the service"
    try:
        response = await client.request(
            method,
            url,
            headers=headers,
            params=params,
            timeout=timeout,
            follow_redirects=follow_redirects,
        )
    except httpx.TimeoutException as exc:
        raise ProviderError(
            "error", f"Request to {host} timed out. Try again or raise --timeout."
        ) from exc
    except httpx.HTTPError as exc:
        raise ProviderError(
            "error", f"Network error while contacting {host} ({type(exc).__name__})."
        ) from exc

    status = response.status_code

    if status == 404:
        message = not_found_message or _extract_api_error(response) or "No record found."
        raise ProviderError("not_found", message)

    if status == 429:
        message = "Rate limit reached (HTTP 429)."
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            message += f" Retry-After: {squash(retry_after, 40)}."
        else:
            message += " Retry later or use an API key with a higher quota."
        raise ProviderError("rate_limited", message)

    if status in (401, 403):
        base = "Authentication failed" if status == 401 else "Access denied"
        message = f"{base} (HTTP {status})."
        if auth_hint:
            message += f" Check {auth_hint}."
        raise ProviderError("auth_error", message)

    if status < 200 or status >= 300:
        detail = _extract_api_error(response)
        if detail:
            raise ProviderError("error", f"HTTP {status}: {detail}")
        raise ProviderError("error", f"The service returned HTTP {status}.")

    try:
        return response.json()
    except ValueError as exc:
        raise ProviderError("error", f"{host} returned an unexpected non-JSON response.") from exc


class BaseProvider(ABC):
    key: str = ""
    name: str = ""
    category: str = CATEGORY_CONTEXT
    weight: float = 0.0
    ttl_seconds: int = 3600
    order: int = 0
    scope: str = "IP + domain"
    access: str = "Keyless"
    env_var: str | None = None
    cacheable: bool = True
    not_applicable_reason: str = "This source is IP-only."

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def applicable(self, target: Target) -> bool:
        return True

    def make_result(
        self,
        *,
        score: float | None = None,
        summary: str = "",
        facts: list[tuple[str, Any]] | None = None,
        note: str = "",
        link: str | None = None,
    ) -> SourceResult:
        return SourceResult(
            source=self.key,
            name=self.name,
            category=self.category,
            status=STATUS_OK,
            weight=self.weight,
            score=score,
            summary=squash(summary, 300),
            facts=clean_facts(facts or []),
            note=squash(note, 280) if note else "",
            link=link,
        )

    def not_applicable_result(self, target: Target) -> SourceResult:
        return SourceResult(
            source=self.key,
            name=self.name,
            category=self.category,
            status=STATUS_NOT_APPLICABLE,
            weight=self.weight,
            note=self.not_applicable_reason,
        )

    def error_result(self, status: str, message: str) -> SourceResult:
        return SourceResult(
            source=self.key,
            name=self.name,
            category=self.category,
            status=status,
            weight=self.weight,
            note=squash(message, 280),
        )

    @abstractmethod
    async def fetch(self, target: Target, client: httpx.AsyncClient) -> SourceResult:
        """Return a SourceResult or raise ProviderError."""
