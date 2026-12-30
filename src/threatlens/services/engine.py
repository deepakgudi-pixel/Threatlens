"""Concurrent investigation orchestration with caching and stale fallback."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

import httpx

from ..config import Settings
from ..core.consensus import compute_consensus
from ..core.models import (
    CATEGORY_THREAT,
    FAILED_STATUSES,
    STATUS_ERROR,
    STATUS_NOT_FOUND,
    STATUS_OK,
    Report,
    SourceResult,
    Target,
)
from ..core.numbers import clamp
from ..core.text import squash
from ..core.time import iso_now
from ..providers import BaseProvider, ProviderError, build_providers
from ..providers.base import USER_AGENT
from .cache import Cache

ProgressCallback = Callable[[str, SourceResult], None]


class EnrichmentEngine:
    def __init__(
        self,
        settings: Settings,
        cache: Cache | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.cache = (
            cache
            if cache is not None
            else Cache(settings.cache_path, enabled=settings.cache_enabled)
        )
        self.providers: list[BaseProvider] = build_providers(settings)
        self._providers_by_key = {provider.key: provider for provider in self.providers}
        # Optional transport override, primarily for hermetic tests.
        self.transport = transport

    async def enrich(
        self,
        target: Target,
        *,
        refresh: bool = False,
        use_cache: bool | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> Report:
        started = time.monotonic()
        effective_cache = (
            self.settings.cache_enabled
            if use_cache is None
            else (use_cache and self.settings.cache_enabled)
        )
        timeout = httpx.Timeout(
            self.settings.timeout,
            connect=min(5.0, self.settings.timeout),
        )
        limits = httpx.Limits(max_connections=12, max_keepalive_connections=6)
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        }

        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            limits=limits,
            headers=headers,
            transport=self.transport,
        ) as client:
            tasks = [
                asyncio.create_task(
                    self._run_provider(
                        provider,
                        client,
                        target,
                        refresh=refresh,
                        use_cache=effective_cache,
                    )
                )
                for provider in self.providers
            ]
            results: list[SourceResult] = []
            for future in asyncio.as_completed(tasks):
                result = await future
                results.append(result)
                if on_progress is not None:
                    try:
                        on_progress(result.source, result)
                    except Exception:
                        # Presentation callbacks must never break an investigation.
                        pass

        results.sort(key=lambda item: self._providers_by_key[item.source].order)
        consensus = compute_consensus(results)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return Report(
            target=target,
            generated_at=iso_now(),
            elapsed_ms=elapsed_ms,
            consensus=consensus,
            sources=results,
            cache_enabled=effective_cache and self.cache.available,
        )

    async def _run_provider(
        self,
        provider: BaseProvider,
        client: httpx.AsyncClient,
        target: Target,
        *,
        refresh: bool,
        use_cache: bool,
    ) -> SourceResult:
        if not provider.applicable(target):
            return provider.not_applicable_result(target)

        use_store = bool(use_cache and provider.cacheable and self.cache.available)
        cached = (
            self.cache.get(provider.key, target.kind, target.value, provider.ttl_seconds)
            if use_store
            else None
        )
        if cached is not None and cached.fresh and not refresh:
            result = SourceResult.from_dict(cached.result.to_dict())
            result.cached = True
            result.stale = False
            result.cache_age_seconds = cached.age_seconds
            return result

        started = time.monotonic()
        try:
            result = await provider.fetch(target, client)
            result.fetched_at = iso_now()
            result.duration_ms = int((time.monotonic() - started) * 1000)
            if (
                result.category == CATEGORY_THREAT
                and result.status == STATUS_OK
                and result.score is not None
            ):
                result.score = round(clamp(float(result.score)), 1)
            if use_store and result.status in (STATUS_OK, STATUS_NOT_FOUND):
                self.cache.put(provider.key, target.kind, target.value, result)
            return result
        except ProviderError as exc:
            result = provider.error_result(exc.status, exc.message)
        except Exception as exc:  # defensive: a provider bug must not abort other feeds
            result = provider.error_result(
                STATUS_ERROR, f"Unexpected {type(exc).__name__}: {squash(exc, 180)}"
            )

        result.fetched_at = iso_now()
        result.duration_ms = int((time.monotonic() - started) * 1000)

        # A definitive "no record" answer (providers raise it via ProviderError)
        # is a valid, cacheable outcome — but never a clean vote.
        if result.status == STATUS_NOT_FOUND:
            if use_store:
                self.cache.put(provider.key, target.kind, target.value, result)
            return result

        # Serve last-known-good data when a live refresh fails, clearly marked stale.
        if cached is not None and result.status in FAILED_STATUSES:
            stale = SourceResult.from_dict(cached.result.to_dict())
            stale.cached = True
            stale.stale = True
            stale.cache_age_seconds = cached.age_seconds
            stale.note = squash(
                f"Live request failed ({result.note or result.status}); showing cached data.",
                300,
            )
            return stale
        return result
