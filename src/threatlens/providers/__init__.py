"""Provider registry."""

from __future__ import annotations

from ..config import Settings
from .abuseipdb import AbuseIPDBProvider
from .base import BaseProvider, ProviderError, request_json
from .greynoise import GreyNoiseProvider
from .ipinfo import IPinfoProvider
from .otx import OTXProvider
from .virustotal import VirusTotalProvider
from .whois import WhoisProvider

__all__ = [
    "AbuseIPDBProvider",
    "BaseProvider",
    "GreyNoiseProvider",
    "IPinfoProvider",
    "OTXProvider",
    "ProviderError",
    "VirusTotalProvider",
    "WhoisProvider",
    "build_providers",
    "request_json",
]


def build_providers(settings: Settings) -> list[BaseProvider]:
    providers: list[BaseProvider] = [
        VirusTotalProvider(settings),
        AbuseIPDBProvider(settings),
        OTXProvider(settings),
        GreyNoiseProvider(settings),
        IPinfoProvider(settings),
        WhoisProvider(settings),
    ]
    return sorted(providers, key=lambda provider: provider.order)
