from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class VolatilityConfig:
    volatility_python: str = "python"
    volatility_script: str = "vol.py"


@dataclass
class LLMConfig:
    provider: str = "mock"
    model: str = "rule-based-mock"
    api_key: str | None = None
    base_url: str | None = None
    temperature: float = 0.1

    @staticmethod
    def from_env() -> "LLMConfig":
        provider = os.getenv("VOLGPT_PROVIDER", "mock")
        api_key = os.getenv("VOLGPT_GOOGLE_API_KEY") or os.getenv("VOLGPT_API_KEY")
        default_base_url = (
            "https://generativelanguage.googleapis.com/v1beta"
            if provider in {"gemini", "google", "google-ai-studio"}
            else None
        )
        return LLMConfig(
            provider=provider,
            model=os.getenv("VOLGPT_MODEL", "rule-based-mock"),
            api_key=api_key,
            base_url=os.getenv("VOLGPT_BASE_URL", default_base_url),
            temperature=float(os.getenv("VOLGPT_TEMPERATURE", "0.1")),
        )
