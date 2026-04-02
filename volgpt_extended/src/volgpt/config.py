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
        return LLMConfig(
            provider=os.getenv("VOLGPT_PROVIDER", "mock"),
            model=os.getenv("VOLGPT_MODEL", "rule-based-mock"),
            api_key=os.getenv("VOLGPT_API_KEY"),
            base_url=os.getenv("VOLGPT_BASE_URL"),
            temperature=float(os.getenv("VOLGPT_TEMPERATURE", "0.1")),
        )
