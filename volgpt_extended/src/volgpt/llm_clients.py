from __future__ import annotations

import json
from abc import ABC, abstractmethod
from typing import Any

import requests

from .config import LLMConfig


class BaseLLMClient(ABC):
    @abstractmethod
    def infer(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        raise NotImplementedError


class MockRuleBasedClient(BaseLLMClient):
    def infer(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        payload = json.loads(user_prompt)
        findings: list[dict[str, Any]] = []
        for process in payload.get("processes", []):
            malfind_hits = int(process.get("malfind_hits", 0))
            has_rwx = any("EXECUTE_READWRITE" in flag for flag in process.get("vad_flags", []))
            suspicious = malfind_hits > 0 or has_rwx
            confidence = 0.9 if suspicious else 0.15
            reason = "malfind hit and/or RWX memory" if suspicious else "no strong malicious indicator"
            findings.append(
                {
                    "pid": int(process["pid"]),
                    "suspicious": suspicious,
                    "confidence": confidence,
                    "reason": reason,
                }
            )
        return {"findings": findings}


class OpenAICompatibleClient(BaseLLMClient):
    def __init__(self, config: LLMConfig):
        if not config.api_key:
            raise ValueError("VOLGPT_API_KEY is required for API providers")
        self.model = config.model
        self.base_url = (config.base_url or "https://api.openai.com/v1").rstrip("/")
        self.api_key = config.api_key
        self.temperature = config.temperature

    def infer(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        response = requests.post(
            f"{self.base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "temperature": self.temperature,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout=120,
        )
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"]
        return json.loads(content)


def build_client(config: LLMConfig) -> BaseLLMClient:
    if config.provider == "mock":
        return MockRuleBasedClient()
    if config.provider in {"openai", "openai-compatible", "gemini", "claude"}:
        return OpenAICompatibleClient(config)
    raise ValueError(f"Unsupported provider: {config.provider}")
