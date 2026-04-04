from __future__ import annotations

import json
import re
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
            network_connections = int(process.get("network_connections", 0))
            handle_count = int(process.get("handle_count", 0))
            cmdline = (process.get("cmdline") or "").lower()
            contains_encoded = " -enc " in cmdline or "frombase64string" in cmdline

            score = 0
            if malfind_hits > 0:
                score += 3
            if has_rwx:
                score += 2
            if network_connections > 3:
                score += 1
            if handle_count > 600:
                score += 1
            if contains_encoded:
                score += 1

            suspicious = score >= 3
            confidence = min(0.15 + score * 0.2, 0.99)
            reason = (
                "malfind/rwx/network/behavior indicators exceeded threshold"
                if suspicious
                else "no strong malicious indicator"
            )
            findings.append(
                {
                    "pid": int(process["pid"]),
                    "suspicious": suspicious,
                    "confidence": confidence,
                    "reason": reason,
                }
            )
        return {"findings": findings}


class GeminiStudioClient(BaseLLMClient):
    def __init__(self, config: LLMConfig):
        if not config.api_key:
            raise ValueError("VOLGPT_GOOGLE_API_KEY (or VOLGPT_API_KEY) is required for Gemini provider")
        self.model = config.model
        self.base_url = (config.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        self.api_key = config.api_key
        self.temperature = config.temperature

    def infer(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        response = requests.post(
            f"{self.base_url}/models/{self.model}:generateContent",
            params={"key": self.api_key},
            headers={"Content-Type": "application/json"},
            json={
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {
                    "temperature": self.temperature,
                    "responseMimeType": "application/json",
                },
            },
            timeout=120,
        )
        response.raise_for_status()
        content = self._extract_text(response.json())
        return json.loads(self._extract_json_payload(content))

    @staticmethod
    def _extract_text(response_json: dict[str, Any]) -> str:
        candidates = response_json.get("candidates", [])
        if not candidates:
            raise ValueError("Gemini response has no candidates")
        parts = candidates[0].get("content", {}).get("parts", [])
        text_parts = [part.get("text", "") for part in parts if isinstance(part, dict)]
        content = "\n".join([text for text in text_parts if text]).strip()
        if not content:
            raise ValueError("Gemini response has empty content")
        return content

    @staticmethod
    def _extract_json_payload(content: str) -> str:
        if content.startswith("```"):
            content = re.sub(r"^```(?:json)?", "", content).strip()
            content = re.sub(r"```$", "", content).strip()
        return content


def build_client(config: LLMConfig) -> BaseLLMClient:
    if config.provider == "mock":
        return MockRuleBasedClient()
    if config.provider in {"gemini", "google", "google-ai-studio"}:
        return GeminiStudioClient(config)
    raise ValueError(f"Unsupported provider: {config.provider}")
