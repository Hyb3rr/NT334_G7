from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class VolatilityConfig:
    volatility_python: str = "python"
    volatility_script: str = "vol.py"
    plugin_map: dict[str, str] = field(default_factory=dict)

    @staticmethod
    def from_env() -> "VolatilityConfig":
        configured = os.getenv("VOLGPT_PLUGINS", "").strip()
        plugin_map = VolatilityConfig.default_plugin_map()
        if configured:
            plugin_map = VolatilityConfig.parse_plugin_map(configured)

        volatility_script = os.getenv("VOLGPT_VOL_SCRIPT", "").strip()
        if not volatility_script:
            volatility_script = VolatilityConfig._auto_detect_vol_script()

        return VolatilityConfig(
            volatility_python=os.getenv("VOLGPT_VOL_PYTHON", "python"),
            volatility_script=volatility_script,
            plugin_map=plugin_map,
        )

    @staticmethod
    def _auto_detect_vol_script() -> str:
        candidates = [
            Path("vol.py"),
            Path("..") / "volatility3" / "vol.py",
            Path(__file__).resolve().parents[3] / "volatility3" / "vol.py",
        ]
        for candidate in candidates:
            if candidate.exists():
                return str(candidate)
        return "vol.py"

    @staticmethod
    def default_plugin_map() -> dict[str, str]:
        return {
            "pslist": "windows.pslist.PsList",
            "pstree": "windows.pstree.PsTree",
            "cmdline": "windows.cmdline.CmdLine",
            "vadinfo": "windows.vadinfo.VadInfo",
            "malfind": "windows.malfind.Malfind",
            "dlllist": "windows.dlllist.DllList",
            "handles": "windows.handles.Handles",
            "netscan": "windows.netscan.NetScan",
            "getsids": "windows.getsids.GetSIDs",
        }

    @staticmethod
    def parse_plugin_map(raw_value: str) -> dict[str, str]:
        plugin_map: dict[str, str] = {}
        for part in [item.strip() for item in raw_value.split(",") if item.strip()]:
            if "=" in part:
                alias, plugin = [item.strip() for item in part.split("=", maxsplit=1)]
            else:
                plugin = part
                alias = plugin.split(".")[-1].lower()
            if alias and plugin:
                plugin_map[alias] = plugin
        return plugin_map or VolatilityConfig.default_plugin_map()


@dataclass
class LLMConfig:
    provider: str = "mock"
    model: str = "rule-based-mock"
    api_key: str | None = None
    base_url: str | None = None
    temperature: float = 0.1

    @property
    def identity(self) -> str:
        return f"{self.provider}:{self.model}"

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

    @staticmethod
    def list_from_env() -> list["LLMConfig"]:
        specs = os.getenv("VOLGPT_MODEL_SPECS", "").strip()
        if not specs:
            return [LLMConfig.from_env()]

        base_url = os.getenv("VOLGPT_BASE_URL")
        temperature = float(os.getenv("VOLGPT_TEMPERATURE", "0.1"))
        api_key = os.getenv("VOLGPT_GOOGLE_API_KEY") or os.getenv("VOLGPT_API_KEY")

        configs: list[LLMConfig] = []
        for entry in [item.strip() for item in specs.split(",") if item.strip()]:
            if ":" not in entry:
                continue
            provider, model = [item.strip() for item in entry.split(":", maxsplit=1)]
            inferred_base_url = (
                base_url
                or (
                    "https://generativelanguage.googleapis.com/v1beta"
                    if provider in {"gemini", "google", "google-ai-studio"}
                    else None
                )
            )
            configs.append(
                LLMConfig(
                    provider=provider,
                    model=model,
                    api_key=api_key,
                    base_url=inferred_base_url,
                    temperature=temperature,
                )
            )
        return configs or [LLMConfig.from_env()]
