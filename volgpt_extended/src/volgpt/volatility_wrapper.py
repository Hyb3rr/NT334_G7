from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .config import VolatilityConfig


class VolatilityRunner:
    def __init__(self, config: VolatilityConfig | None = None):
        self.config = config or VolatilityConfig.from_env()

    def run_plugin(self, memory_dump: Path, plugin: str) -> dict:
        command = [
            self.config.volatility_python,
            self.config.volatility_script,
            "-f",
            str(memory_dump),
            "-r",
            "json",
            plugin,
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(
                f"Volatility plugin failed: {plugin}\nSTDERR: {result.stderr.strip()}"
            )
        return self._safe_json_load(result.stdout, plugin)

    def run_default_set(self, memory_dump: Path) -> dict[str, dict]:
        return self.run_plugin_set(memory_dump, self.config.plugin_map)

    def run_plugin_set(self, memory_dump: Path, plugins: dict[str, str]) -> dict[str, dict]:
        output: dict[str, dict] = {}
        for short_name, full_plugin in plugins.items():
            try:
                output[short_name] = self.run_plugin(memory_dump, full_plugin)
            except RuntimeError as exc:
                output[short_name] = {
                    "plugin": full_plugin,
                    "rows": [],
                    "error": str(exc),
                }
        return output

    @staticmethod
    def _safe_json_load(raw_text: str, plugin: str) -> dict:
        raw_text = raw_text.strip()
        if not raw_text:
            return {"plugin": plugin, "rows": []}
        try:
            loaded = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Invalid JSON from plugin {plugin}: {exc}") from exc

        if isinstance(loaded, dict):
            return loaded
        if isinstance(loaded, list):
            return {"plugin": plugin, "rows": loaded}
        return {"plugin": plugin, "rows": []}
