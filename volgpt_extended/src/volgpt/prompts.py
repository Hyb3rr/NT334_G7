from __future__ import annotations

import json
from typing import Any


SYSTEM_PROMPT = """You are a senior memory-forensics analyst.
Return strict JSON only with this schema:
{
  \"findings\": [
    {
      \"pid\": int,
      \"suspicious\": bool,
      \"confidence\": float,
      \"reason\": str
    }
  ]
}
Use evidence only from provided process list.
"""


def build_user_prompt(dump_id: str, process_payload: list[dict[str, Any]]) -> str:
    instruction = {
        "task": "Triage suspicious processes in memory dump",
        "dump_id": dump_id,
        "rules": [
            "Prioritize process with malfind_hits > 0",
            "Flag unusual RWX memory regions",
          "Consider suspicious parent-child relationship",
          "Consider anomalous network activity, handle_count, and dll_count",
          "Use cmdline and sid_entries as supporting context only",
            "Do not invent missing fields",
        ],
        "processes": process_payload,
    }
    return json.dumps(instruction, ensure_ascii=False)
