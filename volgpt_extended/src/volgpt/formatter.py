from __future__ import annotations

from collections import defaultdict
from typing import Any

from .types import ProcessEvidence


class EvidenceFormatter:
    def normalize(self, volatility_output: dict[str, Any]) -> list[ProcessEvidence]:
        processes: dict[int, ProcessEvidence] = {}

        for row in self._rows(volatility_output.get("pslist")):
            pid = self._to_int(row.get("PID") or row.get("Pid") or row.get("pid"))
            if pid is None:
                continue
            processes[pid] = ProcessEvidence(
                pid=pid,
                process_name=str(row.get("ImageFileName") or row.get("Name") or "unknown"),
                ppid=self._to_int(row.get("PPID") or row.get("Ppid")),
                cmdline=row.get("CommandLine") or row.get("Cmd") or None,
            )

        vad_flags = defaultdict(list)
        for row in self._rows(volatility_output.get("vadinfo")):
            pid = self._to_int(row.get("PID") or row.get("Pid") or row.get("pid"))
            if pid is None:
                continue
            protection = row.get("Protection") or row.get("VadProtection")
            tag = row.get("Tag")
            if protection:
                vad_flags[pid].append(str(protection))
            if tag:
                vad_flags[pid].append(f"tag:{tag}")

        malfind_counts = defaultdict(int)
        for row in self._rows(volatility_output.get("malfind")):
            pid = self._to_int(row.get("PID") or row.get("Pid") or row.get("pid"))
            if pid is None:
                continue
            malfind_counts[pid] += 1

        for pid, process in processes.items():
            process.vad_flags = sorted(set(vad_flags.get(pid, [])))
            process.malfind_hits = malfind_counts.get(pid, 0)
            if process.malfind_hits > 0:
                process.notes.append("malfind-detected")
            if any("PAGE_EXECUTE_READWRITE" in flag for flag in process.vad_flags):
                process.notes.append("rwx-memory")

        return list(processes.values())

    @staticmethod
    def to_llm_payload(processes: list[ProcessEvidence]) -> list[dict[str, Any]]:
        return [
            {
                "pid": process.pid,
                "process_name": process.process_name,
                "ppid": process.ppid,
                "cmdline": process.cmdline,
                "vad_flags": process.vad_flags,
                "malfind_hits": process.malfind_hits,
                "notes": process.notes,
            }
            for process in processes
        ]

    @staticmethod
    def _rows(plugin_output: Any) -> list[dict[str, Any]]:
        if not plugin_output:
            return []
        if isinstance(plugin_output, dict):
            rows = plugin_output.get("rows")
            if isinstance(rows, list):
                return [row for row in rows if isinstance(row, dict)]
            if isinstance(plugin_output.get("data"), list):
                return [row for row in plugin_output["data"] if isinstance(row, dict)]
        if isinstance(plugin_output, list):
            return [row for row in plugin_output if isinstance(row, dict)]
        return []

    @staticmethod
    def _to_int(value: Any) -> int | None:
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None
