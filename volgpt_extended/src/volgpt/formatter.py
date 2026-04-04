from __future__ import annotations

from collections import defaultdict
from typing import Any

from .types import ProcessEvidence


class EvidenceFormatter:
    def normalize(self, volatility_output: dict[str, Any]) -> list[ProcessEvidence]:
        processes: dict[int, ProcessEvidence] = {}

        for row in self._rows(volatility_output.get("pslist")):
            pid = self._extract_pid(row)
            if pid is None:
                continue
            processes[pid] = ProcessEvidence(
                pid=pid,
                process_name=str(row.get("ImageFileName") or row.get("Name") or "unknown"),
                ppid=self._to_int(row.get("PPID") or row.get("Ppid")),
                cmdline=row.get("CommandLine") or row.get("Cmd") or None,
            )

        for row in self._rows(volatility_output.get("pstree")):
            pid = self._extract_pid(row)
            if pid is None:
                continue
            process = processes.get(pid)
            if process is None:
                process = ProcessEvidence(
                    pid=pid,
                    process_name=str(row.get("ImageFileName") or row.get("Name") or "unknown"),
                    ppid=self._to_int(row.get("PPID") or row.get("Ppid")),
                )
                processes[pid] = process
            if process.ppid is None:
                process.ppid = self._to_int(row.get("PPID") or row.get("Ppid"))

        for row in self._rows(volatility_output.get("cmdline")):
            pid = self._extract_pid(row)
            if pid is None or pid not in processes:
                continue
            cmdline = row.get("CommandLine") or row.get("Args") or row.get("Cmd")
            if cmdline:
                processes[pid].cmdline = str(cmdline)

        vad_flags = defaultdict(list)
        for row in self._rows(volatility_output.get("vadinfo")):
            pid = self._extract_pid(row)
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
            pid = self._extract_pid(row)
            if pid is None:
                continue
            malfind_counts[pid] += 1

        dll_count = defaultdict(int)
        for row in self._rows(volatility_output.get("dlllist")):
            pid = self._extract_pid(row)
            if pid is None:
                continue
            dll_count[pid] += 1

        handle_count = defaultdict(int)
        for row in self._rows(volatility_output.get("handles")):
            pid = self._extract_pid(row)
            if pid is None:
                continue
            handle_count[pid] += 1

        network_count = defaultdict(int)
        for row in self._rows(volatility_output.get("netscan")):
            pid = self._extract_pid(row, pid_keys=("OwnerPid", "Pid", "PID", "pid"))
            if pid is None:
                continue
            network_count[pid] += 1

        sid_entries = defaultdict(list)
        for row in self._rows(volatility_output.get("getsids")):
            pid = self._extract_pid(row)
            if pid is None:
                continue
            sid_name = row.get("Name") or row.get("SidName") or row.get("SID")
            if sid_name:
                sid_entries[pid].append(str(sid_name))

        for pid, process in processes.items():
            process.vad_flags = sorted(set(vad_flags.get(pid, [])))
            process.malfind_hits = malfind_counts.get(pid, 0)
            process.dll_count = dll_count.get(pid, 0)
            process.handle_count = handle_count.get(pid, 0)
            process.network_connections = network_count.get(pid, 0)
            process.sid_entries = sorted(set(sid_entries.get(pid, [])))
            if process.malfind_hits > 0:
                process.notes.append("malfind-detected")
            if any("PAGE_EXECUTE_READWRITE" in flag for flag in process.vad_flags):
                process.notes.append("rwx-memory")
            if process.network_connections > 0:
                process.notes.append("network-activity")
            if process.dll_count > 40:
                process.notes.append("high-dll-count")
            if any("admin" in item.lower() for item in process.sid_entries):
                process.notes.append("admin-token")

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
                "dll_count": process.dll_count,
                "handle_count": process.handle_count,
                "network_connections": process.network_connections,
                "sid_entries": process.sid_entries,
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

    @staticmethod
    def _extract_pid(row: dict[str, Any], pid_keys: tuple[str, ...] = ("PID", "Pid", "pid")) -> int | None:
        for key in pid_keys:
            value = row.get(key)
            if value is None:
                continue
            try:
                return int(value)
            except (TypeError, ValueError):
                continue
        return None
