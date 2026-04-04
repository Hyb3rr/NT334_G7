from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ProcessEvidence:
    pid: int
    process_name: str
    ppid: int | None = None
    cmdline: str | None = None
    vad_flags: list[str] = field(default_factory=list)
    malfind_hits: int = 0
    dll_count: int = 0
    handle_count: int = 0
    network_connections: int = 0
    sid_entries: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class GroundTruthProcess:
    pid: int
    malicious: bool
    family: str | None = None
    expected_parent: str | None = None


@dataclass
class TriageFinding:
    pid: int
    process_name: str
    suspicious: bool
    confidence: float
    reason: str
    hallucination_type: str | None = None


@dataclass
class TriageReport:
    dump_id: str
    model: str
    findings: list[TriageFinding]
    raw_response: dict[str, Any]


@dataclass
class EvaluationResult:
    accuracy: float
    precision: float
    recall: float
    f1: float
    triage_efficiency: float
    tp: int
    tn: int
    fp: int
    fn: int
