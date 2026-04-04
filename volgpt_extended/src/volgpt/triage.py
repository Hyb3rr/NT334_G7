from __future__ import annotations

from .hallucination import HallucinationAnalyzer
from .types import GroundTruthProcess, TriageFinding, TriageReport


class TriageBuilder:
    def __init__(self):
        self.hallucination_analyzer = HallucinationAnalyzer()

    def from_llm_json(
        self,
        dump_id: str,
        model: str,
        response: dict,
        process_name_by_pid: dict[int, str],
        ground_truth: list[GroundTruthProcess] | None = None,
    ) -> TriageReport:
        findings: list[TriageFinding] = []
        suspicious_pids = {
            int(item.get("pid"))
            for item in response.get("findings", [])
            if item.get("suspicious") and item.get("pid") is not None
        }
        ground_truth_by_pid = {item.pid: item for item in (ground_truth or [])}

        for item in response.get("findings", []):
            pid = int(item.get("pid", -1))
            process_name = process_name_by_pid.get(pid, "unknown")
            finding = TriageFinding(
                pid=pid,
                process_name=process_name,
                suspicious=bool(item.get("suspicious", False)),
                confidence=float(item.get("confidence", 0.0)),
                reason=str(item.get("reason", "")),
            )
            finding.hallucination_type = self.hallucination_analyzer.classify(
                finding=finding,
                ground_truth_by_pid=ground_truth_by_pid,
                suspicious_pids=suspicious_pids,
                process_name_by_pid=process_name_by_pid,
            )
            findings.append(finding)

        return TriageReport(dump_id=dump_id, model=model, findings=findings, raw_response=response)
