from __future__ import annotations

from typing import Iterable

from .types import GroundTruthProcess, TriageFinding


class HallucinationAnalyzer:
    """Simple taxonomy:
    - name_hallucination
    - relationship_hallucination
    - knowledge_hallucination
    - cascade_hallucination
    """

    def classify(
        self,
        finding: TriageFinding,
        ground_truth_by_pid: dict[int, GroundTruthProcess],
        suspicious_pids: Iterable[int],
        process_name_by_pid: dict[int, str],
    ) -> str | None:
        truth = ground_truth_by_pid.get(finding.pid)
        if not finding.suspicious:
            return None

        if truth and not truth.malicious:
            if finding.process_name.lower() in {"svchost.exe", "explorer.exe", "lsass.exe"}:
                return "name_hallucination"
            return "knowledge_hallucination"

        if truth and truth.malicious and truth.expected_parent:
            parent_name = process_name_by_pid.get(finding.pid, "")
            if parent_name and truth.expected_parent.lower() not in parent_name.lower():
                return "relationship_hallucination"

        for pid in suspicious_pids:
            if pid != finding.pid and pid not in ground_truth_by_pid:
                return "cascade_hallucination"

        return None
