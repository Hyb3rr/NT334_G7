from __future__ import annotations

from .types import EvaluationResult, GroundTruthProcess, TriageReport


class Evaluator:
    def evaluate(self, report: TriageReport, ground_truth: list[GroundTruthProcess]) -> EvaluationResult:
        truth_by_pid = {item.pid: item.malicious for item in ground_truth}

        tp = tn = fp = fn = 0
        flagged = 0

        for finding in report.findings:
            predicted = finding.suspicious
            actual = truth_by_pid.get(finding.pid, False)
            if predicted:
                flagged += 1
            if predicted and actual:
                tp += 1
            elif predicted and not actual:
                fp += 1
            elif not predicted and actual:
                fn += 1
            else:
                tn += 1

        total = max(len(report.findings), 1)
        accuracy = (tp + tn) / total
        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        f1 = (2 * precision * recall) / max(precision + recall, 1e-9)
        triage_efficiency = flagged / total

        return EvaluationResult(
            accuracy=accuracy,
            precision=precision,
            recall=recall,
            f1=f1,
            triage_efficiency=triage_efficiency,
            tp=tp,
            tn=tn,
            fp=fp,
            fn=fn,
        )
