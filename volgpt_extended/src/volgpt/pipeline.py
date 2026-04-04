from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from statistics import mean

from .config import LLMConfig
from .evaluator import Evaluator
from .formatter import EvidenceFormatter
from .llm_clients import build_client
from .prompts import SYSTEM_PROMPT, build_user_prompt
from .triage import TriageBuilder
from .types import GroundTruthProcess
from .volatility_wrapper import VolatilityRunner


class VolGPTPipeline:
    def __init__(self, llm_config: LLMConfig | None = None):
        self.vol_runner = VolatilityRunner()
        self.formatter = EvidenceFormatter()
        self.model_configs = [llm_config] if llm_config else LLMConfig.list_from_env()
        self.clients = {config.identity: build_client(config) for config in self.model_configs}
        self.triage_builder = TriageBuilder()
        self.evaluator = Evaluator()

    def collect(self, memory_dump: Path, output_file: Path) -> dict:
        output = self.vol_runner.run_default_set(memory_dump)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        return output

    def triage_from_file(
        self,
        dump_id: str,
        collected_json_file: Path,
        output_file: Path,
        ground_truth_file: Path | None = None,
    ) -> dict:
        volatility_output = json.loads(collected_json_file.read_text(encoding="utf-8"))
        evidence = self.formatter.normalize(volatility_output)
        payload = self.formatter.to_llm_payload(evidence)
        prompt = build_user_prompt(dump_id, payload)

        ground_truth = self._load_ground_truth(ground_truth_file) if ground_truth_file else []
        process_name_by_pid = {item.pid: item.process_name for item in evidence}
        model_reports = []
        for config in self.model_configs:
            response = self.clients[config.identity].infer(SYSTEM_PROMPT, prompt)
            report = self.triage_builder.from_llm_json(
                dump_id=dump_id,
                model=config.identity,
                response=response,
                process_name_by_pid=process_name_by_pid,
                ground_truth=ground_truth,
            )
            model_reports.append(report)

        ensemble_report = self._ensemble_reports(dump_id, model_reports, process_name_by_pid)

        output = {
            "dump_id": ensemble_report.dump_id,
            "model": ensemble_report.model,
            "findings": [asdict(finding) for finding in ensemble_report.findings],
            "raw_response": ensemble_report.raw_response,
            "model_reports": [
                {
                    "model": report.model,
                    "findings": [asdict(finding) for finding in report.findings],
                    "raw_response": report.raw_response,
                }
                for report in model_reports
            ],
        }
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        return output

    def evaluate(self, triage_report_file: Path, ground_truth_file: Path) -> dict:
        report_data = json.loads(triage_report_file.read_text(encoding="utf-8"))
        ground_truth = self._load_ground_truth(ground_truth_file)
        report = self.triage_builder.from_llm_json(
            dump_id=report_data["dump_id"],
            model=report_data["model"],
            response={"findings": report_data.get("findings", [])},
            process_name_by_pid={
                int(item["pid"]): item.get("process_name", "unknown")
                for item in report_data.get("findings", [])
            },
            ground_truth=ground_truth,
        )
        result = self.evaluator.evaluate(report, ground_truth)

        per_model = {}
        for model_item in report_data.get("model_reports", []):
            model_report = self.triage_builder.from_llm_json(
                dump_id=report_data["dump_id"],
                model=model_item["model"],
                response={"findings": model_item.get("findings", [])},
                process_name_by_pid={
                    int(item["pid"]): item.get("process_name", "unknown")
                    for item in model_item.get("findings", [])
                },
                ground_truth=ground_truth,
            )
            per_model[model_report.model] = asdict(self.evaluator.evaluate(model_report, ground_truth))

        output = asdict(result)
        if per_model:
            output["per_model"] = per_model
        return output

    def _ensemble_reports(self, dump_id: str, reports, process_name_by_pid: dict[int, str]):
        by_pid = defaultdict(list)
        for report in reports:
            for finding in report.findings:
                by_pid[finding.pid].append(finding)

        ensemble_findings = []
        for pid in sorted(by_pid):
            items = by_pid[pid]
            suspicious_votes = sum(1 for item in items if item.suspicious)
            suspicious = suspicious_votes >= ((len(items) // 2) + 1)
            confidence = mean(item.confidence for item in items)
            reasons = [item.reason for item in items if item.reason]
            reason = " | ".join(dict.fromkeys(reasons))
            ensemble_findings.append(
                {
                    "pid": pid,
                    "suspicious": suspicious,
                    "confidence": round(confidence, 4),
                    "reason": reason or "ensemble vote",
                }
            )

        return self.triage_builder.from_llm_json(
            dump_id=dump_id,
            model="ensemble-majority",
            response={"findings": ensemble_findings},
            process_name_by_pid=process_name_by_pid,
            ground_truth=[],
        )

    @staticmethod
    def _load_ground_truth(ground_truth_file: Path) -> list[GroundTruthProcess]:
        data = json.loads(ground_truth_file.read_text(encoding="utf-8"))
        return [
            GroundTruthProcess(
                pid=int(item["pid"]),
                malicious=bool(item["malicious"]),
                family=item.get("family"),
                expected_parent=item.get("expected_parent"),
            )
            for item in data
        ]
