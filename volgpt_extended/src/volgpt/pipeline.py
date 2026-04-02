from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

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
        self.llm_config = llm_config or LLMConfig.from_env()
        self.client = build_client(self.llm_config)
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
        response = self.client.infer(SYSTEM_PROMPT, build_user_prompt(dump_id, payload))

        ground_truth = self._load_ground_truth(ground_truth_file) if ground_truth_file else []
        process_name_by_pid = {item.pid: item.process_name for item in evidence}
        report = self.triage_builder.from_llm_json(
            dump_id=dump_id,
            model=self.llm_config.model,
            response=response,
            process_name_by_pid=process_name_by_pid,
            ground_truth=ground_truth,
        )

        output = {
            "dump_id": report.dump_id,
            "model": report.model,
            "findings": [asdict(finding) for finding in report.findings],
            "raw_response": report.raw_response,
        }
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        return output

    def evaluate(self, triage_report_file: Path, ground_truth_file: Path) -> dict:
        report_data = json.loads(triage_report_file.read_text(encoding="utf-8"))
        report = self.triage_builder.from_llm_json(
            dump_id=report_data["dump_id"],
            model=report_data["model"],
            response={"findings": report_data.get("findings", [])},
            process_name_by_pid={
                int(item["pid"]): item.get("process_name", "unknown")
                for item in report_data.get("findings", [])
            },
            ground_truth=self._load_ground_truth(ground_truth_file),
        )
        result = self.evaluator.evaluate(report, self._load_ground_truth(ground_truth_file))
        return asdict(result)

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
