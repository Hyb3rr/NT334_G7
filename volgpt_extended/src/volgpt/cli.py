from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .pipeline import VolGPTPipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="volgpt", description="volGPT extended pipeline")
    subparsers = parser.add_subparsers(dest="command", required=True)

    collect = subparsers.add_parser("collect", help="Run Volatility plugins and save JSON")
    collect.add_argument("--memory", required=True, type=Path, help="Path to memory dump")
    collect.add_argument("--out", required=True, type=Path, help="Collected output JSON")
    collect.add_argument(
        "--plugins",
        default=None,
        help="Optional plugin map: alias=windows.pslist.PsList,alias2=windows.vadinfo.VadInfo",
    )

    triage = subparsers.add_parser("triage", help="Run LLM triage from collected JSON")
    triage.add_argument("--dump-id", required=True)
    triage.add_argument("--input", required=True, type=Path, help="Collected Volatility JSON")
    triage.add_argument("--out", required=True, type=Path, help="Triage report JSON")
    triage.add_argument("--ground-truth", type=Path, default=None, help="Optional ground truth")
    triage.add_argument(
        "--model-specs",
        default=None,
        help="Optional model list: provider:model,provider:model",
    )

    evaluate = subparsers.add_parser("evaluate", help="Evaluate triage report against ground truth")
    evaluate.add_argument("--report", required=True, type=Path)
    evaluate.add_argument("--ground-truth", required=True, type=Path)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if getattr(args, "plugins", None):
        os.environ["VOLGPT_PLUGINS"] = args.plugins
    if getattr(args, "model_specs", None):
        os.environ["VOLGPT_MODEL_SPECS"] = args.model_specs

    pipeline = VolGPTPipeline()

    if args.command == "collect":
        output = pipeline.collect(args.memory, args.out)
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return

    if args.command == "triage":
        output = pipeline.triage_from_file(
            dump_id=args.dump_id,
            collected_json_file=args.input,
            output_file=args.out,
            ground_truth_file=args.ground_truth,
        )
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return

    if args.command == "evaluate":
        output = pipeline.evaluate(args.report, args.ground_truth)
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return


if __name__ == "__main__":
    main()
