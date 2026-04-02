from pathlib import Path

from volgpt.pipeline import VolGPTPipeline


def test_end_to_end_mock(tmp_path: Path):
    root = Path(__file__).resolve().parents[1]
    input_json = root / "data" / "sample_collected.json"
    ground_truth = root / "data" / "sample_ground_truth.json"
    triage_out = tmp_path / "triage.json"

    pipeline = VolGPTPipeline()
    triage = pipeline.triage_from_file(
        dump_id="sample-dump",
        collected_json_file=input_json,
        output_file=triage_out,
        ground_truth_file=ground_truth,
    )

    assert triage["dump_id"] == "sample-dump"
    assert len(triage["findings"]) == 4

    result = pipeline.evaluate(triage_out, ground_truth)
    assert result["accuracy"] >= 0.75
    assert result["recall"] >= 0.5
