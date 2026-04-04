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
    assert triage["model"] == "ensemble-majority"
    assert len(triage["findings"]) == 4
    assert "model_reports" in triage
    assert len(triage["model_reports"]) >= 1

    result = pipeline.evaluate(triage_out, ground_truth)
    assert result["accuracy"] >= 0.75
    assert result["recall"] >= 0.5


def test_end_to_end_multi_model_mock(tmp_path: Path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    input_json = root / "data" / "sample_collected.json"
    triage_out = tmp_path / "triage_multi.json"

    monkeypatch.setenv("VOLGPT_MODEL_SPECS", "mock:rule-based-mock,mock:rule-based-mock-v2")

    pipeline = VolGPTPipeline()
    triage = pipeline.triage_from_file(
        dump_id="sample-dump",
        collected_json_file=input_json,
        output_file=triage_out,
        ground_truth_file=None,
    )

    assert triage["model"] == "ensemble-majority"
    assert len(triage["model_reports"]) == 2
    assert all("findings" in item for item in triage["model_reports"])
