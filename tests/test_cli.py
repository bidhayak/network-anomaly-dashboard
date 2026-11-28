import io
import zipfile

import pytest

from network_anomaly.cli import main
from network_anomaly.schema import FlowValidationError, load_flows


def test_cli_demo_then_file_analysis_creates_a_valid_report(tmp_path):
    source = tmp_path / "demo.csv"
    output = tmp_path / "analysis"
    assert main(["demo", "--output", str(source), "--seed", "52"]) == 0
    assert len(load_flows(source.read_bytes()).flows) > 1000
    assert main(["analyze", "--input", str(source), "--output", str(output), "--bootstrap", "0"]) == 0
    with zipfile.ZipFile(io.BytesIO((output / "report.zip").read_bytes())) as archive:
        assert "manifest.json" in archive.namelist()
        assert "10.0.1." not in archive.read("predictions.csv").decode()


def test_cli_rejects_a_file_with_no_supported_schema(tmp_path):
    source = tmp_path / "bad.csv"
    source.write_text("wrong,header\n1,2\n")
    with pytest.raises(FlowValidationError, match="Missing"):
        main(["analyze", "--input", str(source), "--output", str(tmp_path / "run")])
