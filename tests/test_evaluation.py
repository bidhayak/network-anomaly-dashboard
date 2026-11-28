import io
import json
import zipfile

import numpy as np
import pandas as pd
import pytest

from network_anomaly.detectors import DetectorConfig
from network_anomaly.evaluation import evaluate_scored, metrics_for
from network_anomaly.experiment import run_experiment
from network_anomaly.reporting import csv_bytes, export_bundle
from network_anomaly.schema import validate_frame
from network_anomaly.synthetic import make_demo


def test_metric_arithmetic_and_undefined_values():
    result = metrics_for([1, 1, 0, 0], [1, 0, 1, 0], [0.9, 0.3, 0.8, 0.1])
    assert result["precision"] == result["recall"] == result["f1"] == result["false_positive_rate"] == 0.5
    single = metrics_for([0, 0], [0, 0], [0.1, 0.2])
    assert single["precision"] is None and single["recall"] is None
    assert single["average_precision"] is None and single["roc_auc"] is None


@pytest.mark.parametrize("labels,scores", [([0, 2], [0.1, 0.2]), ([0, 1], [0.1, np.nan])])
def test_metrics_reject_invalid_inputs(labels, scores):
    with pytest.raises(ValueError):
        metrics_for(labels, [0, 1], scores)


@pytest.fixture(scope="module")
def experiment():
    return run_experiment(validate_frame(make_demo()).flows, DetectorConfig(trees=20), bootstrap=10, provenance="synthetic")


def test_block_bootstrap_reproducible(experiment):
    first = evaluate_scored(experiment.scored, bootstrap=15, seed=42)
    second = evaluate_scored(experiment.scored, bootstrap=15, seed=42)
    assert first == second
    interval = first["methods"]["rule"]["intervals"]["recall"]
    assert 0 <= interval["lower"] <= interval["upper"] <= 1


def test_unlabeled_data_has_no_fabricated_performance(experiment):
    scored = experiment.scored.assign(label=pd.NA)
    result = evaluate_scored(scored, bootstrap=0)
    assert result["labeled_rows"] == 0
    assert result["methods"]["isolation"]["metrics"] is None


def test_export_masks_source_ids_and_has_finite_json(experiment):
    with zipfile.ZipFile(io.BytesIO(export_bundle(experiment))) as archive:
        assert len(archive.namelist()) == 5
        predictions = archive.read("predictions.csv").decode()
        assert "10.0.1." not in predictions
        assert "host_" in predictions
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["source_addresses_in_export"] is False
        assert manifest["detector"]["features"]


def test_formula_safe_csv():
    output = csv_bytes(pd.DataFrame({"value": ["=HYPERLINK(1)", "@SUM(2)", "normal"]})).decode()
    assert "'=HYPERLINK" in output and "'@SUM" in output
