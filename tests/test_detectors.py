import numpy as np
import pandas as pd
import pytest

from network_anomaly.detectors import DetectorConfig, DetectorSuite
from network_anomaly.features import aggregate_windows, temporal_split
from network_anomaly.schema import validate_frame
from network_anomaly.synthetic import make_demo


@pytest.fixture(scope="module")
def split():
    return temporal_split(aggregate_windows(validate_frame(make_demo()).flows))


def test_scores_are_reproducible_and_thresholds_ignore_test_labels(split):
    first = DetectorSuite(DetectorConfig(trees=30)).fit(split.reference, split.calibration)
    second = DetectorSuite(DetectorConfig(trees=30)).fit(split.reference, split.calibration)
    expected = first.score(split.test)
    changed = split.test.assign(label=1 - split.test.label, scenario="changed")
    actual = second.score(changed)
    np.testing.assert_allclose(expected.isolation_score, actual.isolation_score)
    assert first.thresholds == second.thresholds
    assert first.calibration_alert_rates["isolation"] <= 0.05


def test_rules_explain_injected_activity(split):
    scored = DetectorSuite(DetectorConfig(trees=20)).fit(split.reference, split.calibration).score(split.test)
    attacks = scored[scored.label.eq(1)]
    assert attacks.rule_alert.all()
    assert attacks.rule_reasons.str.contains("At least").all()
    assert np.isfinite(scored.statistical_score).all()
    assert scored.isolation_score.between(0, 1).all()


def test_scoring_future_outlier_does_not_refit(split):
    model = DetectorSuite(DetectorConfig(trees=20)).fit(split.reference, split.calibration)
    previous = dict(model.thresholds)
    extreme = split.test.copy()
    extreme.loc[extreme.index[0], "total_bytes"] = 1e15
    model.score(extreme)
    assert model.thresholds == previous


def test_constant_reference_features_are_finite(split):
    reference = split.reference.copy()
    reference["total_bytes"] = 0
    scored = DetectorSuite(DetectorConfig(trees=10)).fit(reference, split.calibration).score(split.test)
    assert np.isfinite(scored.statistical_score).all()


def test_invalid_config_and_unfitted_model(split):
    with pytest.raises(ValueError):
        DetectorConfig(target_fpr=0)
    with pytest.raises(ValueError, match="Fit"):
        DetectorSuite().score(split.test)


def test_scoring_never_mutates_input(split):
    original = split.test.copy(deep=True)
    DetectorSuite(DetectorConfig(trees=10)).fit(split.reference, split.calibration).score(split.test)
    pd.testing.assert_frame_equal(original, split.test)
