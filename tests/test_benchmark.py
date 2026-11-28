import numpy as np
import pandas as pd
import pytest

from network_anomaly.benchmark import UNSW_FEATURES, prepare_numeric, run_benchmark


def fixtures():
    rng = np.random.default_rng(42)
    train = pd.DataFrame(rng.exponential(size=(100, len(UNSW_FEATURES))), columns=UNSW_FEATURES)
    train["label"] = [0] * 80 + [1] * 20
    train["id"] = range(100)
    test = pd.DataFrame(rng.exponential(size=(40, len(UNSW_FEATURES))), columns=UNSW_FEATURES)
    test["label"] = [0] * 20 + [1] * 20
    test["id"] = range(40)
    return train, test


def test_benchmark_tracks_distinct_protocol_and_is_reproducible():
    train, test = fixtures()
    first, manifest = run_benchmark(train, test, seeds=(42,), trees=10)
    second, _ = run_benchmark(train, test, seeds=(42,), trees=10)
    assert first == second
    assert manifest["reference_rows"] if "reference_rows" in manifest else first[0]["reference_rows"] == 60
    assert "semi-supervised" in manifest["training_labels_used"]


def test_test_labels_cannot_change_thresholds():
    train, test = fixtures()
    first, _ = run_benchmark(train, test, seeds=(42,), trees=10)
    second, _ = run_benchmark(train, test.assign(label=1 - test.label, attack_cat="anything"), seeds=(42,), trees=10)
    assert [entry["threshold"] for entry in first] == [entry["threshold"] for entry in second]


def test_id_label_and_attack_category_are_not_features():
    train, _ = fixtures()
    values, _ = prepare_numeric(train)
    changed, _ = prepare_numeric(train.assign(id=999, label=1, attack_cat="Normal"))
    np.testing.assert_array_equal(values, changed)


def test_bad_numeric_values_fail():
    train, _ = fixtures()
    train.loc[0, "dur"] = np.inf
    with pytest.raises(ValueError):
        prepare_numeric(train)
