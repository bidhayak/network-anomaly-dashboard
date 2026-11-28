import numpy as np
import pandas as pd
import pytest

from network_anomaly.features import FEATURES, aggregate_windows, feature_matrix, temporal_split
from network_anomaly.schema import validate_frame
from network_anomaly.synthetic import make_demo


def test_generator_reproducible_and_has_no_baseline_attacks():
    first = make_demo()
    pd.testing.assert_frame_equal(first, make_demo())
    assert first.loc[first.timestamp < first.timestamp.min().floor("5min") + pd.Timedelta(minutes=270), "label"].eq(0).all()
    assert first.label.eq(1).any()


def test_partition_keeps_all_hosts_and_windows_disjoint():
    windows = aggregate_windows(validate_frame(make_demo()).flows)
    split = temporal_split(windows)
    assert split.reference.window_end.max() <= split.calibration.window_start.min()
    assert split.calibration.window_end.max() <= split.test.window_start.min()
    assert len(split.reference) + len(split.calibration) + len(split.test) == len(windows)
    assert not set(split.reference.window_id) & set(split.test.window_id)


def test_labels_and_identifiers_never_enter_features():
    windows = aggregate_windows(validate_frame(make_demo()).flows)
    original = feature_matrix(windows)
    windows["label"] = 1 - windows.label
    windows["scenario"] = "arbitrary"
    windows["src_ip"] = "another-id"
    pd.testing.assert_frame_equal(original, feature_matrix(windows))
    assert list(original.columns) == FEATURES


def test_unknown_flow_label_preserves_unknown_window_label():
    data = validate_frame(make_demo()).flows
    first = data.iloc[0]
    data.loc[(data.src_ip == first.src_ip) & (data.timestamp.dt.floor("5min") == first.timestamp.floor("5min")), "label"] = pd.NA
    windows = aggregate_windows(data)
    assert windows.loc[windows.src_ip.eq(first.src_ip) & windows.window_start.eq(first.timestamp.floor("5min")), "label"].isna().all()


def test_too_short_a_capture_and_nonfinite_features_fail():
    windows = aggregate_windows(validate_frame(make_demo()).flows)
    with pytest.raises(ValueError, match="eight"):
        temporal_split(windows.iloc[:12])
    windows.loc[0, "total_bytes"] = np.inf
    with pytest.raises(ValueError, match="finite"):
        feature_matrix(windows)
