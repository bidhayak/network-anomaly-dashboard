"""Retrospective source-host windows and disjoint temporal partitions."""

from dataclasses import dataclass

import numpy as np
import pandas as pd

FEATURES = ["flow_count", "total_bytes", "total_packets", "reject_count", "reject_rate",
            "unique_dst_ports", "unique_dst_ips", "bytes_per_flow", "mean_duration"]
LOG_FEATURES = [name for name in FEATURES if name != "reject_rate"]


def aggregate_windows(flows, frequency="5min"):
    if frequency not in {"1min", "5min", "15min", "30min"}:
        raise ValueError("Choose a 1, 5, 15, or 30 minute aggregation window.")
    data = flows.copy()
    data["window_start"] = data.timestamp.dt.floor(frequency)
    data["rejected"] = data.action.eq("REJECT").astype(int)
    data["bytes"] = data["bytes"].astype(float)
    data["packets"] = data["packets"].astype(float)
    grouped = data.groupby(["window_start", "src_ip"], sort=True, observed=True)
    result = grouped.agg(flow_count=("bytes", "size"), total_bytes=("bytes", "sum"),
                         total_packets=("packets", "sum"), reject_count=("rejected", "sum"),
                         unique_dst_ports=("dst_port", "nunique"), unique_dst_ips=("dst_ip", "nunique"),
                         mean_duration=("duration_seconds", "mean"))
    result["reject_rate"] = result.reject_count / result.flow_count
    result["bytes_per_flow"] = result.total_bytes / result.flow_count
    labels = grouped.label.agg(["max", "count", "size"])
    result["label"] = labels["max"].where(labels["count"] == labels["size"]).astype("Int64")
    if "scenario" in data:
        def describe(series):
            values = sorted(set(series.astype(str)) - {"background", "benign_backup"})
            return ", ".join(values) if values else "background"
        result["scenario"] = grouped.scenario.agg(describe)
    result = result.reset_index()
    result["window_end"] = result.window_start + pd.Timedelta(frequency)
    result["window_id"] = result.window_start.astype(str) + "|" + result.src_ip
    return result


def feature_matrix(windows):
    """Exclude all identifiers, labels, scenario names, and timestamps by allowlist."""
    values = windows[FEATURES].astype(float).copy()
    if not np.isfinite(values.to_numpy()).all() or (values < 0).any().any():
        raise ValueError("Model features must be finite and nonnegative.")
    values[LOG_FEATURES] = np.log1p(values[LOG_FEATURES])
    return values


@dataclass
class TemporalSplit:
    reference: pd.DataFrame
    calibration: pd.DataFrame
    test: pd.DataFrame

    @property
    def manifest(self):
        return {name: {"rows": len(frame), "start": frame.window_start.min().isoformat(),
                       "end": frame.window_end.max().isoformat()}
                for name, frame in [("reference", self.reference), ("calibration", self.calibration), ("test", self.test)]}


def temporal_split(windows):
    stamps = np.sort(windows.window_start.unique())
    if len(stamps) < 8:
        raise ValueError("At least eight distinct time windows are required for reference/calibration/test separation.")
    fit_end = len(stamps) // 2
    calibration_end = len(stamps) * 3 // 4
    split = TemporalSplit(windows[windows.window_start.isin(stamps[:fit_end])].copy(),
                          windows[windows.window_start.isin(stamps[fit_end:calibration_end])].copy(),
                          windows[windows.window_start.isin(stamps[calibration_end:])].copy())
    if len(split.reference) < 12 or len(split.calibration) < 4:
        raise ValueError("Provide at least 12 reference and four calibration source-host windows.")
    return split
