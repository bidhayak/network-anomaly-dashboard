"""One reproducible analysis pipeline shared by the CLI and dashboard."""

from dataclasses import dataclass
import hashlib
import importlib.metadata
import platform

import pandas as pd

from . import __version__
from .detectors import DetectorConfig, DetectorSuite
from .evaluation import evaluate_scored
from .features import aggregate_windows, temporal_split


@dataclass
class Experiment:
    windows: pd.DataFrame
    scored: pd.DataFrame
    evaluation: dict
    manifest: dict


def run_experiment(flows, config=None, frequency="5min", bootstrap=200, provenance="user_supplied"):
    config = config or DetectorConfig()
    windows = aggregate_windows(flows, frequency)
    split = temporal_split(windows)
    model = DetectorSuite(config).fit(split.reference, split.calibration)
    scored = model.score(split.test)
    evaluation = evaluate_scored(scored, bootstrap=bootstrap, seed=config.seed)
    canonical = flows.to_csv(index=False, date_format="%Y-%m-%dT%H:%M:%S.%f%z").encode()
    manifest = {"project_version": __version__, "provenance": provenance,
                "validated_data_sha256": hashlib.sha256(canonical).hexdigest(),
                "window_frequency": frequency, "aggregation": "all flows attributed to their start-time window",
                "partitions": split.manifest, "detector": model.manifest,
                "python": platform.python_version(),
                "packages": {name: importlib.metadata.version(name) for name in ["numpy", "pandas", "scikit-learn", "streamlit", "plotly"]},
                "label_policy": "labels used only for evaluation, never fitting or threshold calibration",
                "bootstrap_resamples": bootstrap}
    return Experiment(windows, scored, evaluation, manifest)
