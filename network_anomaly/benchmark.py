"""Separate flow-level UNSW-NB15 experiment; never invent host/time fields."""

import argparse
import hashlib
import importlib.metadata
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

from .evaluation import metrics_for
from .reporting import csv_bytes, json_bytes

UNSW_FEATURES = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sload", "dload", "smean", "dmean"]


def prepare_numeric(frame):
    missing = set(UNSW_FEATURES + ["label"]) - set(frame.columns)
    if missing:
        raise ValueError("Missing UNSW columns: " + ", ".join(sorted(missing)))
    values = frame[UNSW_FEATURES].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=float)
    labels = pd.to_numeric(frame.label, errors="coerce").to_numpy()
    if not np.isfinite(values).all() or (values < 0).any() or not np.isin(labels, [0, 1]).all():
        raise ValueError("UNSW features must be finite/nonnegative and labels must be binary.")
    return np.log1p(values), labels.astype(int)


def run_benchmark(train, test, seeds=(42, 43, 44), budget=0.05, trees=200):
    if not 0 < budget < 1 or len(train) < 20:
        raise ValueError("Provide at least 20 training rows and a budget in (0,1).")
    train_values, train_labels = prepare_numeric(train)
    test_values, test_labels = prepare_numeric(test)
    normal = np.flatnonzero(train_labels == 0)
    if len(normal) < 16:
        raise ValueError("At least 16 known-normal training rows are required.")
    # Inspect full original feature overlaps; never use identities/attack types for modeling.
    common = sorted((set(train.columns) & set(test.columns)) - {"id", "label", "attack_cat"})
    reference_hashes = set(pd.util.hash_pandas_object(train[common], index=False).tolist())
    overlaps = pd.util.hash_pandas_object(test[common], index=False).isin(reference_hashes).to_numpy()
    results = []
    for seed in seeds:
        fit_indices, calibration_indices = train_test_split(normal, test_size=0.25, random_state=seed)
        reference, calibration = train_values[fit_indices], train_values[calibration_indices]
        center = np.median(reference, axis=0)
        mad = np.median(np.abs(reference - center), axis=0) * 1.4826
        iqr = (np.quantile(reference, 0.75, axis=0) - np.quantile(reference, 0.25, axis=0)) / 1.349
        scale = np.maximum(np.where(mad > 1e-8, mad, iqr), 0.1)
        model = IsolationForest(n_estimators=trees, random_state=seed, max_samples="auto", n_jobs=1)
        model.fit(reference)
        scores = {
            "Robust statistics": (np.maximum((calibration - center) / scale, 0).max(axis=1),
                                  np.maximum((test_values - center) / scale, 0).max(axis=1)),
            "Isolation Forest": (-model.score_samples(calibration), -model.score_samples(test_values)),
        }
        for method, (calibration_scores, test_scores) in scores.items():
            threshold = float(np.quantile(calibration_scores, 1 - budget, method="higher"))
            metrics = metrics_for(test_labels, test_scores > threshold, test_scores)
            unique_metrics = metrics_for(test_labels[~overlaps], (test_scores > threshold)[~overlaps], test_scores[~overlaps]) if (~overlaps).any() else None
            results.append({"seed": seed, "method": method, "threshold": threshold, **metrics,
                            "calibration_alert_rate": float(np.mean(calibration_scores > threshold)),
                            "reference_rows": len(reference), "calibration_rows": len(calibration),
                            "nonoverlapping_test_metrics": unique_metrics})
    manifest = {"dataset": "UNSW-NB15 named partition benchmark", "unit": "individual network flow",
                "protocol": "known-normal training rows randomly separated into 75% reference and 25% calibration; original test partition held out",
                "training_labels_used": "Only to select known-normal reference/calibration rows; this is a semi-supervised baseline experiment.",
                "test_labels_used": "Only to calculate final metrics", "features": UNSW_FEATURES,
                "excluded_features": ["id", "label", "attack_cat", "all categorical and other unselected numeric columns"],
                "train_rows": len(train), "test_rows": len(test), "train_normal_rows": len(normal),
                "test_positive_rows": int(test_labels.sum()), "test_rows_matching_full_training_features": int(overlaps.sum()),
                "duplicate_policy": "Retain original test partition for primary metrics; also report test rows with no full-feature match in training.",
                "calibration_budget": budget, "trees": trees, "seeds": list(seeds),
                "scikit_learn": importlib.metadata.version("scikit-learn"),
                "limitations": ["This tabular protocol is not a temporal host-window experiment.",
                                "Dataset is a historical laboratory benchmark, not evidence of current production performance.",
                                "Mirror checksums establish reproducibility, not an independent chain of custody to the authors.",
                                "Three seeds vary the normal-row calibration split and forest; they are not independent datasets."]}
    return results, manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, default=Path("data/external/unsw/train.csv"))
    parser.add_argument("--test", type=Path, default=Path("data/external/unsw/test.csv"))
    parser.add_argument("--output", type=Path, default=Path("outputs/unsw"))
    args = parser.parse_args(argv)
    train, test = pd.read_csv(args.train), pd.read_csv(args.test)
    if len(train) != 175341 or len(test) != 82332:
        raise SystemExit("Unexpected partition sizes. Expected training=175341 and testing=82332; inspect source mapping.")
    results, manifest = run_benchmark(train, test)
    manifest["source_sha256"] = {"train": hashlib.sha256(args.train.read_bytes()).hexdigest(),
                               "test": hashlib.sha256(args.test.read_bytes()).hexdigest()}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "results.json").write_bytes(json_bytes({"manifest": manifest, "results": results}))
    flat = [{key: value for key, value in row.items() if key != "nonoverlapping_test_metrics"} for row in results]
    (args.output / "summary.csv").write_bytes(csv_bytes(pd.DataFrame(flat)))
    print(pd.DataFrame(flat)[["seed", "method", "precision", "recall", "false_positive_rate", "average_precision"]].to_string(index=False))
    print(f"Full-feature overlap rows in original test: {manifest['test_rows_matching_full_training_features']}")


if __name__ == "__main__":
    main()
