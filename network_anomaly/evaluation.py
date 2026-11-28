"""Held-out metrics with time-block resampling and explicit undefined values."""

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

METHODS = {"rule": "Fixed rules", "statistical": "Robust statistics", "isolation": "Isolation Forest"}


def metrics_for(labels, alerts, scores):
    labels = np.asarray(labels, dtype=int)
    alerts = np.asarray(alerts, dtype=bool)
    scores = np.asarray(scores, dtype=float)
    if len(labels) != len(alerts) or len(labels) != len(scores) or not len(labels):
        raise ValueError("Metric arrays must have the same nonzero length.")
    if not np.isin(labels, [0, 1]).all() or not np.isfinite(scores).all():
        raise ValueError("Metrics require binary labels and finite anomaly scores.")
    tp = int(np.sum((labels == 1) & alerts))
    fp = int(np.sum((labels == 0) & alerts))
    tn = int(np.sum((labels == 0) & ~alerts))
    fn = int(np.sum((labels == 1) & ~alerts))

    def ratio(top, bottom):
        return float(top / bottom) if bottom else None

    two_classes = len(np.unique(labels)) == 2
    return {"true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn), "false_positive_rate": ratio(fp, fp + tn),
            "average_precision": float(average_precision_score(labels, scores)) if two_classes else None,
            "roc_auc": float(roc_auc_score(labels, scores)) if two_classes else None}


def evaluate_scored(scored, bootstrap=200, seed=42):
    if not 0 <= bootstrap <= 2000:
        raise ValueError("Use between zero and 2,000 bootstrap resamples.")
    labeled = scored[scored.label.notna()].reset_index(drop=True)
    summary = {"test_rows": len(scored), "labeled_rows": len(labeled),
               "unlabeled_rows": int(scored.label.isna().sum()), "methods": {},
               "interval_method": "95% percentile bootstrap resampling complete test time windows across all hosts",
               "bootstrap_requested": bootstrap, "bootstrap_seed": seed}
    keys = ["precision", "recall", "f1", "false_positive_rate", "average_precision", "roc_auc"]
    blocks = [np.flatnonzero(labeled.window_start.eq(value).to_numpy()) for value in labeled.window_start.unique()]
    rng = np.random.default_rng(seed)
    selections = [np.concatenate([blocks[i] for i in rng.integers(0, len(blocks), len(blocks))])
                  for _ in range(bootstrap)] if blocks else []
    for method, name in METHODS.items():
        record = {"name": name, "alerts_per_1000_windows": float(scored[method + "_alert"].mean() * 1000),
                  "metrics": None, "intervals": {}}
        if len(labeled):
            labels = labeled.label.to_numpy(dtype=int)
            alerts = labeled[method + "_alert"].to_numpy()
            scores = labeled[method + "_score"].to_numpy()
            record["metrics"] = metrics_for(labels, alerts, scores)
            values = {key: [] for key in keys}
            for selection in selections:
                metrics = metrics_for(labels[selection], alerts[selection], scores[selection])
                for key in keys:
                    if metrics[key] is not None:
                        values[key].append(metrics[key])
            for key, samples in values.items():
                if samples:
                    lower, upper = np.quantile(samples, [0.025, 0.975])
                    record["intervals"][key] = {"lower": float(lower), "upper": float(upper),
                                               "valid_resamples": len(samples)}
        summary["methods"][method] = record
    summary["notes"] = ["Undefined metrics are null, not zero.",
                        "Calibration budget is not a guaranteed false-positive rate under changing traffic.",
                        "Time-block intervals still assume test windows reasonably represent the target setting.",
                        "Synthetic labels describe simulated scenarios; they do not establish real attack detection."]
    return summary
