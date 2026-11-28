"""Interpretable rules and two separately calibrated anomaly baselines."""

from dataclasses import asdict, dataclass

import numpy as np
from sklearn.ensemble import IsolationForest

from .features import FEATURES, LOG_FEATURES, feature_matrix


@dataclass(frozen=True)
class DetectorConfig:
    target_fpr: float = 0.05
    seed: int = 42
    trees: int = 200
    reject_count: int = 12
    distinct_ports: int = 15
    distinct_destinations: int = 15
    large_transfer_bytes: int = 100_000_000

    def __post_init__(self):
        if not 0.001 <= self.target_fpr <= 0.5 or not 10 <= self.trees <= 1000:
            raise ValueError("Use a calibration tail budget between 0.001 and 0.5 and 10–1,000 trees.")
        if min(self.reject_count, self.distinct_ports, self.distinct_destinations, self.large_transfer_bytes) < 1:
            raise ValueError("All rule thresholds must be positive.")


class DetectorSuite:
    def __init__(self, config=None):
        self.config = config or DetectorConfig()
        self.fitted = False

    def fit(self, reference, calibration):
        if len(reference) < 12 or len(calibration) < 4:
            raise ValueError("At least 12 reference and four calibration rows are required.")
        reference_matrix = feature_matrix(reference).to_numpy()
        self.center = np.median(reference_matrix, axis=0)
        mad = np.median(np.abs(reference_matrix - self.center), axis=0) * 1.4826
        spread = (np.quantile(reference_matrix, 0.75, axis=0) - np.quantile(reference_matrix, 0.25, axis=0)) / 1.349
        self.scale = np.maximum(np.where(mad > 1e-8, mad, spread), 0.1)
        self.model = IsolationForest(n_estimators=self.config.trees, max_samples="auto", contamination="auto",
                                     random_state=self.config.seed, n_jobs=1)
        self.model.fit(reference_matrix)
        calibration_matrix = feature_matrix(calibration).to_numpy()
        statistical = self._deviations(calibration_matrix).max(axis=1)
        isolation = -self.model.score_samples(calibration_matrix)
        self.thresholds = {
            "statistical": float(np.quantile(statistical, 1 - self.config.target_fpr, method="higher")),
            "isolation": float(np.quantile(isolation, 1 - self.config.target_fpr, method="higher")),
        }
        self.calibration_alert_rates = {
            "statistical": float(np.mean(statistical > self.thresholds["statistical"])),
            "isolation": float(np.mean(isolation > self.thresholds["isolation"])),
        }
        self.reference_rows, self.calibration_rows = len(reference), len(calibration)
        self.fitted = True
        return self

    def _deviations(self, matrix):
        return np.maximum((matrix - self.center) / self.scale, 0)

    @property
    def manifest(self):
        if not self.fitted:
            raise ValueError("Fit the suite before requesting its manifest.")
        return {"config": asdict(self.config), "features": FEATURES, "log1p_features": LOG_FEATURES,
                "thresholds": self.thresholds, "reference_rows": self.reference_rows,
                "calibration_rows": self.calibration_rows,
                "calibration_alert_rates": self.calibration_alert_rates,
                "threshold_policy": "strict score > unlabeled calibration quantile; higher scores are more unusual",
                "explanation_policy": "Rules are exact; baseline deviations are descriptive context, not causal Isolation Forest attributions."}

    def score(self, windows):
        if not self.fitted:
            raise ValueError("Fit the suite on reference and calibration data before scoring.")
        output = windows.copy()
        matrix = feature_matrix(windows).to_numpy()
        deviations = self._deviations(matrix)
        flags = {
            f"At least {self.config.reject_count} rejected flows": windows.reject_count >= self.config.reject_count,
            f"At least {self.config.distinct_ports} destination ports": windows.unique_dst_ports >= self.config.distinct_ports,
            f"At least {self.config.distinct_destinations} destination IPs": windows.unique_dst_ips >= self.config.distinct_destinations,
            f"At least {self.config.large_transfer_bytes:,} bytes transferred": windows.total_bytes >= self.config.large_transfer_bytes,
        }
        flag_matrix = np.column_stack([mask.to_numpy() for mask in flags.values()])
        output["rule_score"] = flag_matrix.sum(axis=1) / len(flags)
        output["rule_alert"] = flag_matrix.any(axis=1)
        output["rule_reasons"] = ["; ".join(name for name, active in zip(flags, row) if active) or "No rule triggered"
                                  for row in flag_matrix]
        output["statistical_score"] = deviations.max(axis=1)
        output["isolation_score"] = -self.model.score_samples(matrix)
        for method in self.thresholds:
            output[method + "_alert"] = output[method + "_score"] > self.thresholds[method]
        contexts = []
        for row_index, values in enumerate(deviations):
            parts = []
            for index in np.argsort(-values, kind="stable")[:2]:
                name = FEATURES[index]
                median = np.expm1(self.center[index]) if name in LOG_FEATURES else self.center[index]
                parts.append(f"{name}={windows.iloc[row_index][name]:.3g}; reference median={median:.3g}; positive robust deviation={values[index]:.2f}")
            contexts.append(" | ".join(parts))
        output["baseline_context"] = contexts
        return output
