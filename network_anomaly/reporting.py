"""Portable report bundles with formula-safe CSV and optional source masking."""

import io
import json
import zipfile

from .evaluation import METHODS


def json_bytes(value):
    return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode()


def csv_bytes(frame):
    safe = frame.copy()
    for column in safe.select_dtypes(include=["object", "string"]).columns:
        safe[column] = safe[column].map(lambda value: "'" + value if isinstance(value, str) and value.startswith(("=", "+", "-", "@")) else value)
    return safe.to_csv(index=False).encode("utf-8")


def metric_table(evaluation):
    import pandas as pd
    rows = []
    for method, name in METHODS.items():
        result = evaluation["methods"][method]
        rows.append({"method": name, **(result["metrics"] or {}),
                     "alerts_per_1000_windows": result["alerts_per_1000_windows"]})
    return pd.DataFrame(rows)


def export_bundle(experiment, include_source_ips=False):
    predictions = experiment.scored.copy()
    if not include_source_ips:
        mapping = {address: f"host_{index:03d}" for index, address in enumerate(sorted(predictions.src_ip.unique()), 1)}
        predictions["src_ip"] = predictions.src_ip.map(mapping)
        predictions["window_id"] = predictions.window_start.astype(str) + "|" + predictions.src_ip
    manifest = {**experiment.manifest, "source_addresses_in_export": include_source_ips}
    summary = (
        "# Network anomaly analysis\n\n"
        f"Data provenance: {manifest['provenance']}\n\n"
        "Metrics use only the held-out test interval. See manifest.json for reference/calibration/test boundaries, "
        "feature definitions, thresholds, seed, environment, and input fingerprint.\n\n"
        "Rule explanations identify exact conditions. Baseline context describes unusual measurements and is not "
        "a causal explanation of Isolation Forest. Similarity to an injected scenario is not evidence of compromise.\n\n"
        "Source addresses are replaced by report-local host identifiers unless explicitly included.\n"
    )
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("predictions.csv", csv_bytes(predictions))
        archive.writestr("metrics.csv", csv_bytes(metric_table(experiment.evaluation)))
        archive.writestr("metrics.json", json_bytes(experiment.evaluation))
        archive.writestr("manifest.json", json_bytes(manifest))
        archive.writestr("README.md", summary)
    return output.getvalue()
