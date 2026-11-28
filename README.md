# Network Traffic Anomaly Dashboard

**Bidhayak Baral** · Network operations and anomaly detection research prototype.

A local dashboard for validated network-flow uploads, explainable alerts, and reproducible comparisons of rule-based, robust statistical, and Isolation Forest detectors.

Development is in progress. Completed stages are recorded as meaningful commits. Synthetic demonstrations are separate from real-data evidence; this project does not establish doctoral novelty or production intrusion-detection performance.

## Intended workflow

1. Load a simulated example or upload a canonical CSV / AWS VPC flow log.
2. Inspect validation issues and five-minute source-host traffic summaries.
3. Fit on an earlier reference interval and calibrate thresholds on a separate interval.
4. Inspect later held-out alerts and explanations.
5. Export predictions, metrics, and a reproducibility manifest.

## Development

```bash
python -m venv .venv
# Activate the environment for your operating system.
python -m pip install -e ".[dev]"
```

Private network captures, external benchmark datasets, and generated user reports are excluded from version control.
