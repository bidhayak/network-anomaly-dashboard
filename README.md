# Network Traffic Anomaly Dashboard

[![Checks](https://github.com/bidhayak/network-anomaly-dashboard/actions/workflows/checks.yml/badge.svg)](https://github.com/bidhayak/network-anomaly-dashboard/actions/workflows/checks.yml)

**Bidhayak Baral** · Explainable network analysis and reproducible research baselines.

Upload flow logs, explore traffic patterns, inspect explainable alerts, and compare detectors on a held-out interval. Includes deterministic simulations, a separate UNSW-NB15 benchmark, and measured limitations.

![Running dashboard](docs/images/dashboard-overview.jpg)

## Run on Windows

Use Python 3.11 or 3.12. From this repository:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open the localhost URL printed by Streamlit, normally `http://localhost:8501`. The simulated example loads immediately. Select a detector, inspect alerts, and download the report.

## Run on macOS or Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-lock.txt
python -m pip install --no-deps -e .
python -m streamlit run app.py
```

The lockfile records the environment used for the committed measurements. For development, `pip install -e ".[dev]"` resolves within the ranges in `pyproject.toml`.

## Features

- Validated canonical CSV and headered/headerless AWS VPC logs, with rejected-row diagnostics.
- Source-host traffic charts, alert filtering, and descriptive explanations.
- Fixed rules, robust statistics, and Isolation Forest with separate reference/calibration/test periods.
- Precision, recall, F1, false-positive rate, average precision, ROC-AUC, and temporal-block intervals where labels permit.
- Portable ZIP reports containing predictions, metrics, thresholds, versions, seeds, and data fingerprints.
- Source IP fields replaced with report-local host IDs by default, with explicit opt-in for original addresses.

Uploads stay in the local Streamlit session; the app does not write them to disk or send them to external analysis APIs. Review downloaded reports before sharing. This is retrospective flow analysis, not a packet sensor or automatic blocking system.

![Traffic and alert views](docs/images/traffic-analysis.jpg)

## Input formats

```csv
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,bytes,packets,action
2026-01-05T08:00:00Z,10.0.1.1,192.0.2.1,31000,443,TCP,7200,8,ACCEPT
```

Timestamps are interpreted in UTC. Protocol accepts an IANA number or TCP/UDP/ICMP/ICMPV6; action is ACCEPT/REJECT. Ports/counts must be valid nonnegative integers. Optional `duration_seconds` defaults to zero only when its column is absent; invalid provided values are rejected. Optional `label` accepts 0/1 or benign/normal/attack/anomaly. Missing labels stay unknown; a window is labeled only when all its flow labels are present.

Limit: **20 MiB / 100,000 rows**. Analysis needs eight distinct time buckets, 12 reference host windows, and four calibration host windows. The tiny [AWS fixture](examples/aws_vpc_flow.log) demonstrates parsing only; use a longer capture for modeling.

The [simulated example](examples/demo_flows.csv) has 6,500 flows, 12 hosts, and six hours of background and injected scenarios. It is not a real attack capture. IPs, timestamps, labels, and scenario names are excluded from model input. Flows are attributed to start-time buckets; capture-boundary buckets can be partial.

## Reproduce experiments

With the environment active, or using its Python executable:

```bash
python -m network_anomaly.cli demo --output examples/demo_flows.csv --seed 42
python -m network_anomaly.cli analyze --output outputs/analysis --bootstrap 200
python -m network_anomaly.cli analyze --input your_flows.csv --output outputs/your_run
python -m network_anomaly.cli study --seeds 42,43,44,45,46 --output outputs/study --bootstrap 100
```

The simulation study uses five seeds with ordinary background and a threefold test-period byte shift. For the **separate flow-level historical benchmark**:

```bash
python scripts/download_unsw.py
python -m network_anomaly.benchmark
python scripts/plot_results.py
```

Read [dataset provenance and terms](data/DATA_SOURCES.md). Downloads use a pinned mirror revision and SHA-256 hashes; its file-name reversal is explicitly mapped. External datasets and private reports are ignored by Git.

## Measured results

![Measured baseline comparison](docs/images/benchmark-comparison.png)

Read the [experiment report](docs/experiment-report.md), [protocol](docs/research-plan.md), and [machine-readable results](docs/results/).

The simulation favors rules aligned with its injected scenarios. In the UNSW experiment, the fixed 5% calibration budget produced low attack recall (roughly 5–6% median for these baselines). This limitation is reported alongside ranking metrics. Neither result establishes production detection performance.

This is a reproducible research **prototype**, not a completed PhD contribution or proof that an alert means compromise. Rules provide exact conditions; robust deviations are descriptive context rather than causal Isolation Forest attributions.

## Tests and structure

```bash
python -m ruff check app.py network_anomaly tests scripts
python -m pytest --cov=network_anomaly --cov-report=term-missing
```

CI runs on Linux with Python 3.11/3.12. Tests cover malformed files, AWS records, unknown labels, leakage, deterministic scores, metrics, report masking, CLI round trips, and dashboard interactions.

| Location | Purpose |
| --- | --- |
| `app.py` | Uploads, charts, investigation, and downloads |
| `network_anomaly/schema.py` | Bounded parsing and row validation |
| `features.py`, `detectors.py` | Time buckets, feature allowlist, detectors, calibration |
| `evaluation.py`, `experiment.py` | Metrics, temporal resampling, shared pipeline |
| `reporting.py`, `cli.py` | Reports and reproducible commands |
| `benchmark.py` | Separate UNSW tabular protocol |
| `scripts/`, `docs/` | Data provenance, figures, measurements, and limitations |

Dataset attribution is maintained in [DATA_SOURCES.md](data/DATA_SOURCES.md). No software license has been selected; public source availability alone does not grant reuse rights.
