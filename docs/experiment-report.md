# Baseline experiments

Executed on Python 3.11.9 and scikit-learn 1.9.1. Exact versions are in `requirements-lock.txt`; configurations and fingerprints are under `docs/results/`.

## A. Simulated host windows

Five preselected seeds (42–46), two background conditions, 72 five-minute periods, and 12 simulated hosts. First 50% of timestamps are reference, next 25% calibration, final 25% test. A second condition triples ordinary test-period flow bytes while retaining the same injection construction.

Median across five seeds, ordinary background:

| Detector | Precision | Recall | False-positive rate | Average precision |
| --- | ---: | ---: | ---: | ---: |
| Fixed rules | 0.909 | 1.000 | 0.016 | 0.936 |
| Robust statistics | 0.846 | 0.733 | 0.029 | 0.876 |
| Isolation Forest | 0.727 | 0.733 | 0.049 | 0.761 |

With threefold background bytes, Isolation Forest median precision became 0.686 and false-positive rate 0.060. Other aggregate medians were unchanged at the shown precision. This is a narrow stress scenario, not comprehensive drift evaluation. Figure whiskers show interquartile ranges across seeds; individual-run confidence intervals resample complete test timestamps.

**Interpretation:** rule conditions overlap the generator's scenario construction, so strong rule results are unsurprising. Labels encode generator intent, not independent human judgments. These results test behavior under specified simulations, not real security effectiveness.

## B. UNSW-NB15 individual flows

Training: 175,341 rows, including 56,000 normal rows. Original test partition: 82,332 rows, including 45,332 attacks. Ten fixed numeric features are log-transformed. Training labels select normal rows, randomly split 75% reference / 25% calibration for each seed (42–44). No feature selection, model tuning, or threshold optimization uses test labels. Scores greater than the 95th calibration quantile trigger alerts.

This is a separate **semi-supervised, flow-level** experiment. It does not invent IPs/timestamps or claim to follow the dashboard's temporal host-window protocol. Files came from a pinned mirror; its provenance limitations are documented.

Median across three seeds:

| Detector | Precision | Recall | False-positive rate | Average precision |
| --- | ---: | ---: | ---: | ---: |
| Robust statistics | 0.571 | 0.053 | 0.049 | 0.533 |
| Isolation Forest | 0.589 | 0.057 | 0.047 | 0.734 |

**Interpretation:** both operating points miss most attacks. Isolation Forest's stronger average precision does not repair its low recall at this threshold. Average precision also depends on test prevalence and must not be transferred directly to a different deployment prevalence.

There are **8,541 test rows matching full original training features**, excluding IDs and labels. Primary metrics retain the original partition; JSON includes supplementary metrics excluding matches. This check does not establish independence of the remaining flows or prove identical packet captures.

## Next research steps

Reproduce from recorded hashes and configurations. Before claiming an improvement, predeclare the new protocol and reserve genuinely unseen evaluation data. Study deployment prevalence, contaminated references, operating-budget sensitivity, adjacent-window dependence, capture boundaries, and additional independent datasets.

This repository provides an experimental platform and transparent baselines. It claims no novel algorithm, completed doctoral contribution, or production readiness.
