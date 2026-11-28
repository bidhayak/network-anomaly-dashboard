# Research plan

## Questions

- How do fixed interpretable rules, robust statistics, and Isolation Forest compare on the same held-out source-host windows?
- How does a calibration false-positive budget change precision, recall, and alert volume?
- Which findings survive changes in simulation seed, prevalence, and background traffic?

## Protocol

Aggregate flows into fixed five-minute windows per source IP. Keep all source hosts from a timestamp in the same temporal partition: first 50% reference, next 25% calibration, final 25% test. Fit all learned transformations only on reference data. Use the calibration scores, without labels, to select statistical and Isolation Forest thresholds. Test labels are reserved for reporting. Source/destination IP values, labels, and scenario names are never model features. Capture-boundary buckets can be partial; the tool does not infer missing traffic.

Report precision, recall, F1, false-positive rate, alerts per 1,000 windows, average precision, and ROC-AUC where defined. Include temporal-block bootstrap intervals rather than treating simultaneous host windows as independent. Record seeds, hashes, partitions, versions, thresholds, and feature names.

## Acceptance criteria

- Validated CSV and AWS adapters with actionable rejected-row reports.
- Deterministic synthetic flow generation with benign variability and labeled injected scenarios.
- Three independently callable detectors and honest explanations.
- Reproducible held-out experiments and regression tests for leakage and edge cases.
- Working Streamlit app with upload, filters, charts, and exports.
- Public repository, continuous integration, run instructions, and verified owner-only commit attribution.

## Limits

Synthetic ground truth represents generator decisions, not independently observed attacks. Flow summaries cannot establish intent, packet contents, or compromise. Calibration data must represent an acceptable operating baseline; a false-positive budget is not a guarantee under drift. A benchmark adapter must not invent IP addresses or timestamps missing from its source. Real-data studies, research contributions, and institutional review remain separate research tasks.
