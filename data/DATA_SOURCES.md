# Dataset provenance

## Built-in simulation

`network_anomaly/synthetic.py` generates all records in `examples/demo_flows.csv`. Addresses use private/documentation ranges. No traffic is transmitted. The first three quarters contain simulated background; injections are in the final quarter. Labels encode generator intent. Backups are deliberately labeled benign, including some that exceed a simple byte threshold.

## AWS-format example

`examples/aws_vpc_flow.log` is a tiny simulated parser fixture using AWS's documented default field order. It is too short for model evaluation. AWS records with NODATA or SKIPDATA are reported as rejected, not silently interpreted as benign connections.

Reference: [AWS VPC flow log records](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html).

## UNSW-NB15 experiment

The [dataset authors' page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) describes the source, partitions, citations, and academic-use terms. The linked institutional download required sign-in when checked. For the reproducible experiment, `scripts/download_unsw.py` uses a third-party mirror pinned to revision `3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0`:

https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/tree/3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0

| Local partition | Mirror file | Rows | SHA-256 |
| --- | --- | ---: | --- |
| `train.csv` | `test.csv` | 175,341 | `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` |
| `test.csv` | `train.csv` | 82,332 | `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` |

The mirror's names are reversed relative to the partition sizes documented by the authors. The mapping is explicit and the runner checks row counts. Matching a pinned mirror establishes reproducibility; it does not independently authenticate the files against an author-signed release. Source CSVs remain under ignored `data/external/` and are not redistributed in this repository.

The benchmark is a **separate, flow-level, known-normal training experiment**. Its selected numeric features do not include IPs or timestamps, so it is not passed through the host-window pipeline. Training labels select normal rows; test labels are only used for metrics. Full original-feature train/test overlaps are counted and a supplementary nonoverlapping test result is included.

### Dataset authors' requested references

1. N. Moustafa and J. Slay. *UNSW-NB15: a comprehensive data set for network intrusion detection systems*. MilCIS, 2015. [DOI](https://doi.org/10.1109/MilCIS.2015.7348942).
2. N. Moustafa and J. Slay. *The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data set*. Information Security Journal, 2016. [Publisher](https://www.tandfonline.com/doi/full/10.1080/19393555.2015.1125974).
3. N. Moustafa et al. *Novel geometric area analysis technique for anomaly detection using trapezoidal area estimation on large-scale networks*. IEEE Transactions on Big Data. [Publisher](https://ieeexplore.ieee.org/abstract/document/7948715).
4. N. Moustafa et al. *Big data analytics for intrusion detection system: statistical decision-making using finite dirichlet mixture models*. Data Analytics and Decision Support for Cybersecurity, 2017. [Publisher](https://link.springer.com/chapter/10.1007/978-3-319-59439-2_5).
5. M. Sarhan, S. Layeghy, N. Moustafa, and M. Portmann. *NetFlow Datasets for Machine Learning-Based Network Intrusion Detection Systems*. [Preprint](https://arxiv.org/abs/2011.09144).
