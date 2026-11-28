"""Regenerate static research figures from committed measurements."""

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def main():
    root = Path(__file__).resolve().parents[1]
    synthetic = pd.read_csv(root / "docs/results/synthetic-study.csv")
    real = pd.read_csv(root / "docs/results/unsw-summary.csv")
    colors = ["#087f8c", "#d58c35", "#5867aa"]
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    figure, axes = plt.subplots(1, 2, figsize=(12, 4.7), layout="constrained")
    group = synthetic[synthetic.background_byte_multiplier.eq(1)].groupby("method")
    labels = ["Fixed rules", "Robust statistics", "Isolation Forest"]
    x = np.arange(len(labels))
    for offset, metric, color in zip([-0.25, 0, 0.25], ["precision", "recall", "f1"], colors):
        median = group[metric].median().reindex(labels)
        q1, q3 = group[metric].quantile(0.25).reindex(labels), group[metric].quantile(0.75).reindex(labels)
        axes[0].bar(x + offset, median, 0.24, label=metric.replace("f1", "F1").title(), color=color,
                    yerr=np.array([median - q1, q3 - median]), capsize=3)
    axes[0].set_xticks(x, labels, rotation=12)
    axes[0].set_ylim(0, 1.08)
    axes[0].set_ylabel("Score")
    axes[0].set_title("Simulated host windows · five seeds\nBars: medians; whiskers: interquartile ranges")
    axes[0].legend(fontsize=8, loc="lower right")
    results = real.groupby("method")[["recall", "false_positive_rate"]].median().reindex(labels[1:]) * 100
    positions = np.arange(2)
    for offset, metric, color in zip([-0.18, 0.18], ["recall", "false_positive_rate"], colors):
        bars = axes[1].bar(positions + offset, results[metric], 0.34,
                           label="Recall" if metric == "recall" else "False-positive rate", color=color)
        axes[1].bar_label(bars, fmt="%.1f%%", padding=3)
    axes[1].set_xticks(positions, labels[1:])
    axes[1].set_ylim(0, 10)
    axes[1].set_ylabel("Percent of the corresponding true class")
    axes[1].set_title("UNSW-NB15 individual flows · three seeds\nFixed 5% normal-calibration tail budget")
    axes[1].legend(fontsize=8, loc="upper right")
    figure.suptitle("Network anomaly baselines: simulation does not establish real-data detection", fontsize=13)
    folder = root / "docs/images"
    folder.mkdir(exist_ok=True, parents=True)
    figure.savefig(folder / "benchmark-comparison.png", dpi=180)
    figure.savefig(folder / "benchmark-comparison.svg")
    plt.close(figure)


if __name__ == "__main__":
    main()
