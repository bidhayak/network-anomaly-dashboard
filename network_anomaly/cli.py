"""Generate examples and execute reproducible experiments without the UI."""

import argparse
from pathlib import Path

import pandas as pd

from .detectors import DetectorConfig
from .experiment import run_experiment
from .reporting import csv_bytes, export_bundle, json_bytes, metric_table
from .schema import load_flows, validate_frame
from .synthetic import make_demo


def main(argv=None):
    parser = argparse.ArgumentParser(description="Network flow anomaly research experiments")
    subparsers = parser.add_subparsers(dest="command", required=True)
    demo = subparsers.add_parser("demo", help="Write explicitly simulated flow records")
    demo.add_argument("--output", type=Path, default=Path("examples/demo_flows.csv"))
    demo.add_argument("--seed", type=int, default=42)
    run = subparsers.add_parser("analyze", help="Analyze CSV/AWS logs, or the built-in simulation")
    run.add_argument("--input", type=Path)
    run.add_argument("--output", type=Path, default=Path("outputs/analysis"))
    run.add_argument("--seed", type=int, default=42)
    run.add_argument("--budget", type=float, default=0.05)
    run.add_argument("--bootstrap", type=int, default=200)
    study = subparsers.add_parser("study", help="Run a multi-seed simulated robustness study")
    study.add_argument("--seeds", default="42,43,44,45,46")
    study.add_argument("--output", type=Path, default=Path("outputs/study"))
    study.add_argument("--bootstrap", type=int, default=100)
    args = parser.parse_args(argv)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.command == "demo":
        args.output.write_bytes(csv_bytes(make_demo(seed=args.seed)))
        print(f"Saved simulated flows to {args.output}")
        return 0
    if args.command == "analyze":
        validated = load_flows(args.input.read_bytes()) if args.input else validate_frame(make_demo(seed=args.seed))
        result = run_experiment(validated.flows, DetectorConfig(seed=args.seed, target_fpr=args.budget),
                                bootstrap=args.bootstrap, provenance="user_supplied" if args.input else "synthetic")
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "report.zip").write_bytes(export_bundle(result))
        (args.output / "manifest.json").write_bytes(json_bytes(result.manifest))
        (args.output / "metrics.json").write_bytes(json_bytes(result.evaluation))
        (args.output / "metrics.csv").write_bytes(csv_bytes(metric_table(result.evaluation)))
        print(metric_table(result.evaluation).to_string(index=False))
        print(f"Saved held-out results to {args.output}")
        return 0
    rows, runs = [], []
    for seed in [int(value.strip()) for value in args.seeds.split(",")]:
        for drift in [0.0, 2.0]:
            validated = validate_frame(make_demo(seed=seed, drift=drift))
            result = run_experiment(validated.flows, DetectorConfig(seed=seed), bootstrap=args.bootstrap,
                                    provenance="synthetic_with_drift" if drift else "synthetic")
            table = metric_table(result.evaluation)
            table.insert(0, "seed", seed)
            table.insert(1, "background_byte_multiplier", drift + 1)
            rows.append(table)
            runs.append({"seed": seed, "drift": drift, "manifest": result.manifest, "evaluation": result.evaluation})
            print(f"Completed seed {seed}, background byte multiplier {drift + 1:g}", flush=True)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "summary.csv").write_bytes(csv_bytes(pd.concat(rows, ignore_index=True)))
    (args.output / "runs.json").write_bytes(json_bytes(runs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
