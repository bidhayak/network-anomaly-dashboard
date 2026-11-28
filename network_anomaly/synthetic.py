"""Reproducible, explicitly simulated network flows; no packet transmission."""

import numpy as np
import pandas as pd


def make_demo(seed=42, windows=72, hosts=12, attack_rate=0.18, drift=0.0):
    """Generate six hours by default; injections occur only in the last quarter.

    The earlier reference/calibration periods contain simulated background only.
    Labels express generator intent, not independently observed security events.
    """
    if windows < 16 or hosts < 2 or not 0 <= attack_rate <= 1 or not 0 <= drift <= 10:
        raise ValueError("Use at least 16 windows, two hosts, rate in [0,1], and drift in [0,10].")
    rng = np.random.default_rng(seed)
    rows = []
    start = pd.Timestamp("2026-01-05T08:00:00Z")

    def append(window, host, port=443, size=None, reject=False, destination=None, label=0, scenario="background"):
        byte_count = int(size if size is not None else rng.lognormal(8 + host / 25, 0.9))
        rows.append({"timestamp": start + pd.Timedelta(minutes=5 * window, seconds=int(rng.integers(1, 299))),
                     "src_ip": f"10.0.1.{host + 1}", "dst_ip": destination or f"192.0.2.{int(rng.integers(1, 7))}",
                     "src_port": int(rng.integers(20000, 65000)), "dst_port": int(port),
                     "protocol": 17 if port in (53, 123) else 6, "bytes": byte_count,
                     "packets": max(1, byte_count // 900), "action": "REJECT" if reject else "ACCEPT",
                     "duration_seconds": float(rng.uniform(0.05, 5)), "label": label, "scenario": scenario})

    scenarios = ["port_scan", "denied_burst", "large_transfer", "destination_fanout"]
    for window in range(windows):
        for host in range(hosts):
            for _ in range(int(rng.integers(4, 10))):
                scale = 1 + drift if window >= int(windows * 0.75) else 1
                append(window, host, port=int(rng.choice([443, 443, 443, 80, 53, 123, 22])),
                       size=int(rng.lognormal(8 + host / 25, 0.9) * scale), reject=bool(rng.random() < 0.03))
            # Legitimate large transfers and bursts make background traffic imperfectly uniform.
            if rng.random() < 0.06:
                append(window, host, size=int(rng.uniform(20e6, 140e6)), scenario="benign_backup")
            if window < int(windows * 0.75) or rng.random() >= attack_rate:
                continue
            scenario = scenarios[int(rng.integers(0, len(scenarios)))]
            if scenario == "port_scan":
                for port in range(200, 225):
                    append(window, host, port=port, size=120, reject=True, label=1, scenario=scenario)
            elif scenario == "denied_burst":
                for _ in range(24):
                    append(window, host, port=22, size=90, reject=True, label=1, scenario=scenario)
            elif scenario == "large_transfer":
                append(window, host, size=int(rng.uniform(180e6, 400e6)), label=1, scenario=scenario)
            else:
                for number in range(25):
                    append(window, host, destination=f"198.51.100.{number + 1}", label=1, scenario=scenario)
    return pd.DataFrame(rows).sort_values("timestamp", kind="stable").reset_index(drop=True)
