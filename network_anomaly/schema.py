"""Bounded, explicit validation for canonical CSV and AWS VPC flow logs."""

from dataclasses import dataclass
import csv
import io
import ipaddress

import numpy as np
import pandas as pd

MAX_BYTES = 20 * 1024 * 1024
MAX_ROWS = 100_000
REQUIRED = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "bytes", "packets", "action"]
AWS_FIELDS = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status".split()


class FlowValidationError(ValueError):
    """An input file cannot be interpreted safely as supported flow records."""


@dataclass
class ValidatedFlows:
    flows: pd.DataFrame
    rejected: pd.DataFrame
    input_rows: int
    duplicate_rows: int
    source_format: str

    @property
    def summary(self):
        return {"input_rows": self.input_rows, "valid_rows": len(self.flows),
                "rejected_rows": len(self.rejected), "duplicate_rows": self.duplicate_rows,
                "source_format": self.source_format}


def _valid_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def load_flows(raw: bytes, source_format="auto") -> ValidatedFlows:
    """Read UTF-8 text; reject oversized/malformed input and report invalid rows."""
    if source_format not in {"auto", "canonical", "aws"}:
        raise FlowValidationError("Choose auto, canonical, or aws input format.")
    if not raw or len(raw) > MAX_BYTES:
        raise FlowValidationError("Provide a nonempty UTF-8 file no larger than 20 MiB.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise FlowValidationError("The input must be UTF-8 text, not an archive or binary capture.") from error
    first_line = text.lstrip().splitlines()[0] if text.strip() else ""
    if not first_line or "\x00" in text:
        raise FlowValidationError("The input is empty or contains binary data.")
    detected = "canonical" if "," in first_line else "aws"
    selected = detected if source_format == "auto" else source_format
    header = next(csv.reader([first_line])) if selected == "canonical" else first_line.split()
    if selected == "canonical" or "srcaddr" in header:
        normalized_header = [name.strip().lower() for name in header]
        if len(set(normalized_header)) != len(normalized_header):
            raise FlowValidationError("Column names must be unique after normalization.")
    try:
        if selected == "aws":
            has_header = "srcaddr" in first_line.split()
            data = pd.read_csv(io.StringIO(text), sep=r"\s+", dtype=str, keep_default_na=False,
                               names=None if has_header else AWS_FIELDS, header=0 if has_header else None,
                               nrows=MAX_ROWS + 1)
        else:
            data = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False, nrows=MAX_ROWS + 1)
    except (pd.errors.ParserError, pd.errors.EmptyDataError, ValueError) as error:
        raise FlowValidationError(f"Could not parse the {selected} table: {error}") from error
    if data.empty or len(data) > MAX_ROWS:
        raise FlowValidationError("Provide between 1 and 100,000 flow rows.")
    return validate_frame(data, selected)


def validate_frame(data: pd.DataFrame, source_format="canonical") -> ValidatedFlows:
    original = data.copy().reset_index(drop=True)
    frame = original.copy()
    frame.columns = frame.columns.astype(str).str.strip().str.lower()
    if frame.columns.duplicated().any():
        raise FlowValidationError("Column names must be unique after normalization.")
    aws = source_format == "aws" or {"srcaddr", "dstaddr", "start"}.issubset(frame.columns)
    if aws:
        frame = frame.rename(columns={"srcaddr": "src_ip", "dstaddr": "dst_ip", "srcport": "src_port", "dstport": "dst_port"})
        if frame.columns.duplicated().any():
            raise FlowValidationError("AWS field aliases conflict with canonical column names.")
        if "start" not in frame or "end" not in frame:
            raise FlowValidationError("AWS input requires start and end epoch-second fields.")
        start = pd.to_numeric(frame["start"], errors="coerce")
        end = pd.to_numeric(frame["end"], errors="coerce")
        frame["timestamp"] = pd.to_datetime(start, unit="s", utc=True, errors="coerce")
        frame["duration_seconds"] = end - start
    missing = sorted(set(REQUIRED) - set(frame.columns))
    if missing:
        raise FlowValidationError("Missing required columns: " + ", ".join(missing))
    reasons = [[] for _ in range(len(frame))]

    def reject(mask, reason):
        for index in np.flatnonzero(np.asarray(mask, dtype=bool)):
            reasons[index].append(reason)

    frame["timestamp"] = pd.to_datetime(frame["timestamp"], format="mixed", utc=True, errors="coerce")
    reject(frame["timestamp"].isna(), "invalid_timestamp")
    for column in ["src_ip", "dst_ip"]:
        frame[column] = frame[column].astype(str).str.strip()
        reject(~frame[column].map(_valid_ip), "invalid_" + column)
    for column in ["src_port", "dst_port", "bytes", "packets"]:
        numeric = pd.to_numeric(frame[column], errors="coerce")
        limit = 65535 if "port" in column else 2**53 - 1
        invalid = numeric.isna() | ~np.isfinite(numeric) | (numeric < 0) | (numeric > limit) | (numeric % 1 != 0)
        reject(invalid, "invalid_" + column)
        frame[column] = numeric
    protocol = frame["protocol"].astype(str).str.strip().str.upper().replace({"TCP": "6", "UDP": "17", "ICMP": "1", "ICMPV6": "58"})
    numeric_protocol = pd.to_numeric(protocol, errors="coerce")
    reject(numeric_protocol.isna() | ~numeric_protocol.between(0, 255) | (numeric_protocol % 1 != 0), "invalid_protocol")
    frame["protocol"] = numeric_protocol
    frame["action"] = frame["action"].astype(str).str.strip().str.upper()
    reject(~frame["action"].isin(["ACCEPT", "REJECT"]), "invalid_action")
    duration = pd.to_numeric(frame.get("duration_seconds", pd.Series(0, index=frame.index)), errors="coerce")
    reject(duration.isna() | ~np.isfinite(duration) | (duration < 0), "invalid_duration")
    frame["duration_seconds"] = duration
    if "log-status" in frame:
        reject(frame["log-status"].ne("OK"), "aws_log_status_not_ok")
    if "label" in frame:
        labels = frame["label"].fillna("").astype(str).str.strip().str.lower()
        mapped = labels.map({"0": 0, "0.0": 0, "normal": 0, "benign": 0,
                             "1": 1, "1.0": 1, "attack": 1, "anomaly": 1})
        reject(labels.ne("") & mapped.isna(), "invalid_label")
        frame["label"] = mapped.astype("Int64")
    else:
        frame["label"] = pd.Series(pd.NA, index=frame.index, dtype="Int64")
    bad = pd.Series([bool(value) for value in reasons], index=frame.index)
    rejected = original.loc[bad].copy()
    rejected.insert(0, "input_row", np.flatnonzero(bad) + 1)
    rejected["validation_issues"] = ["; ".join(reasons[i]) for i in np.flatnonzero(bad)]
    keep = REQUIRED + ["duration_seconds", "label"] + (["scenario"] if "scenario" in frame else [])
    valid = frame.loc[~bad, keep].copy()
    for column in ["src_port", "dst_port", "bytes", "packets", "protocol"]:
        valid[column] = valid[column].astype("int64")
    duplicate_count = int(valid.duplicated(subset=REQUIRED + ["duration_seconds", "label"]).sum())
    valid = valid.drop_duplicates(subset=REQUIRED + ["duration_seconds", "label"])
    valid = valid.sort_values("timestamp", kind="stable").reset_index(drop=True)
    if valid.empty:
        raise FlowValidationError("No valid flow rows remain. Check timestamps, IPs, counts, ports, and actions.")
    return ValidatedFlows(valid, rejected, len(original), duplicate_count, "aws" if aws else "canonical")
