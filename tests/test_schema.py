import pandas as pd
import pytest

from network_anomaly.schema import MAX_BYTES, FlowValidationError, load_flows, validate_frame


def row(**changes):
    return {"timestamp": "2026-01-01T00:00:00Z", "src_ip": "10.0.0.1", "dst_ip": "192.0.2.1",
            "src_port": 30000, "dst_port": 443, "protocol": "TCP", "bytes": 100, "packets": 2,
            "action": "ACCEPT", "duration_seconds": 0, **changes}


def test_canonical_roundtrip_and_timezone():
    result = load_flows(pd.DataFrame([row()]).to_csv(index=False).encode())
    assert len(result.flows) == 1
    assert str(result.flows.timestamp.dt.tz) == "UTC"
    assert result.flows.label.isna().all()


@pytest.mark.parametrize("changes,issue", [({"bytes": -1}, "invalid_bytes"), ({"dst_port": 65536}, "invalid_dst_port"),
    ({"packets": 2.5}, "invalid_packets"), ({"src_ip": "not-an-ip"}, "invalid_src_ip"),
    ({"timestamp": "yesterday"}, "invalid_timestamp"), ({"protocol": 256}, "invalid_protocol"),
    ({"action": "MAYBE"}, "invalid_action"), ({"label": "unknown"}, "invalid_label"),
    ({"duration_seconds": -5}, "invalid_duration")])
def test_rejects_invalid_rows_without_losing_valid_ones(changes, issue):
    result = validate_frame(pd.DataFrame([row(), row(**changes)]))
    assert len(result.flows) == 1
    assert issue in result.rejected.iloc[0].validation_issues


def test_ipv6_and_duplicates():
    data = pd.DataFrame([row(src_ip="2001:db8::1"), row(src_ip="2001:db8::1")])
    assert validate_frame(data).duplicate_rows == 1


def test_aws_default_headerless():
    raw = b"2 123456789012 eni-demo 10.0.0.1 192.0.2.1 33333 443 6 10 1024 1767225600 1767225660 ACCEPT OK\n"
    result = load_flows(raw)
    assert result.source_format == "aws"
    assert result.flows.iloc[0].duration_seconds == 60


def test_aws_skipped_records_are_reported():
    header = " ".join("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status".split())
    raw = (header + "\n2 a eni 10.0.0.1 192.0.2.1 1 443 6 2 12 1767225600 1767225601 ACCEPT OK\n"
           "2 a eni - - - - - - - 1767225600 1767225660 - SKIPDATA\n").encode()
    result = load_flows(raw)
    assert len(result.flows) == 1 and len(result.rejected) == 1
    assert "aws_log_status_not_ok" in result.rejected.iloc[0].validation_issues


@pytest.mark.parametrize("raw", [b"", b"\x00\x01", b"x,y\n1,2", b"\xff"])
def test_bad_files_fail_clearly(raw):
    with pytest.raises(FlowValidationError):
        load_flows(raw)


def test_duplicate_csv_headers_are_rejected_before_pandas_mangles_them():
    with pytest.raises(FlowValidationError, match="unique"):
        load_flows(b"timestamp,bytes,bytes\n2026-01-01,1,2\n")


def test_oversized_input_is_rejected_before_decoding():
    with pytest.raises(FlowValidationError, match="20 MiB"):
        load_flows(b"x" * (MAX_BYTES + 1))


def test_aws_alias_collision_fails_as_a_validation_error():
    data = pd.DataFrame([row(srcaddr="10.0.0.2", dstaddr="192.0.2.2", start=1767225600, end=1767225660)])
    with pytest.raises(FlowValidationError, match="conflict"):
        validate_frame(data)


def test_aws_negative_duration_is_not_clipped_to_zero():
    good = "2 a eni 10.0.0.1 192.0.2.1 1 443 6 2 12 1767225600 1767225601 ACCEPT OK\n"
    invalid = "2 a eni 10.0.0.1 192.0.2.1 2 443 6 2 12 1767225600 1767225590 ACCEPT OK\n"
    result = load_flows((good + invalid).encode())
    assert len(result.rejected) == 1
    assert "invalid_duration" in result.rejected.iloc[0].validation_issues
