import csv
import json

from src.event_processor import (
    normalize_flag,
    decode_tcp_flags,
    process_eve_file,
    process_flow_event,
)


def sample_flow_event():
    return {
        "timestamp": "2026-12-09T01:00:02+00:00",
        "event_type": "flow",
        "proto": "TCP",
        "app_proto": "tls",
        "ip_v": 4,
        "src_port": 56564,
        "dest_port": 443,
        "src_ip": "192.0.2.10",
        "dest_ip": "192.0.2.20",
        "flow": {
            "pkts_toserver": 12,
            "pkts_toclient": 16,
            "bytes_toserver": 4026,
            "bytes_toclient": 8147,
            "start": "2026-12-09T01:00:00+00:00",
            "end": "2026-12-09T01:00:02+00:00",
            "age": 2,
            "state": "closed",
            "reason": "timeout",
            "alerted": False,
            "tx_cnt": 1,
        },
        "tcp": {
            "state": "closed",
            "tcp_flags": "13",
        },
    }


def test_flow_features_are_calculated_correctly():
    result = process_flow_event(sample_flow_event())

    assert result is not None
    assert result["total_packets"] == 28
    assert result["total_bytes"] == 12173
    assert result["duration_seconds"] == 2.0
    assert result["packets_per_second"] == 14.0
    assert result["bytes_per_second"] == 6086.5
    assert result["tcp_syn"] == 1
    assert result["tcp_ack"] == 1
    assert result["tcp_fin"] == 1
    assert result["tcp_rst"] == 0
    assert result["tcp_psh"] == 0
    assert result["tcp_urg"] == 0


def test_missing_tcp_flags_are_not_assumed_to_be_zero():
    event = sample_flow_event()
    event["tcp"] = {"state": "closed"}

    result = process_flow_event(event)

    assert result["tcp_syn"] is None
    assert result["tcp_ack"] is None
    assert result["tcp_fin"] is None
    assert result["tcp_rst"] is None
    assert result["tcp_psh"] is None
    assert result["tcp_urg"] is None


def test_ip_addresses_and_labels_are_not_exported():
    result = process_flow_event(sample_flow_event())

    assert "src_ip" not in result
    assert "dest_ip" not in result
    assert "label" not in result


def test_negative_packet_count_is_rejected():
    event = sample_flow_event()
    event["flow"]["pkts_toserver"] = -1

    assert process_flow_event(event) is None


def test_tcp_flag_normalization():
    assert normalize_flag(True) == 1
    assert normalize_flag(False) == 0
    assert normalize_flag(1) == 1
    assert normalize_flag(0) == 0
    assert normalize_flag(None) is None


def test_decode_tcp_flags():
    result = decode_tcp_flags({"tcp_flags": "1f"})
    assert result["tcp_fin"] == 1
    assert result["tcp_syn"] == 1
    assert result["tcp_rst"] == 1
    assert result["tcp_psh"] == 1
    assert result["tcp_ack"] == 1
    assert result["tcp_urg"] == 0


def test_decode_tcp_flags_with_zero_mask():
    result = decode_tcp_flags({"tcp_flags": "00"})
    assert all(value == 0 for value in result.values())


def test_decode_tcp_flags_missing_value():
    result = decode_tcp_flags({})
    assert all(value is None for value in result.values())


def test_eve_file_processing(tmp_path):
    input_file = tmp_path / "eve.json"
    output_file = tmp_path / "flow.csv"

    flow_event = sample_flow_event()
    dns_event = {"event_type": "dns"}

    with input_file.open("w", encoding="utf-8") as file:
        file.write(json.dumps(flow_event) + "\n")
        file.write(json.dumps(dns_event) + "\n")
        file.write("{invalid json}\n")

    result = process_eve_file(input_file, output_file)

    assert result["total_lines"] == 3
    assert result["flow_events"] == 1
    assert result["processed"] == 1
    assert result["invalid_json"] == 1
    assert result["invalid_flow"] == 0

    with output_file.open(encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["protocol"] == "TCP"
    assert rows[0]["total_packets"] == "28"
    assert rows[0]["tcp_syn"] == "1"
    assert rows[0]["tcp_ack"] == "1"
    assert rows[0]["tcp_fin"] == "1"
    assert rows[0]["tcp_rst"] == "0"
