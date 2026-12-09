"""
HAA-Sec - Bộ xử lý sự kiện mạng từ Suricata EVE JSON.

Chức năng:
- Đọc sự kiện FLOW.
- Trích xuất đặc trưng mạng.
- Chuẩn hóa dữ liệu.
- Xuất kết quả thành CSV phục vụ phân tích.
- Không lưu địa chỉ IP nguồn và đích.
"""

import argparse
import csv
import json

from datetime import datetime
from pathlib import Path


DEFAULT_INPUT = Path("/var/log/suricata/eve.json")
DEFAULT_OUTPUT = Path("data/processed/flow_features.csv")

FEATURE_FIELDS = [
    "timestamp",
    "protocol",
    "app_protocol",
    "ip_version",
    "source_port",
    "destination_port",
    "duration_seconds",
    "packets_to_server",
    "packets_to_client",
    "bytes_to_server",
    "bytes_to_client",
    "total_packets",
    "total_bytes",
    "packets_per_second",
    "bytes_per_second",
    "flow_state",
    "flow_reason",
    "flow_alerted",
    "transactions",
    "tcp_state",
    "tcp_syn",
    "tcp_ack",
    "tcp_fin",
    "tcp_rst",
    "tcp_psh",
    "tcp_urg",
]


def parse_time(value):
    """Chuyển timestamp ISO 8601 thành datetime."""

    if not isinstance(value, str) or not value:
        return None

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        return None


def calculate_duration(event, flow):
    """Tính thời gian kết nối từ thời điểm bắt đầu và kết thúc."""

    start = parse_time(flow.get("start"))
    end = parse_time(flow.get("end"))

    if start and end:
        try:
            duration = (end - start).total_seconds()
            if duration >= 0:
                return round(duration, 6)
        except TypeError:
            pass

    age = flow.get("age")

    if isinstance(age, (int, float)) and not isinstance(age, bool):
        return max(0, float(age))

    return None


def normalize_flag(value):
    """Chuẩn hóa cờ TCP thành 0 hoặc 1."""

    if value is True or value == 1:
        return 1

    if value is False or value == 0:
        return 0

    return None


TCP_FLAG_BITS = {
    "tcp_fin": 0x01,
    "tcp_syn": 0x02,
    "tcp_rst": 0x04,
    "tcp_psh": 0x08,
    "tcp_ack": 0x10,
    "tcp_urg": 0x20,
}


def decode_tcp_flags(tcp):
    """
    Giải mã cờ TCP từ chuỗi hex tcp_flags của Suricata.

    Trả về None nếu thiếu hoặc không thể giải mã
    trường tcp_flags.
    """

    raw_flags = tcp.get("tcp_flags")

    if not isinstance(raw_flags, str):
        return {name: None for name in TCP_FLAG_BITS}

    try:
        flags = int(raw_flags, 16)
    except ValueError:
        return {name: None for name in TCP_FLAG_BITS}

    return {
        name: int(bool(flags & bit))
        for name, bit in TCP_FLAG_BITS.items()
    }


def process_flow_event(event):
    """Trích xuất đặc trưng từ một sự kiện FLOW."""

    flow = event.get("flow") or {}
    tcp = event.get("tcp") or {}

    packets_to_server = flow.get("pkts_toserver", 0)
    packets_to_client = flow.get("pkts_toclient", 0)

    bytes_to_server = flow.get("bytes_toserver", 0)
    bytes_to_client = flow.get("bytes_toclient", 0)

    numeric_values = [
        packets_to_server,
        packets_to_client,
        bytes_to_server,
        bytes_to_client,
    ]

    if not all(
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and value >= 0
        for value in numeric_values
    ):
        return None

    total_packets = packets_to_server + packets_to_client
    total_bytes = bytes_to_server + bytes_to_client

    duration = calculate_duration(event, flow)

    if duration is not None and duration > 0:
        packets_per_second = round(total_packets / duration, 4)
        bytes_per_second = round(total_bytes / duration, 4)
    else:
        packets_per_second = None
        bytes_per_second = None

    tcp_flags = decode_tcp_flags(tcp)

    return {
        "timestamp": event.get("timestamp"),
        "protocol": event.get("proto"),
        "app_protocol": event.get("app_proto"),
        "ip_version": event.get("ip_v"),
        "source_port": event.get("src_port"),
        "destination_port": event.get("dest_port"),
        "duration_seconds": duration,
        "packets_to_server": packets_to_server,
        "packets_to_client": packets_to_client,
        "bytes_to_server": bytes_to_server,
        "bytes_to_client": bytes_to_client,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "flow_state": flow.get("state"),
        "flow_reason": flow.get("reason"),
        "flow_alerted": flow.get("alerted"),
        "transactions": flow.get("tx_cnt"),
        "tcp_state": tcp.get("state"),
        "tcp_syn": tcp_flags["tcp_syn"],
        "tcp_ack": tcp_flags["tcp_ack"],
        "tcp_fin": tcp_flags["tcp_fin"],
        "tcp_rst": tcp_flags["tcp_rst"],
        "tcp_psh": tcp_flags["tcp_psh"],
        "tcp_urg": tcp_flags["tcp_urg"],
    }


def process_eve_file(input_path, output_path):
    """Đọc EVE JSON và xuất tập đặc trưng FLOW."""

    counts = {
        "total_lines": 0,
        "flow_events": 0,
        "processed": 0,
        "invalid_json": 0,
        "invalid_flow": 0,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with input_path.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as source, output_path.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as destination:

        writer = csv.DictWriter(
            destination,
            fieldnames=FEATURE_FIELDS
        )
        writer.writeheader()

        for line in source:
            counts["total_lines"] += 1

            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                counts["invalid_json"] += 1
                continue

            if not isinstance(event, dict):
                counts["invalid_json"] += 1
                continue

            if event.get("event_type") != "flow":
                continue

            counts["flow_events"] += 1

            row = process_flow_event(event)

            if row is None:
                counts["invalid_flow"] += 1
                continue

            writer.writerow(row)
            counts["processed"] += 1

    return counts


def main():
    parser = argparse.ArgumentParser(
        description="Xử lý sự kiện FLOW của Suricata cho HAA-Sec."
    )

    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_INPUT
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT
    )

    args = parser.parse_args()

    if not args.input.is_file():
        print(f"Không tìm thấy tệp đầu vào: {args.input}")
        return 1

    try:
        result = process_eve_file(args.input, args.output)
    except PermissionError:
        print("Không đủ quyền đọc hoặc ghi tệp.")
        return 1
    except OSError as error:
        print(f"Lỗi xử lý tệp: {error}")
        return 1

    print("=" * 55)
    print("HAA-SEC - FLOW DATA PROCESSOR")
    print("=" * 55)

    for name, value in result.items():
        print(f"{name}: {value}")

    print(f"\nTệp kết quả: {args.output}")
    print("Hoàn tất xử lý dữ liệu.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
