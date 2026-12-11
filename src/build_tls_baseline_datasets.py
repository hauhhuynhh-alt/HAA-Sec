import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path


SOURCE = Path(
    "data/raw/eve_controlled_20261209_071028.json"
)

OUTPUT_DIR = Path("data/processed")

TEST_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "www.debian.org",
    "www.python.org",
    "pypi.org",
    "github.com",
    "www.kali.org",
    "www.gnu.org",
    "www.wikipedia.org",
    "www.kernel.org",
}

FIELDS = [
    "flow_id",
    "timestamp",
    "tuple_hash",
    "protocol",
    "ip_version",
    "source_port",
    "destination_port",
    "app_protocol",
    "sni",
    "tls_version",
    "ja3_hash",
    "ja3s_hash",
    "ja4",
    "flow_start",
    "flow_end",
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
    "tcp_flags",
    "tcp_flags_ts",
    "tcp_flags_tc",
    "tcp_state",
    "tcp_fin",
    "tcp_syn",
    "tcp_rst",
    "tcp_psh",
    "tcp_ack",
    "tcp_urg",
    "tls_event_count",
    "alert_event_count",
    "review_group",
]


def numeric(value):
    if value is None:
        return None

    try:
        result = float(value)

        if result.is_integer():
            return int(result)

        return result

    except (ValueError, TypeError):
        return None


def calculate_rate(total, duration):
    if total is None or duration is None or duration <= 0:
        return None

    return round(total / duration, 6)


def decode_tcp_flags(raw):
    if raw is None:
        return {}

    try:
        value = int(str(raw).lower().removeprefix("0x"), 16)
    except ValueError:
        return {}

    return {
        "tcp_fin": bool(value & 0x01),
        "tcp_syn": bool(value & 0x02),
        "tcp_rst": bool(value & 0x04),
        "tcp_psh": bool(value & 0x08),
        "tcp_ack": bool(value & 0x10),
        "tcp_urg": bool(value & 0x20),
    }


def make_tuple_hash(event):
    source = (
        str(event.get("src_ip", "")),
        str(event.get("src_port", ""))
    )

    destination = (
        str(event.get("dest_ip", "")),
        str(event.get("dest_port", ""))
    )

    endpoints = sorted([source, destination])

    payload = json.dumps(
        [event.get("proto"), endpoints],
        separators=(",", ":")
    )

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()[:16]


def normalize_domain(value):
    if not value:
        return None

    return value.rstrip(".").lower()


def write_csv(path, rows):
    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=FIELDS
        )

        writer.writeheader()
        writer.writerows(rows)


def build_row(flow_event, tls_events, alert_count, group):
    flow = flow_event.get("flow") or {}
    tcp = flow_event.get("tcp") or {}

    flow_id = flow_event.get("flow_id")

    duration = numeric(flow.get("age"))

    packets_server = numeric(flow.get("pkts_toserver"))
    packets_client = numeric(flow.get("pkts_toclient"))

    bytes_server = numeric(flow.get("bytes_toserver"))
    bytes_client = numeric(flow.get("bytes_toclient"))

    total_packets = None
    if packets_server is not None and packets_client is not None:
        total_packets = packets_server + packets_client

    total_bytes = None
    if bytes_server is not None and bytes_client is not None:
        total_bytes = bytes_server + bytes_client

    snis = sorted({
        normalize_domain((event.get("tls") or {}).get("sni"))
        for event in tls_events
    } - {None})

    first_tls = (
        tls_events[0].get("tls") or {}
        if tls_events else {}
    )

    ja3 = first_tls.get("ja3") or {}
    ja3s = first_tls.get("ja3s") or {}

    raw_flags = tcp.get("tcp_flags")

    result = {
        "flow_id": flow_id,
        "timestamp": flow_event.get("timestamp"),
        "tuple_hash": make_tuple_hash(flow_event),
        "protocol": flow_event.get("proto"),
        "ip_version": flow_event.get("ip_v"),
        "source_port": flow_event.get("src_port"),
        "destination_port": flow_event.get("dest_port"),
        "app_protocol": flow_event.get("app_proto"),
        "sni": ";".join(snis) if snis else None,
        "tls_version": first_tls.get("version"),
        "ja3_hash": ja3.get("hash"),
        "ja3s_hash": ja3s.get("hash"),
        "ja4": first_tls.get("ja4"),
        "flow_start": flow.get("start"),
        "flow_end": flow.get("end"),
        "duration_seconds": duration,
        "packets_to_server": packets_server,
        "packets_to_client": packets_client,
        "bytes_to_server": bytes_server,
        "bytes_to_client": bytes_client,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "packets_per_second": calculate_rate(
            total_packets, duration
        ),
        "bytes_per_second": calculate_rate(
            total_bytes, duration
        ),
        "flow_state": flow.get("state"),
        "flow_reason": flow.get("reason"),
        "flow_alerted": bool(
            flow.get("alerted") or alert_count > 0
        ),
        "transactions": numeric(flow.get("tx_cnt")),
        "tcp_flags": raw_flags,
        "tcp_flags_ts": tcp.get("tcp_flags_ts"),
        "tcp_flags_tc": tcp.get("tcp_flags_tc"),
        "tcp_state": tcp.get("state"),
        "tls_event_count": len(tls_events),
        "alert_event_count": alert_count,
        "review_group": group,
    }

    result.update(decode_tcp_flags(raw_flags))

    return result


def main():
    if not SOURCE.exists():
        raise FileNotFoundError(
            f"Không tìm thấy dữ liệu: {SOURCE}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    event_counts = Counter()
    flow_events = []
    tls_by_flow = defaultdict(list)
    alerts_by_flow = Counter()

    invalid_lines = 0

    print("Đang đọc EVE JSON...")

    with SOURCE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                invalid_lines += 1
                continue

            kind = event.get("event_type", "unknown")
            event_counts[kind] += 1

            flow_id = event.get("flow_id")

            if kind == "flow":
                flow_events.append(event)

            elif kind == "tls" and flow_id is not None:
                tls_by_flow[flow_id].append(event)

            elif kind == "alert" and flow_id is not None:
                alerts_by_flow[flow_id] += 1

    controlled = []
    background = []
    unknown_tcp = []

    for event in flow_events:
        protocol = event.get("proto")
        app_protocol = event.get("app_proto")
        flow_id = event.get("flow_id")

        related_tls = tls_by_flow.get(flow_id, [])
        alert_count = alerts_by_flow.get(flow_id, 0)

        row = None

        if protocol == "TCP" and app_protocol == "tls":
            snis = {
                normalize_domain(
                    (item.get("tls") or {}).get("sni")
                )
                for item in related_tls
            }

            snis.discard(None)

            if snis & TEST_DOMAINS:
                row = build_row(
                    event,
                    related_tls,
                    alert_count,
                    "controlled_tls_candidate"
                )
                controlled.append(row)

            else:
                row = build_row(
                    event,
                    related_tls,
                    alert_count,
                    "unverified_background_tls"
                )
                background.append(row)

        elif protocol == "TCP" and (
            not app_protocol or app_protocol == "unknown"
        ):
            row = build_row(
                event,
                related_tls,
                alert_count,
                "unknown_tcp_protocol"
            )
            unknown_tcp.append(row)

    # Xuất dữ liệu.
    files = {
        "tls_controlled_baseline.csv": controlled,
        "tls_background_unverified.csv": background,
        "tcp_unknown_protocol.csv": unknown_tcp,
    }

    for filename, rows in files.items():
        write_csv(OUTPUT_DIR / filename, rows)

    # Kiểm tra chất lượng.
    report = []

    report.append("HAA-SEC - DATASET QUALITY REPORT")
    report.append("=" * 60)

    report.append(f"Source: {SOURCE}")
    report.append(f"Invalid JSON lines: {invalid_lines}")

    report.append("\n=== EVENT DISTRIBUTION ===")
    for name, count in event_counts.most_common():
        report.append(f"{name}: {count}")

    report.append("\n=== FLOW DISTRIBUTION ===")
    report.append(f"Total FLOW: {len(flow_events)}")
    report.append(
        "Unique flow_id: "
        f"{len({x.get('flow_id') for x in flow_events})}"
    )

    report.append("\n=== DATASET COUNTS ===")
    report.append(f"Controlled TLS candidates: {len(controlled)}")
    report.append(f"Unverified background TLS: {len(background)}")
    report.append(f"Unknown TCP protocol: {len(unknown_tcp)}")

    report.append("\n=== PROTOCOL DISTRIBUTION ===")
    report.append(
        str(Counter(x.get("proto") for x in flow_events))
    )

    report.append("\n=== APPLICATION DISTRIBUTION ===")
    report.append(
        str(Counter(
            x.get("app_proto") or "unknown"
            for x in flow_events
        ))
    )

    report.append("\n=== CONTROLLED BASELINE SNI ===")
    report.append(
        str(Counter(
            row["sni"] for row in controlled
        ))
    )

    report.append("\n=== TCP MISSING VALUES ===")

    tcp_rows = controlled + background + unknown_tcp

    numeric_fields = [
        "duration_seconds",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "total_packets",
        "total_bytes",
        "packets_per_second",
        "bytes_per_second",
        "tcp_state",
    ]

    for field in numeric_fields:
        missing = sum(
            row.get(field) is None
            for row in tcp_rows
        )
        report.append(f"{field}: {missing}/{len(tcp_rows)}")

    report.append("\n=== CONTROLLED DATA DUPLICATION ===")

    signatures = [
        (
            row["tuple_hash"],
            row["flow_start"],
            row["flow_end"],
            row["duration_seconds"],
            row["total_packets"],
            row["total_bytes"],
        )
        for row in controlled
    ]

    report.append(
        "Exact signature duplicates: "
        f"{len(signatures) - len(set(signatures))}"
    )

    report.append(
        "Unique tuple_hash: "
        f"{len({row['tuple_hash'] for row in controlled})}"
    )

    report.append("\n=== IMPORTANT NOTES ===")
    report.append(
        "These are collection groups, not ground-truth labels."
    )
    report.append(
        "Do not interpret controlled candidates as fully "
        "validated benign traffic."
    )
    report.append(
        "Do not interpret unverified traffic as attacks."
    )
    report.append(
        "Do not use flow_id, timestamp, tuple_hash, SNI, "
        "JA3 or JA4 as initial traffic-volume model features."
    )
    report.append(
        "Do not replace missing values with assumed zero."
    )

    report_path = OUTPUT_DIR / "dataset_quality_report.txt"
    report_path.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8"
    )

    print("\n" + "=" * 60)
    print("HAA-SEC - DATASET BUILD COMPLETED")
    print("=" * 60)

    print("Source FLOW events:", len(flow_events))
    print("Controlled TLS candidates:", len(controlled))
    print("Background TLS:", len(background))
    print("Unknown TCP:", len(unknown_tcp))

    print("\n=== OUTPUT FILES ===")

    for filename in files:
        path = OUTPUT_DIR / filename
        print(f"{path}: {path.stat().st_size:,} bytes")

    print(f"{report_path}: {report_path.stat().st_size:,} bytes")

    print("\nKhông tạo nhãn normal/attack.")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
