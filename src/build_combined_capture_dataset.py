import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


SESSIONS = [
    (
        "session01",
        Path("data/raw/eve_controlled_20261209_071028.json")
    ),
    (
        "session02",
        Path("data/raw/eve_controlled_session02_20261209_081658.json")
    ),
]

OUTPUT_DIR = Path("data/processed")

CONTROLLED_DOMAINS = {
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
    "httpbin.org",
}

CATEGORIES = {
    "controlled_tls_candidate": [],
    "background_tls_unverified": [],
    "unknown_tcp_protocol": [],
    "other_flows": [],
}

FIELDS = [
    "session_id",
    "source_file",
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
    "flow_age_reported",
    "duration_seconds_exact",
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


def normalize_domain(value):
    if not value:
        return None

    return value.rstrip(".").lower()


def parse_time(value):
    if not value:
        return None

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except (ValueError, TypeError):
        return None


def number(value):
    if value is None:
        return None

    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def tuple_fingerprint(event):
    src = (
        str(event.get("src_ip", "")),
        str(event.get("src_port", ""))
    )

    dst = (
        str(event.get("dest_ip", "")),
        str(event.get("dest_port", ""))
    )

    payload = json.dumps([
        event.get("proto"),
        sorted([src, dst])
    ], separators=(",", ":"))

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()[:16]


def decode_tcp_flags(raw):
    if raw is None:
        return {
            "tcp_fin": None,
            "tcp_syn": None,
            "tcp_rst": None,
            "tcp_psh": None,
            "tcp_ack": None,
            "tcp_urg": None,
        }

    try:
        value = int(str(raw).lower().removeprefix("0x"), 16)
    except ValueError:
        return {
            "tcp_fin": None,
            "tcp_syn": None,
            "tcp_rst": None,
            "tcp_psh": None,
            "tcp_ack": None,
            "tcp_urg": None,
        }

    return {
        "tcp_fin": bool(value & 0x01),
        "tcp_syn": bool(value & 0x02),
        "tcp_rst": bool(value & 0x04),
        "tcp_psh": bool(value & 0x08),
        "tcp_ack": bool(value & 0x10),
        "tcp_urg": bool(value & 0x20),
    }


def calculate_duration(flow):
    start = parse_time(flow.get("start"))
    end = parse_time(flow.get("end"))

    if start is None or end is None:
        return None

    duration = (end - start).total_seconds()

    if duration < 0:
        return None

    return round(duration, 6)


def make_row(session_id, source_file, event,
             tls_events, alert_count, review_group):

    flow = event.get("flow") or {}
    tcp = event.get("tcp") or {}

    duration = calculate_duration(flow)

    packets_server = number(flow.get("pkts_toserver"))
    packets_client = number(flow.get("pkts_toclient"))

    bytes_server = number(flow.get("bytes_toserver"))
    bytes_client = number(flow.get("bytes_toclient"))

    total_packets = None
    if packets_server is not None and packets_client is not None:
        total_packets = packets_server + packets_client

    total_bytes = None
    if bytes_server is not None and bytes_client is not None:
        total_bytes = bytes_server + bytes_client

    packets_per_second = None
    bytes_per_second = None

    if duration is not None and duration > 0:
        if total_packets is not None:
            packets_per_second = round(
                total_packets / duration, 6
            )

        if total_bytes is not None:
            bytes_per_second = round(
                total_bytes / duration, 6
            )

    tls_info = [
        item.get("tls") or {}
        for item in tls_events
    ]

    snis = sorted({
        normalize_domain(item.get("sni"))
        for item in tls_info
    } - {None})

    versions = sorted({
        item.get("version")
        for item in tls_info
        if item.get("version")
    })

    ja3_hashes = sorted({
        (item.get("ja3") or {}).get("hash")
        for item in tls_info
        if (item.get("ja3") or {}).get("hash")
    })

    ja3s_hashes = sorted({
        (item.get("ja3s") or {}).get("hash")
        for item in tls_info
        if (item.get("ja3s") or {}).get("hash")
    })

    ja4_values = sorted({
        item.get("ja4")
        for item in tls_info
        if item.get("ja4")
    })

    row = {
        "session_id": session_id,
        "source_file": source_file,
        "flow_id": event.get("flow_id"),
        "timestamp": event.get("timestamp"),
        "tuple_hash": tuple_fingerprint(event),
        "protocol": event.get("proto"),
        "ip_version": event.get("ip_v"),
        "source_port": event.get("src_port"),
        "destination_port": event.get("dest_port"),
        "app_protocol": event.get("app_proto"),
        "sni": ";".join(snis) if snis else None,
        "tls_version": ";".join(versions) if versions else None,
        "ja3_hash": ";".join(ja3_hashes) if ja3_hashes else None,
        "ja3s_hash": ";".join(ja3s_hashes) if ja3s_hashes else None,
        "ja4": ";".join(ja4_values) if ja4_values else None,
        "flow_start": flow.get("start"),
        "flow_end": flow.get("end"),
        "flow_age_reported": flow.get("age"),
        "duration_seconds_exact": duration,
        "packets_to_server": packets_server,
        "packets_to_client": packets_client,
        "bytes_to_server": bytes_server,
        "bytes_to_client": bytes_client,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "flow_state": flow.get("state"),
        "flow_reason": flow.get("reason"),
        "flow_alerted": bool(
            flow.get("alerted") or alert_count > 0
        ),
        "transactions": flow.get("tx_cnt"),
        "tcp_flags": tcp.get("tcp_flags"),
        "tcp_flags_ts": tcp.get("tcp_flags_ts"),
        "tcp_flags_tc": tcp.get("tcp_flags_tc"),
        "tcp_state": tcp.get("state"),
        "tls_event_count": len(tls_events),
        "alert_event_count": alert_count,
        "review_group": review_group,
    }

    row.update(
        decode_tcp_flags(tcp.get("tcp_flags"))
    )

    return row


def write_csv(path, rows):
    with path.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=FIELDS
        )
        writer.writeheader()
        writer.writerows(rows)


def main():
    all_rows = []
    invalid_total = 0
    event_counts = defaultdict(Counter)
    session_flow_counts = Counter()
    global_flow_ids = []

    print("Đang hợp nhất hai phiên...")

    for session_id, source in SESSIONS:
        if not source.exists():
            raise FileNotFoundError(
                f"Không tìm thấy: {source}"
            )

        flow_events = []
        tls_by_flow = defaultdict(list)
        alerts_by_flow = Counter()

        with source.open("r", encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    invalid_total += 1
                    continue

                kind = event.get("event_type", "unknown")
                event_counts[session_id][kind] += 1

                flow_id = event.get("flow_id")

                if kind == "flow":
                    flow_events.append(event)

                elif kind == "tls" and flow_id is not None:
                    tls_by_flow[flow_id].append(event)

                elif kind == "alert" and flow_id is not None:
                    alerts_by_flow[flow_id] += 1

        session_flow_counts[session_id] = len(flow_events)

        for event in flow_events:
            flow_id = event.get("flow_id")
            protocol = event.get("proto")
            app = event.get("app_proto")

            related_tls = tls_by_flow.get(flow_id, [])
            alert_count = alerts_by_flow.get(flow_id, 0)

            sni_set = {
                normalize_domain(
                    (item.get("tls") or {}).get("sni")
                )
                for item in related_tls
            }
            sni_set.discard(None)

            if protocol == "TCP" and app == "tls":
                if sni_set & CONTROLLED_DOMAINS:
                    group = "controlled_tls_candidate"
                else:
                    group = "background_tls_unverified"

            elif protocol == "TCP" and app in (None, "", "unknown"):
                group = "unknown_tcp_protocol"

            else:
                group = "other_flows"

            row = make_row(
                session_id,
                source.name,
                event,
                related_tls,
                alert_count,
                group
            )

            CATEGORIES[group].append(row)
            all_rows.append(row)
            global_flow_ids.append(flow_id)

    # Kiểm tra định danh.
    if any(flow_id is None for flow_id in global_flow_ids):
        raise ValueError("Có FLOW event thiếu flow_id.")

    duplicate_flow_ids = (
        len(global_flow_ids) - len(set(global_flow_ids))
    )

    if duplicate_flow_ids:
        raise ValueError(
            f"Phát hiện {duplicate_flow_ids} flow_id trùng."
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Dataset tổng hợp.
    write_csv(
        OUTPUT_DIR / "combined_flow_inventory.csv",
        all_rows
    )

    output_names = {
        "controlled_tls_candidate":
            "combined_tls_controlled_candidates.csv",
        "background_tls_unverified":
            "combined_tls_background_unverified.csv",
        "unknown_tcp_protocol":
            "combined_tcp_unknown_protocol.csv",
        "other_flows":
            "combined_other_flows.csv",
    }

    for category, filename in output_names.items():
        write_csv(
            OUTPUT_DIR / filename,
            CATEGORIES[category]
        )

    # Báo cáo chất lượng.
    lines = [
        "HAA-SEC - COMBINED CAPTURE DATASET REPORT",
        "=" * 65,
        f"Invalid JSON lines: {invalid_total}",
        f"Total FLOW records: {len(all_rows)}",
        f"Unique flow_id: {len(set(global_flow_ids))}",
        f"Duplicate flow_id: {duplicate_flow_ids}",
        "",
        "=== SESSION DISTRIBUTION ===",
    ]

    for session_id in session_flow_counts:
        lines.append(
            f"{session_id}: {session_flow_counts[session_id]} FLOW"
        )
        lines.append(
            f"  Events: {dict(event_counts[session_id])}"
        )

    lines.extend([
        "",
        "=== DATASET GROUPS ===",
    ])

    for category, rows in CATEGORIES.items():
        lines.append(f"{category}: {len(rows)}")

    lines.extend([
        "",
        "=== SOURCE TRACEABILITY ===",
        "Each row contains session_id and source_file.",
        "Source IP addresses are not exported.",
        "tuple_hash is a fingerprint, not a model feature.",
        "",
        "=== IMPORTANT LIMITATIONS ===",
        "Controlled means SNI matched a test-domain allowlist.",
        "It does not establish benign ground truth.",
        "Background traffic is unverified, not attack traffic.",
        "HTTP methods are not inferred from encrypted TLS metadata.",
        "No normal/attack labels are generated.",
        "flow_id, timestamp, tuple_hash, SNI and TLS fingerprints",
        "must not be used as initial traffic-volume model features.",
    ])

    report_path = OUTPUT_DIR / "combined_dataset_quality_report.txt"
    report_path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )

    print("\n" + "=" * 65)
    print("HAA-SEC - COMBINED DATASET BUILD COMPLETED")
    print("=" * 65)

    print("Total FLOW:", len(all_rows))
    print("Unique flow_id:", len(set(global_flow_ids)))
    print("Duplicate flow_id:", duplicate_flow_ids)
    print("Invalid JSON:", invalid_total)

    print("\n=== DATASET GROUPS ===")
    for category, rows in CATEGORIES.items():
        print(f"{category}: {len(rows)}")

    print("\n=== OUTPUT FILES ===")
    print("combined_flow_inventory.csv")
    for filename in output_names.values():
        print(filename)
    print("combined_dataset_quality_report.txt")

    print("\nKhông tạo nhãn normal/attack.")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
