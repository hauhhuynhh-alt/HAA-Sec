import hashlib
import json
from pathlib import Path

import pandas as pd


EVE_FILE = Path("/var/log/suricata/eve.json")


def make_tuple_hash(event):
    src = (
        str(event.get("src_ip", "")),
        str(event.get("src_port", ""))
    )

    dst = (
        str(event.get("dest_ip", "")),
        str(event.get("dest_port", ""))
    )

    endpoints = sorted([src, dst])

    payload = json.dumps([
        event.get("proto"),
        endpoints
    ])

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()[:16]


def main():
    records = []

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "flow":
                continue

            flow = event.get("flow") or {}
            tcp = event.get("tcp") or {}

            records.append({
                "flow_id": event.get("flow_id"),
                "timestamp": event.get("timestamp"),
                "tuple_hash": make_tuple_hash(event),
                "protocol": event.get("proto"),
                "source_port": event.get("src_port"),
                "destination_port": event.get("dest_port"),
                "app_protocol": event.get("app_proto"),
                "flow_start": flow.get("start"),
                "flow_end": flow.get("end"),
                "duration": flow.get("age"),
                "flow_state": flow.get("state"),
                "flow_reason": flow.get("reason"),
                "packets_to_server": flow.get("pkts_toserver"),
                "packets_to_client": flow.get("pkts_toclient"),
                "bytes_to_server": flow.get("bytes_toserver"),
                "bytes_to_client": flow.get("bytes_toclient"),
                "tcp_flags": tcp.get("tcp_flags"),
                "tcp_flags_ts": tcp.get("tcp_flags_ts"),
                "tcp_flags_tc": tcp.get("tcp_flags_tc"),
                "tcp_state": tcp.get("state"),
            })

    df = pd.DataFrame(records)

    if df.empty:
        print("Không có FLOW records.")
        return

    df["flow_start_parsed"] = pd.to_datetime(
        df["flow_start"], utc=True, errors="coerce"
    )

    print("=" * 70)
    print("HAA-SEC - FLOW EXCEPTIONS INSPECTION")
    print("=" * 70)

    # Nhóm 1: Các bộ 5-tuple bị lặp.
    print("\n=== REPEATED 5-TUPLE ===")

    counts = df["tuple_hash"].value_counts()
    repeated_hashes = counts[counts > 1].index

    repeated = df[
        df["tuple_hash"].isin(repeated_hashes)
    ].sort_values(["tuple_hash", "flow_start_parsed"])

    if repeated.empty:
        print("Không có bộ 5-tuple bị lặp.")
    else:
        columns = [
            "tuple_hash",
            "flow_id",
            "timestamp",
            "source_port",
            "destination_port",
            "flow_start",
            "flow_end",
            "duration",
            "flow_state",
            "packets_to_server",
            "packets_to_client",
            "bytes_to_server",
            "bytes_to_client",
        ]

        print(repeated[columns].to_string(index=False))

    # Nhóm 2: TCP chưa nhận diện application protocol.
    print("\n=== TCP UNKNOWN APPLICATION ===")

    unknown_tcp = df[
        (df["protocol"] == "TCP") &
        (df["app_protocol"].isna())
    ].copy()

    print("Số lượng:", len(unknown_tcp))

    if not unknown_tcp.empty:
        columns = [
            "flow_id",
            "timestamp",
            "source_port",
            "destination_port",
            "duration",
            "flow_state",
            "flow_reason",
            "packets_to_server",
            "packets_to_client",
            "bytes_to_server",
            "bytes_to_client",
            "tcp_flags",
            "tcp_flags_ts",
            "tcp_flags_tc",
            "tcp_state",
        ]

        print(unknown_tcp[columns].to_string(index=False))

    print("\nHoàn tất.")


if __name__ == "__main__":
    main()
