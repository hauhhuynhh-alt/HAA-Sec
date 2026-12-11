import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd


CANDIDATE_FILE = Path("data/processed/anomaly_candidates_review.csv")
EVE_FILE = Path("/var/log/suricata/eve.json")


def parse_time(value):
    return pd.to_datetime(value, utc=True, errors="coerce")


def make_tuple_hash(event):
    """
    Tạo dấu vân tay từ giao thức và hai đầu kết nối.
    Không xuất địa chỉ IP ra màn hình.
    Chuẩn hóa thứ tự hai đầu để nhận diện cả hai chiều.
    """
    proto = event.get("proto", "")
    src = (str(event.get("src_ip", "")), str(event.get("src_port", "")))
    dst = (str(event.get("dest_ip", "")), str(event.get("dest_port", "")))

    endpoints = sorted([src, dst])

    payload = json.dumps(
        [proto, endpoints],
        ensure_ascii=False
    ).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()[:16]


def main():
    if not CANDIDATE_FILE.exists() or not EVE_FILE.exists():
        print("Không tìm thấy tệp đầu vào.")
        return

    candidates = pd.read_csv(CANDIDATE_FILE)
    candidates["_time"] = candidates["timestamp"].apply(parse_time)

    target_times = set(candidates["_time"].dropna())

    matched = []

    print("Đang kiểm tra danh tính các luồng...")

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "flow":
                continue

            timestamp = parse_time(event.get("timestamp"))

            if timestamp not in target_times:
                continue

            flow = event.get("flow") or {}
            tcp = event.get("tcp") or {}

            flow_end = parse_time(flow.get("end"))
            flow_start = parse_time(flow.get("start"))

            age = flow.get("age")
            elapsed_after_end = None

            if not pd.isna(timestamp) and not pd.isna(flow_end):
                elapsed_after_end = (
                    timestamp - flow_end
                ).total_seconds()

            matched.append({
                "flow_id": event.get("flow_id"),
                "timestamp": timestamp,
                "tuple_hash": make_tuple_hash(event),
                "protocol": event.get("proto"),
                "source_port": event.get("src_port"),
                "destination_port": event.get("dest_port"),
                "app_protocol": event.get("app_proto"),
                "flow_start": flow_start,
                "flow_end": flow_end,
                "age": age,
                "event_after_end_seconds": elapsed_after_end,
                "flow_state": flow.get("state"),
                "flow_reason": flow.get("reason"),
                "tcp_flags": tcp.get("tcp_flags"),
                "tcp_flags_ts": tcp.get("tcp_flags_ts"),
                "tcp_flags_tc": tcp.get("tcp_flags_tc"),
                "tcp_state": tcp.get("state"),
            })

    result = pd.DataFrame(matched)

    print("\n" + "=" * 70)
    print("HAA-SEC - FLOW IDENTITY AUDIT")
    print("=" * 70)

    if result.empty:
        print("Không tìm thấy FLOW event tương ứng.")
        return

    print(f"Số ứng viên: {len(candidates)}")
    print(f"Số FLOW event khớp: {len(result)}")
    print(f"Số flow_id khác nhau: {result['flow_id'].nunique()}")
    print(f"Số bộ 5 thuộc tính khác nhau: {result['tuple_hash'].nunique()}")

    print("\n=== CHI TIẾT TỪNG LUỒNG ===")

    columns = [
        "flow_id",
        "tuple_hash",
        "source_port",
        "destination_port",
        "app_protocol",
        "age",
        "event_after_end_seconds",
        "flow_state",
        "flow_reason",
        "tcp_flags",
        "tcp_flags_ts",
        "tcp_flags_tc",
        "tcp_state",
    ]

    print(result[columns].to_string(index=False))

    print("\n=== KIỂM TRA BỘ 5 BỊ LẶP ===")

    groups = (
        result.groupby("tuple_hash")
        .agg(
            number_of_flows=("flow_id", "nunique"),
            flow_ids=("flow_id", lambda x: ", ".join(map(str, x))),
            source_ports=("source_port", "unique"),
            destination_ports=("destination_port", "unique"),
        )
        .reset_index()
        .sort_values("number_of_flows", ascending=False)
    )

    repeated = groups[groups["number_of_flows"] > 1]

    if repeated.empty:
        print("Không có bộ 5 thuộc tính nào bị lặp.")
    else:
        print(repeated.to_string(index=False))

    print("\n=== THỐNG KÊ TRẠNG THÁI ===")
    print("App protocol:")
    print(result["app_protocol"].fillna("None").value_counts().to_string())

    print("\nTCP flags:")
    print(result["tcp_flags"].fillna("Missing").value_counts().to_string())

    print("\nFlow state:")
    print(result["flow_state"].fillna("Missing").value_counts().to_string())

    print("\n=== KIỂM TRA TIẾN TRÌNH SURICATA HIỆN TẠI ===")

    try:
        import psutil

        processes = []

        for process in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                if "suricata" in (process.info["name"] or "").lower():
                    processes.append({
                        "pid": process.info["pid"],
                        "command": " ".join(process.info["cmdline"] or []),
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        print(f"Số tiến trình Suricata hiện tại: {len(processes)}")

        for process in processes:
            print(f"PID: {process['pid']} | {process['command']}")

    except ImportError:
        print("Không thể kiểm tra tiến trình vì thiếu psutil.")

    print("\nHoàn tất kiểm tra.")


if __name__ == "__main__":
    main()
