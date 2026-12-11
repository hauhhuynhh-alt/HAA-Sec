import json
from pathlib import Path

import pandas as pd


CANDIDATE_FILE = Path("data/processed/anomaly_candidates_review.csv")
EVE_FILE = Path("/var/log/suricata/eve.json")


def main():
    if not CANDIDATE_FILE.exists():
        print(f"Không tìm thấy: {CANDIDATE_FILE}")
        return

    if not EVE_FILE.exists():
        print(f"Không tìm thấy: {EVE_FILE}")
        return

    candidates = pd.read_csv(CANDIDATE_FILE)

    candidates["_time"] = pd.to_datetime(
        candidates["timestamp"],
        utc=True,
        errors="coerce"
    )

    target_times = set(candidates["_time"].dropna())

    score_by_time = (
        candidates.groupby("_time")["anomaly_score"]
        .max()
        .to_dict()
    )

    matches = []

    print("Đang đối chiếu với Suricata EVE log...")

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "flow":
                continue

            timestamp = pd.to_datetime(
                event.get("timestamp"),
                utc=True,
                errors="coerce"
            )

            if pd.isna(timestamp) or timestamp not in target_times:
                continue

            flow = event.get("flow") or {}

            matches.append({
                "timestamp_utc": timestamp.isoformat(),
                "flow_id": event.get("flow_id"),
                "protocol": event.get("proto"),
                "source_port": event.get("src_port"),
                "destination_port": event.get("dest_port"),
                "duration": flow.get("age"),
                "packets_to_server": flow.get("pkts_toserver"),
                "packets_to_client": flow.get("pkts_toclient"),
                "bytes_to_server": flow.get("bytes_toserver"),
                "bytes_to_client": flow.get("bytes_toclient"),
                "anomaly_score": score_by_time.get(timestamp),
            })

    print("\n" + "=" * 65)
    print("HAA-SEC - TRUY VẾT ANOMALY CANDIDATES")
    print("=" * 65)

    if not matches:
        print("Không tìm thấy bản ghi FLOW khớp timestamp.")
        print("Cần kiểm tra định dạng timestamp giữa hai tệp.")
        return

    result = pd.DataFrame(matches)

    print(f"Số ứng viên trong CSV: {len(candidates)}")
    print(f"Số bản ghi FLOW tìm thấy trong EVE: {len(result)}")
    print(
        "Số flow_id khác nhau:",
        result["flow_id"].nunique(dropna=True)
    )

    print("\n=== CÁC BẢN GHI ĐỐI CHIẾU ===")

    print(
        result[
            [
                "timestamp_utc",
                "flow_id",
                "protocol",
                "source_port",
                "destination_port",
                "duration",
                "packets_to_server",
                "packets_to_client",
                "anomaly_score",
            ]
        ].to_string(index=False)
    )

    print("\n=== THỐNG KÊ THEO FLOW_ID ===")

    summary = (
        result.groupby("flow_id", dropna=False)
        .agg(
            so_ban_ghi=("timestamp_utc", "count"),
            so_diem_bat_thuong=("anomaly_score", "nunique"),
            diem_cao_nhat=("anomaly_score", "max"),
            thoi_diem_dau=("timestamp_utc", "min"),
            thoi_diem_cuoi=("timestamp_utc", "max"),
        )
        .reset_index()
        .sort_values("so_ban_ghi", ascending=False)
    )

    print(summary.to_string(index=False))

    print("\nHoàn tất truy vết.")


if __name__ == "__main__":
    main()
