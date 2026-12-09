
"""
HAA-Sec: Module đọc và thống kê sự kiện Suricata EVE JSON.
"""

import json
from collections import Counter
from pathlib import Path


EVE_PATH = Path("/var/log/suricata/eve.json")


def read_suricata_events(path: Path = EVE_PATH):
    """Đọc các sự kiện JSON được Suricata ghi lại."""

    if not path.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp: {path}")

    counts = Counter()
    alerts = []
    invalid_lines = 0
    total_events = 0

    with path.open("r", encoding="utf-8", errors="replace") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                invalid_lines += 1
                continue

            if not isinstance(event, dict):
                invalid_lines += 1
                continue

            event_type = event.get("event_type", "unknown")
            counts[event_type] += 1
            total_events += 1

            if event_type == "alert":
                alert = event.get("alert", {})

                alerts.append({
                    "timestamp": event.get("timestamp"),
                    "source_ip": event.get("src_ip"),
                    "destination_ip": event.get("dest_ip"),
                    "protocol": event.get("proto"),
                    "signature": alert.get("signature"),
                    "severity": alert.get("severity"),
                })

    return {
        "total_events": total_events,
        "event_counts": counts,
        "invalid_lines": invalid_lines,
        "alerts": alerts,
    }


def main():
    try:
        result = read_suricata_events()

        print("=" * 55)
        print("HAA-SEC - SURICATA EVENT READER")
        print("=" * 55)

        print(f"Tổng sự kiện: {result['total_events']}")
        print(f"Dòng JSON lỗi: {result['invalid_lines']}")

        print("\nTHỐNG KÊ LOẠI SỰ KIỆN")

        for event_type, count in result["event_counts"].most_common():
            print(f"{event_type}: {count}")

        print(f"\nSố cảnh báo: {len(result['alerts'])}")

        if result["alerts"]:
            print("\nNĂM CẢNH BÁO GẦN NHẤT")

            for alert in result["alerts"][-5:]:
                print("-" * 45)
                print("Thời gian:", alert["timestamp"])
                print("Nguồn:", alert["source_ip"])
                print("Đích:", alert["destination_ip"])
                print("Giao thức:", alert["protocol"])
                print("Chữ ký:", alert["signature"])
                print("Mức độ:", alert["severity"])

        print("\nĐỌC DỮ LIỆU HOÀN TẤT")

    except (FileNotFoundError, PermissionError) as error:
        print(f"Lỗi truy cập dữ liệu: {error}")


if __name__ == "__main__":
    main()
