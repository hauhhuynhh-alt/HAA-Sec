import json
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd


CANDIDATE_FILE = Path("data/processed/anomaly_candidates_review.csv")
EVE_FILE = Path("/var/log/suricata/eve.json")


def parse_timestamp(value):
    return pd.to_datetime(value, utc=True, errors="coerce")


def main():
    candidates = pd.read_csv(CANDIDATE_FILE)
    candidates["_time"] = candidates["timestamp"].apply(parse_timestamp)

    target_times = set(candidates["_time"].dropna())

    # Bước 1: Lấy flow_id từ các FLOW event khớp timestamp.
    flow_records = {}

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "flow":
                continue

            timestamp = parse_timestamp(event.get("timestamp"))

            if timestamp not in target_times:
                continue

            flow_id = event.get("flow_id")

            if flow_id is not None:
                flow_records[flow_id] = event

    candidate_ids = set(flow_records)

    # Bước 2: Thu thập tất cả sự kiện có cùng flow_id.
    related_events = defaultdict(list)

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            flow_id = event.get("flow_id")

            if flow_id in candidate_ids:
                related_events[flow_id].append(event)

    print("=" * 70)
    print("HAA-SEC - CORRELATE SURICATA EVENTS")
    print("=" * 70)
    print(f"Số ứng viên ban đầu: {len(candidates)}")
    print(f"Số flow_id tìm thấy: {len(candidate_ids)}")

    total_alerts = 0

    for _, candidate in candidates.iterrows():
        timestamp = candidate["_time"]

        matched_ids = [
            flow_id
            for flow_id, event in flow_records.items()
            if parse_timestamp(event.get("timestamp")) == timestamp
        ]

        if not matched_ids:
            print(f"\nKhông tìm thấy flow_id cho {timestamp}")
            continue

        flow_id = matched_ids[0]
        flow_event = flow_records[flow_id]
        flow = flow_event.get("flow") or {}
        tcp = flow_event.get("tcp") or {}

        events = related_events.get(flow_id, [])
        event_counts = Counter(
            event.get("event_type", "unknown")
            for event in events
        )

        alerts = [
            event.get("alert", {})
            for event in events
            if event.get("event_type") == "alert"
        ]

        total_alerts += len(alerts)

        print("\n" + "-" * 70)
        print(f"Flow ID: {flow_id}")
        print(f"Timestamp: {candidate['timestamp']}")
        print(f"Anomaly score: {candidate['anomaly_score']:.6f}")

        print("\n[FLOW]")
        print(f"App protocol : {flow_event.get('app_proto')}")
        print(f"Start        : {flow.get('start')}")
        print(f"End          : {flow.get('end')}")
        print(f"Duration     : {flow.get('age')}")
        print(f"State        : {flow.get('state')}")
        print(f"Reason       : {flow.get('reason')}")
        print(f"Alerted      : {flow.get('alerted')}")

        print("\n[TCP]")
        print(f"TCP flags    : {tcp.get('tcp_flags')}")
        print(f"TCP state    : {tcp.get('state')}")
        print(f"SYN          : {tcp.get('syn')}")
        print(f"ACK          : {tcp.get('ack')}")
        print(f"FIN          : {tcp.get('fin')}")
        print(f"RST          : {tcp.get('rst')}")
        print(f"PSH          : {tcp.get('psh')}")

        print("\n[RELATED EVE EVENTS]")
        print(dict(event_counts))

        if alerts:
            print("\n[SURICATA ALERTS]")
            for alert in alerts:
                print(f"Signature : {alert.get('signature')}")
                print(f"Category  : {alert.get('category')}")
                print(f"Severity  : {alert.get('severity')}")
        else:
            print("\n[SURICATA ALERTS]")
            print("Không tìm thấy alert event liên quan.")

    print("\n" + "=" * 70)
    print("TỔNG KẾT")
    print("=" * 70)
    print(f"Tổng flow được đối chiếu: {len(candidate_ids)}")
    print(f"Tổng alert event liên quan: {total_alerts}")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
