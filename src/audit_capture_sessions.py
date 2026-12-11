import json
from collections import Counter, defaultdict
from pathlib import Path


RAW_DIR = Path("data/raw")

FILES = sorted(
    RAW_DIR.glob("eve_controlled*.json")
)


def audit_file(path):
    counts = Counter()
    protocols = Counter()
    applications = Counter()
    sni_counts = Counter()

    flow_ids = set()
    tls_flow_ids = set()
    alerts = 0
    invalid = 0
    total_lines = 0

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            total_lines += 1

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                invalid += 1
                continue

            kind = event.get("event_type", "unknown")
            counts[kind] += 1

            if kind == "flow":
                flow_id = event.get("flow_id")

                if flow_id is not None:
                    flow_ids.add(flow_id)

                protocols[event.get("proto", "unknown")] += 1

                applications[
                    event.get("app_proto") or "unknown"
                ] += 1

            elif kind == "tls":
                flow_id = event.get("flow_id")

                if flow_id is not None:
                    tls_flow_ids.add(flow_id)

                tls = event.get("tls") or {}
                sni = tls.get("sni")

                if sni:
                    sni_counts[sni.lower()] += 1

            elif kind == "alert":
                alerts += 1

    return {
        "file": path.name,
        "total_lines": total_lines,
        "invalid": invalid,
        "events": counts,
        "flow_ids": flow_ids,
        "tls_flow_ids": tls_flow_ids,
        "protocols": protocols,
        "applications": applications,
        "sni": sni_counts,
        "alerts": alerts,
    }


def main():
    print("=" * 70)
    print("HAA-SEC - CAPTURE SESSION AUDIT")
    print("=" * 70)

    if not FILES:
        print("Không tìm thấy file EVE JSON.")
        return

    reports = []

    for path in FILES:
        report = audit_file(path)
        reports.append(report)

        print("\n" + "-" * 70)
        print("FILE:", report["file"])
        print("Total lines:", report["total_lines"])
        print("Invalid JSON:", report["invalid"])

        print("\nEVENT DISTRIBUTION")
        print(report["events"])

        print("\nFLOW")
        print("Total FLOW:", report["events"]["flow"])
        print("Unique flow_id:", len(report["flow_ids"]))

        print("\nNETWORK PROTOCOL")
        print(report["protocols"])

        print("\nAPPLICATION PROTOCOL")
        print(report["applications"])

        print("\nTLS")
        print("TLS events:", report["events"]["tls"])
        print("TLS flow IDs:", len(report["tls_flow_ids"]))
        print(
            "TLS linked to FLOW:",
            len(report["tls_flow_ids"] & report["flow_ids"])
        )

        print("\nTLS SNI DISTRIBUTION")
        for domain, count in report["sni"].most_common():
            print(f"{domain}: {count}")

        print("\nALERTS:", report["alerts"])

    # Kiểm tra flow_id trùng giữa các phiên.
    print("\n" + "=" * 70)
    print("CROSS-SESSION CHECK")
    print("=" * 70)

    all_ids = []

    for report in reports:
        all_ids.extend(report["flow_ids"])

    print("Tổng unique flow_id cộng dồn:",
          sum(len(r["flow_ids"]) for r in reports))

    print("Tổng flow_id duy nhất toàn bộ:",
          len(set(all_ids)))

    print("Flow ID trùng giữa các phiên:",
          sum(len(r["flow_ids"]) for r in reports) - len(set(all_ids)))

    print("\nHoàn tất.")


if __name__ == "__main__":
    main()
