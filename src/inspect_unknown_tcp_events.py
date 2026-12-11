import json
from collections import Counter, defaultdict
from pathlib import Path


EVE_FILE = Path("/var/log/suricata/eve.json")


def main():
    if not EVE_FILE.exists():
        print("Không tìm thấy EVE JSON.")
        return

    events_by_flow = defaultdict(list)
    unknown_tcp = []

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            flow_id = event.get("flow_id")

            if flow_id is not None:
                events_by_flow[flow_id].append(event)

            if (
                event.get("event_type") == "flow"
                and event.get("proto") == "TCP"
                and not event.get("app_proto")
            ):
                unknown_tcp.append(event)

    print("=" * 70)
    print("HAA-SEC - UNKNOWN TCP EVENT CORRELATION")
    print("=" * 70)

    print("Số TCP flows chưa nhận diện app protocol:",
          len(unknown_tcp))

    for event in unknown_tcp:
        flow_id = event.get("flow_id")
        flow = event.get("flow") or {}
        tcp = event.get("tcp") or {}

        related = events_by_flow.get(flow_id, [])

        counts = Counter(
            item.get("event_type", "unknown")
            for item in related
        )

        print("\n" + "-" * 70)
        print("Flow ID:", flow_id)
        print("Timestamp:", event.get("timestamp"))

        print("\n[CONNECTION]")
        print("Source port:", event.get("src_port"))
        print("Destination port:", event.get("dest_port"))
        print("Duration:", flow.get("age"))
        print("Start:", flow.get("start"))
        print("End:", flow.get("end"))
        print("Flow state:", flow.get("state"))
        print("Flow reason:", flow.get("reason"))

        print("\n[TRAFFIC]")
        print("Packets to server:", flow.get("pkts_toserver"))
        print("Packets to client:", flow.get("pkts_toclient"))
        print("Bytes to server:", flow.get("bytes_toserver"))
        print("Bytes to client:", flow.get("bytes_toclient"))

        print("\n[TCP]")
        print("TCP flags:", tcp.get("tcp_flags"))
        print("TCP flags to server:", tcp.get("tcp_flags_ts"))
        print("TCP flags to client:", tcp.get("tcp_flags_tc"))
        print("TCP state:", tcp.get("state"))

        print("\n[RELATED EVENT COUNTS]")
        print(dict(counts))

        print("\n[RELATED APPLICATION EVENTS]")

        found_application_event = False

        for item in related:
            kind = item.get("event_type")

            if kind == "flow":
                continue

            found_application_event = True

            if kind == "tls":
                tls = item.get("tls") or {}
                print(
                    "TLS:",
                    "SNI =", tls.get("sni"),
                    "| Version =", tls.get("version")
                )

            elif kind == "http":
                http = item.get("http") or {}
                print(
                    "HTTP:",
                    "Host =", http.get("hostname"),
                    "| Method =", http.get("http_method"),
                    "| Status =", http.get("status")
                )

            elif kind == "alert":
                alert = item.get("alert") or {}
                print(
                    "ALERT:",
                    "Signature =", alert.get("signature"),
                    "| Category =", alert.get("category"),
                    "| Severity =", alert.get("severity")
                )

            elif kind == "dns":
                dns = item.get("dns") or {}
                queries = [
                    q.get("rrname")
                    for q in dns.get("queries", [])
                ]
                print("DNS:", queries)

            else:
                print("Other event:", kind)

        if not found_application_event:
            print("Không có application event liên quan.")

    print("\n" + "=" * 70)
    print("Hoàn tất truy vết.")


if __name__ == "__main__":
    main()
