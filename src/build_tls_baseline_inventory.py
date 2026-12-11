import json
from collections import Counter, defaultdict
from pathlib import Path


EVE_FILE = Path("/var/log/suricata/eve.json")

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


def normalize_domain(value):
    if not value:
        return None
    return value.rstrip(".").lower()


def main():
    events_by_flow = defaultdict(list)
    flow_events = []

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            flow_id = event.get("flow_id")

            if flow_id is not None:
                events_by_flow[flow_id].append(event)

            if event.get("event_type") == "flow":
                flow_events.append(event)

    tcp_flows = [
        event for event in flow_events
        if event.get("proto") == "TCP"
    ]

    tls_flows = [
        event for event in tcp_flows
        if event.get("app_proto") == "tls"
    ]

    matched = []
    unmatched = []
    no_tls_event = []

    domain_counts = Counter()

    for flow in tls_flows:
        flow_id = flow.get("flow_id")

        related_tls = [
            event for event in events_by_flow[flow_id]
            if event.get("event_type") == "tls"
        ]

        if not related_tls:
            no_tls_event.append(flow_id)
            continue

        snis = {
            normalize_domain(
                (event.get("tls") or {}).get("sni")
            )
            for event in related_tls
        }

        snis.discard(None)

        for sni in snis:
            domain_counts[sni] += 1

        verified = bool(snis & TEST_DOMAINS)

        item = {
            "flow_id": flow_id,
            "sni": sorted(snis),
            "verified_test_domain": verified,
        }

        if verified:
            matched.append(item)
        else:
            unmatched.append(item)

    print("=" * 65)
    print("HAA-SEC - TLS BASELINE INVENTORY")
    print("=" * 65)

    print("Total TCP flows:", len(tcp_flows))
    print("TCP TLS flows:", len(tls_flows))
    print("TLS flows matched to test domains:", len(matched))
    print("TLS flows with other or unknown domains:", len(unmatched))
    print("TLS flows without TLS event:", len(no_tls_event))

    print("\n=== DOMAIN DISTRIBUTION ===")
    for domain, count in domain_counts.most_common():
        category = (
            "TEST DOMAIN"
            if domain in TEST_DOMAINS
            else "OTHER DOMAIN"
        )
        print(f"{domain}: {count} ({category})")

    print("\n=== VERIFIED BASELINE CANDIDATES ===")
    for item in matched:
        print(
            "Flow ID:", item["flow_id"],
            "| SNI:", ", ".join(item["sni"])
        )

    print("\n=== UNMATCHED TLS FLOWS ===")
    for item in unmatched:
        print(
            "Flow ID:", item["flow_id"],
            "| SNI:", ", ".join(item["sni"]) or "missing"
        )

    print("\nHoàn tất.")


if __name__ == "__main__":
    main()
