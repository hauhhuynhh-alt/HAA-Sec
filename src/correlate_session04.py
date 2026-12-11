
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd


BASE = Path("data")

EVE_FILE = BASE / "raw/eve_controlled_session04_20261211_capture01.json"

MANIFEST_FILE = (
    BASE / "raw/session04_experiment_manifest_20261211_150403_806850.jsonl"
)

OUTPUT_FILE = (
    BASE / "processed/session04_experiment_flow_correlation.csv"
)

REPORT_FILE = (
    BASE / "processed/session04_correlation_report.txt"
)

TLS_TOLERANCE_SECONDS = 1.0
FLOW_TOLERANCE_SECONDS = 1.0


def parse_time(value):
    if not value:
        return None

    result = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if result.tzinfo is None:
        raise ValueError(f"Timestamp thiếu timezone: {value}")

    return result.astimezone(timezone.utc)


def load_manifest():
    records = []

    with MANIFEST_FILE.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line))

    if len(records) != 40:
        raise ValueError(
            f"Expected 40 experiments, got {len(records)}."
        )

    ids = [x["experiment_id"] for x in records]

    if len(set(ids)) != len(ids):
        raise ValueError("experiment_id bị trùng.")

    if not all(x.get("success") for x in records):
        raise ValueError("Manifest có HTTP experiment thất bại.")

    return records


def load_eve():
    records = []
    invalid = 0

    with EVE_FILE.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue

            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                invalid += 1

    return records, invalid


def main():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    manifest = load_manifest()
    events, invalid_json = load_eve()

    start = min(
        parse_time(x["started_at_utc"])
        for x in manifest
    )

    finish = max(
        parse_time(x["finished_at_utc"])
        for x in manifest
    )

    # --------------------------------------------------
    # 1. TLS HTTPBin events in experiment time window
    # --------------------------------------------------

    tls_events = []

    for event in events:
        if event.get("event_type") != "tls":
            continue

        tls = event.get("tls", {})

        if tls.get("sni", "").lower() != "httpbin.org":
            continue

        event_time = parse_time(event.get("timestamp"))

        if event_time is None:
            continue

        if (
            start - timedelta(seconds=TLS_TOLERANCE_SECONDS)
            <= event_time
            <= finish + timedelta(seconds=TLS_TOLERANCE_SECONDS)
        ):
            tls_events.append(event)

    # --------------------------------------------------
    # 2. Load ALL FLOW events from EVE
    #
    # Do not filter FLOW by top-level event timestamp.
    # Suricata may emit FLOW records after flow.end.
    # --------------------------------------------------

    flow_by_id = {}

    for event in events:
        if event.get("event_type") != "flow":
            continue

        flow_id = event.get("flow_id")

        if flow_id is None:
            continue

        flow_id = str(flow_id)

        if flow_id in flow_by_id:
            raise ValueError(
                f"FLOW event trùng flow_id: {flow_id}"
            )

        flow_by_id[flow_id] = event

    # --------------------------------------------------
    # 3. Index TLS events by flow_id
    # --------------------------------------------------

    tls_by_id = {}

    for event in tls_events:
        flow_id = event.get("flow_id")

        if flow_id is None:
            continue

        flow_id = str(flow_id)

        if flow_id in tls_by_id:
            raise ValueError(
                f"TLS event trùng flow_id: {flow_id}"
            )

        tls_by_id[flow_id] = event

    # --------------------------------------------------
    # 4. Match each experiment to one TLS flow
    # --------------------------------------------------

    rows = []
    used_flow_ids = set()

    for experiment in manifest:

        experiment_id = experiment["experiment_id"]

        request_start = parse_time(
            experiment["started_at_utc"]
        )

        request_end = parse_time(
            experiment["finished_at_utc"]
        )

        # TLS timestamp is used to identify the request.
        candidates = []

        for event in tls_events:
            tls_time = parse_time(event.get("timestamp"))

            if (
                request_start
                - timedelta(seconds=TLS_TOLERANCE_SECONDS)
                <= tls_time
                <= request_end
                + timedelta(seconds=TLS_TOLERANCE_SECONDS)
            ):
                candidates.append(event)

        candidate_ids = [
            str(x["flow_id"])
            for x in candidates
            if x.get("flow_id") is not None
        ]

        matched_tls = None
        matched_flow = None

        flow_id = None
        flow_start = None
        flow_end = None
        flow_event_timestamp = None
        flow_duration = None
        flow_event_delay = None
        interval_overlap = False

        flow_state = None
        flow_reason = None

        packets_to_server = None
        packets_to_client = None
        bytes_to_server = None
        bytes_to_client = None

        app_protocol = None
        tls_version = None

        status = "unmatched"

        if len(candidates) > 1:
            status = "ambiguous"

        elif len(candidates) == 1:

            matched_tls = candidates[0]
            flow_id = str(matched_tls["flow_id"])

            if flow_id not in flow_by_id:
                status = "flow_event_missing"

            elif flow_id in used_flow_ids:
                status = "duplicate_flow_assignment"

            else:
                matched_flow = flow_by_id[flow_id]
                flow = matched_flow.get("flow", {})
                tls = matched_tls.get("tls", {})

                flow_start = parse_time(
                    flow.get("start")
                )

                flow_end = parse_time(
                    flow.get("end")
                )

                flow_event_timestamp = parse_time(
                    matched_flow.get("timestamp")
                )

                if (
                    flow_start is None
                    or flow_end is None
                ):
                    status = "flow_interval_missing"

                elif flow_end < flow_start:
                    status = "invalid_flow_interval"

                else:
                    flow_duration = (
                        flow_end - flow_start
                    ).total_seconds()

                    interval_overlap = (
                        flow_start
                        <= request_end + timedelta(
                            seconds=FLOW_TOLERANCE_SECONDS
                        )
                        and
                        flow_end
                        >= request_start - timedelta(
                            seconds=FLOW_TOLERANCE_SECONDS
                        )
                    )

                    if not interval_overlap:
                        status = "flow_time_outside_request"

                    else:
                        status = "matched_unique"
                        used_flow_ids.add(flow_id)

                    if flow_event_timestamp:
                        flow_event_delay = (
                            flow_event_timestamp - flow_end
                        ).total_seconds()

                flow_state = flow.get("state")
                flow_reason = flow.get("reason")

                packets_to_server = flow.get(
                    "pkts_toserver"
                )

                packets_to_client = flow.get(
                    "pkts_toclient"
                )

                bytes_to_server = flow.get(
                    "bytes_toserver"
                )

                bytes_to_client = flow.get(
                    "bytes_toclient"
                )

                app_protocol = (
                    matched_flow.get("app_proto")
                    or flow.get("app_proto")
                    or matched_tls.get("app_proto")
                )

                tls_version = tls.get("version")

        tls_timestamp = (
            matched_tls.get("timestamp")
            if matched_tls else None
        )

        rows.append({
            "experiment_id": experiment_id,
            "session_id": "session04",
            "sequence_index": experiment.get("sequence_index"),
            "repeat_index": experiment.get("repeat_index"),

            "http_method": experiment["http_method"],
            "url": experiment["url"],
            "expected_payload_bytes": experiment.get(
                "expected_payload_bytes"
            ),

            "started_at_utc": experiment["started_at_utc"],
            "finished_at_utc": experiment["finished_at_utc"],
            "experiment_duration_seconds": experiment.get(
                "elapsed_seconds"
            ),

            "http_status": experiment.get("http_status"),
            "downloaded_bytes": experiment.get("downloaded_bytes"),
            "uploaded_bytes": experiment.get("uploaded_bytes"),
            "experiment_success": experiment.get("success"),

            "candidate_flow_count": len(candidate_ids),
            "candidate_flow_ids": ";".join(candidate_ids),

            "correlation_status": status,

            "flow_id": flow_id,
            "tls_timestamp": tls_timestamp,

            "flow_event_timestamp": (
                matched_flow.get("timestamp")
                if matched_flow else None
            ),

            "flow_start": (
                flow_start.isoformat()
                if flow_start else None
            ),

            "flow_end": (
                flow_end.isoformat()
                if flow_end else None
            ),

            "duration_seconds_exact": flow_duration,
            "flow_event_delay_seconds": flow_event_delay,
            "flow_interval_overlaps_request": interval_overlap,

            "packets_to_server": packets_to_server,
            "packets_to_client": packets_to_client,
            "bytes_to_server": bytes_to_server,
            "bytes_to_client": bytes_to_client,

            "flow_state": flow_state,
            "flow_reason": flow_reason,
            "app_protocol": app_protocol,
            "tls_version": tls_version,
            "sni": (
                matched_tls.get("tls", {}).get("sni")
                if matched_tls else None
            ),
        })

    result = pd.DataFrame(rows)

    result.to_csv(
        OUTPUT_FILE,
        index=False,
    )

    # --------------------------------------------------
    # 5. Generate audit report
    # --------------------------------------------------

    report = []

    def add(message=""):
        report.append(str(message))
        print(message)

    status_counts = Counter(
        result["correlation_status"]
    )

    successful_matches = int(
        (result["correlation_status"] == "matched_unique").sum()
    )

    overlap_count = int(
        result["flow_interval_overlaps_request"].sum()
    )

    valid_durations = pd.to_numeric(
        result["duration_seconds_exact"],
        errors="coerce"
    )

    delays = pd.to_numeric(
        result["flow_event_delay_seconds"],
        errors="coerce"
    )

    add("=" * 70)
    add("HAA-SEC - SESSION 04 CORRELATION REPORT")
    add("=" * 70)

    add(f"HTTP experiments: {len(manifest)}")
    add(f"Successful HTTP experiments: {sum(x['success'] for x in manifest)}")
    add(f"Invalid EVE JSON: {invalid_json}")
    add(f"Total EVE events: {len(events)}")
    add(f"TLS HTTPBin events: {len(tls_events)}")
    add(f"Unique TLS flow IDs: {len(tls_by_id)}")
    add(f"Unique FLOW IDs: {len(flow_by_id)}")

    add("\n=== CORRELATION STATUS ===")

    for key, value in sorted(status_counts.items()):
        add(f"{key}: {value}")

    add("\n=== FLOW INTERVAL VALIDATION ===")
    add(f"Intervals overlapping experiment: {overlap_count}/{len(result)}")
    add(f"Valid exact durations: {valid_durations.notna().sum()}/{len(result)}")

    add("\n=== FLOW EVENT EMISSION DELAY ===")
    add(
        f"FLOW events with delay data: {delays.notna().sum()}"
    )

    if delays.notna().any():
        add(f"Median delay (seconds): {delays.median():.6f}")
        add(f"Maximum delay (seconds): {delays.max():.6f}")

    add("\n=== HTTP METHOD DISTRIBUTION ===")
    add(result["http_method"].value_counts().to_string())

    add("\n=== FINAL CHECK ===")

    passed = (
        len(result) == 40
        and successful_matches == 40
        and result["experiment_id"].nunique() == 40
        and result["flow_id"].nunique() == 40
        and result["flow_id"].notna().all()
        and overlap_count == 40
        and valid_durations.notna().all()
        and (valid_durations >= 0).all()
        and invalid_json == 0
    )

    add(
        "Overall integrity: "
        + ("PASS" if passed else "REVIEW REQUIRED")
    )

    add("\nLimitations:")
    add("TLS SNI and TLS timestamp identify the HTTP experiment.")
    add("FLOW is joined using the exact Suricata flow_id.")
    add("FLOW event timestamp may be later than flow.end.")
    add("flow.start and flow.end are used for interval validation.")
    add("No normal/attack labels are generated.")

    add(f"\nOutput: {OUTPUT_FILE}")
    add(f"Report: {REPORT_FILE}")

    REPORT_FILE.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    add("Hoàn tất.")


if __name__ == "__main__":
    main()
