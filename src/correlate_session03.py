
import csv
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


EVE_FILE = Path(
    "data/raw/eve_controlled_session03_20261209_084041.json"
)

MANIFEST_FILE = Path(
    "data/raw/session03_experiment_manifest_20261209_133824.jsonl"
)

OUTPUT_DIR = Path("data/processed")

TOLERANCE_SECONDS = 0.5


def parse_time(value):
    if not value:
        return None

    try:
        result = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if result.tzinfo is None:
            result = result.replace(tzinfo=timezone.utc)

        return result.astimezone(timezone.utc)

    except (ValueError, TypeError):
        return None


def load_manifest():
    experiments = []

    with MANIFEST_FILE.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Manifest JSON lỗi tại dòng {line_number}"
                ) from exc

            item["_start"] = parse_time(
                item.get("started_at_utc")
            )

            item["_end"] = parse_time(
                item.get("finished_at_utc")
            )

            if item["_start"] is None or item["_end"] is None:
                raise ValueError(
                    f"Timestamp không hợp lệ: {item.get('experiment_id')}"
                )

            experiments.append(item)

    return experiments


def load_eve():
    tls_by_flow = defaultdict(list)
    flows_by_id = {}
    event_counts = defaultdict(int)
    invalid_lines = 0

    with EVE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                invalid_lines += 1
                continue

            kind = event.get("event_type", "unknown")
            event_counts[kind] += 1

            flow_id = event.get("flow_id")

            if flow_id is None:
                continue

            if kind == "tls":
                tls = event.get("tls") or {}

                if (tls.get("sni") or "").lower() == "httpbin.org":
                    tls_by_flow[flow_id].append(event)

            elif kind == "flow":
                flows_by_id[flow_id] = event

    return tls_by_flow, flows_by_id, event_counts, invalid_lines


def temporal_distance(start, end, request_start, request_end):
    tolerance = timedelta(seconds=TOLERANCE_SECONDS)

    expanded_start = request_start - tolerance
    expanded_end = request_end + tolerance

    if start <= expanded_end and end >= expanded_start:
        return 0.0

    if end < expanded_start:
        return (expanded_start - end).total_seconds()

    return (start - expanded_end).total_seconds()


def main():
    if not EVE_FILE.exists():
        raise FileNotFoundError(EVE_FILE)

    if not MANIFEST_FILE.exists():
        raise FileNotFoundError(MANIFEST_FILE)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    experiments = load_manifest()

    tls_by_flow, flows_by_id, event_counts, invalid = load_eve()

    # Chỉ giữ flow_id có TLS event với SNI httpbin.org.
    httpbin_flow_ids = set(tls_by_flow)

    output_rows = []
    used_flow_ids = set()

    print("=" * 70)
    print("HAA-SEC - SESSION 03 EXPERIMENT CORRELATION")
    print("=" * 70)

    print("Số HTTP experiments:", len(experiments))
    print("Số HTTPBin TLS flow IDs:", len(httpbin_flow_ids))
    print("Số FLOW events:", len(flows_by_id))
    print("Invalid EVE JSON:", invalid)

    for experiment in experiments:
        request_start = experiment["_start"]
        request_end = experiment["_end"]

        candidates = []

        for flow_id in httpbin_flow_ids:
            flow_event = flows_by_id.get(flow_id)

            if flow_event is None:
                continue

            flow = flow_event.get("flow") or {}

            flow_start = parse_time(flow.get("start"))
            flow_end = parse_time(flow.get("end"))

            if flow_start is None or flow_end is None:
                continue

            distance = temporal_distance(
                flow_start,
                flow_end,
                request_start,
                request_end,
            )

            if distance == 0:
                candidates.append({
                    "flow_id": flow_id,
                    "event": flow_event,
                    "distance": distance,
                })

        available_candidates = [
            item for item in candidates
            if item["flow_id"] not in used_flow_ids
        ]

        selected = None
        status = "no_match"

        if len(available_candidates) == 1:
            selected = available_candidates[0]
            status = "matched_unique"

        elif len(available_candidates) > 1:
            status = "ambiguous"

        elif len(candidates) > 0:
            status = "flow_already_matched"

        row = {
            "experiment_id": experiment.get("experiment_id"),
            "http_method": experiment.get("http_method"),
            "url": experiment.get("url"),
            "expected_payload_bytes": experiment.get(
                "expected_payload_bytes"
            ),
            "experiment_success": experiment.get("success"),
            "http_status": experiment.get("http_status"),
            "uploaded_bytes": experiment.get("uploaded_bytes"),
            "downloaded_bytes": experiment.get("downloaded_bytes"),
            "experiment_duration_seconds": experiment.get(
                "curl_total_seconds"
            ),
            "candidate_flow_count": len(available_candidates),
            "candidate_flow_ids": ";".join(
                str(item["flow_id"])
                for item in available_candidates
            ),
            "correlation_status": status,
            "flow_id": None,
            "flow_start": None,
            "flow_end": None,
            "duration_seconds_exact": None,
            "packets_to_server": None,
            "packets_to_client": None,
            "bytes_to_server": None,
            "bytes_to_client": None,
            "flow_state": None,
            "app_protocol": None,
            "tls_version": None,
            "sni": None,
        }

        if selected is not None:
            event = selected["event"]
            flow = event.get("flow") or {}

            flow_id = selected["flow_id"]
            tls = tls_by_flow[flow_id][0].get("tls") or {}

            start = parse_time(flow.get("start"))
            end = parse_time(flow.get("end"))

            duration = (end - start).total_seconds()

            row.update({
                "flow_id": flow_id,
                "flow_start": flow.get("start"),
                "flow_end": flow.get("end"),
                "duration_seconds_exact": round(duration, 6),
                "packets_to_server": flow.get("pkts_toserver"),
                "packets_to_client": flow.get("pkts_toclient"),
                "bytes_to_server": flow.get("bytes_toserver"),
                "bytes_to_client": flow.get("bytes_toclient"),
                "flow_state": flow.get("state"),
                "app_protocol": event.get("app_proto"),
                "tls_version": tls.get("version"),
                "sni": tls.get("sni"),
            })

            used_flow_ids.add(flow_id)

        output_rows.append(row)

        print(
            f"{row['experiment_id']}: "
            f"{row['http_method']} | "
            f"{status} | "
            f"Candidates={len(available_candidates)}"
        )

    output_file = (
        OUTPUT_DIR / "session03_experiment_flow_correlation.csv"
    )

    if output_rows:
        with output_file.open(
            "w",
            encoding="utf-8",
            newline=""
        ) as file:
            writer = csv.DictWriter(
                file,
                fieldnames=list(output_rows[0].keys())
            )
            writer.writeheader()
            writer.writerows(output_rows)

    matched = sum(
        row["correlation_status"] == "matched_unique"
        for row in output_rows
    )

    ambiguous = sum(
        row["correlation_status"] == "ambiguous"
        for row in output_rows
    )

    unmatched = len(output_rows) - matched - ambiguous

    report = [
        "HAA-SEC - SESSION 03 CORRELATION REPORT",
        "=" * 65,
        f"Manifest experiments: {len(experiments)}",
        f"HTTPBin TLS flow IDs: {len(httpbin_flow_ids)}",
        f"Unique matches: {matched}",
        f"Ambiguous experiments: {ambiguous}",
        f"Unmatched experiments: {unmatched}",
        f"Invalid EVE JSON lines: {invalid}",
        "",
        "=== EVE EVENT COUNTS ===",
        str(dict(event_counts)),
        "",
        "=== IMPORTANT NOTES ===",
        "HTTP methods come from the experiment manifest.",
        "Flow correlation uses SNI and temporal overlap.",
        "Ambiguous and unmatched records are not auto-assigned.",
        "No normal/attack labels are generated.",
    ]

    report_file = (
        OUTPUT_DIR / "session03_correlation_report.txt"
    )

    report_file.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8"
    )

    print("\n" + "=" * 70)
    print("CORRELATION SUMMARY")
    print("=" * 70)
    print("Unique matches:", matched)
    print("Ambiguous:", ambiguous)
    print("Unmatched:", unmatched)
    print("Output:", output_file)
    print("Report:", report_file)
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
