
import pandas as pd
import numpy as np
from pathlib import Path
from urllib.parse import urlparse
import re


BASE = Path("data/processed")

INPUT = BASE / "session04_experiment_flow_correlation.csv"
OUTPUT = BASE / "session04_correlation_audit.txt"


def main():
    if not INPUT.exists():
        raise FileNotFoundError(INPUT)

    df = pd.read_csv(
        INPUT,
        dtype={
            "flow_id": "string",
            "experiment_id": "string",
        },
    )

    report = []
    checks = {}

    def add(message=""):
        report.append(str(message))
        print(message)

    def check(name, condition, detail=""):
        checks[name] = bool(condition)
        status = "PASS" if condition else "FAIL"
        add(f"{name}: {status}" + (
            f" | {detail}" if detail else ""
        ))

    add("=" * 70)
    add("HAA-SEC - SESSION 04 CORRELATION QUALITY AUDIT")
    add("=" * 70)

    # --------------------------------------------------
    # 1. Dataset structure and identity
    # --------------------------------------------------

    required = [
        "experiment_id",
        "flow_id",
        "http_method",
        "url",
        "http_status",
        "experiment_success",
        "uploaded_bytes",
        "downloaded_bytes",
        "candidate_flow_count",
        "candidate_flow_ids",
        "correlation_status",
        "tls_timestamp",
        "flow_event_timestamp",
        "flow_start",
        "flow_end",
        "duration_seconds_exact",
        "flow_event_delay_seconds",
        "flow_interval_overlaps_request",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "sni",
    ]

    missing = [
        col for col in required
        if col not in df.columns
    ]

    check(
        "Required columns",
        len(missing) == 0,
        f"Missing={missing}",
    )

    if missing:
        raise ValueError("Thiếu cột bắt buộc, dừng audit.")

    check("Total experiments", len(df) == 40, f"Rows={len(df)}")
    check(
        "Unique experiment IDs",
        df["experiment_id"].nunique() == 40,
    )
    check(
        "Unique FLOW IDs",
        df["flow_id"].nunique() == 40,
    )
    check(
        "No missing FLOW IDs",
        df["flow_id"].notna().all(),
    )
    check(
        "No missing experiment IDs",
        df["experiment_id"].notna().all(),
    )

    check(
        "All correlation status matched_unique",
        df["correlation_status"].eq("matched_unique").all(),
    )

    candidate_count = pd.to_numeric(
        df["candidate_flow_count"],
        errors="coerce",
    )

    check(
        "Exactly one TLS candidate per experiment",
        candidate_count.eq(1).all(),
    )

    candidate_ids_match = (
        df["candidate_flow_ids"].astype(str)
        == df["flow_id"].astype(str)
    )

    check(
        "Candidate FLOW ID matches matched FLOW ID",
        candidate_ids_match.all(),
    )

    check(
        "All SNI are httpbin.org",
        df["sni"].astype(str).str.lower().eq("httpbin.org").all(),
    )

    # --------------------------------------------------
    # 2. HTTP experiment validation
    # --------------------------------------------------

    status = pd.to_numeric(
        df["http_status"],
        errors="coerce",
    )

    check(
        "All HTTP status 200",
        status.eq(200).all(),
    )

    success = (
        df["experiment_success"]
        .astype(str)
        .str.lower()
        .isin(["true", "1"])
    )

    check(
        "All experiments successful",
        success.all(),
    )

    method_counts = df["http_method"].value_counts()

    check(
        "HTTP method distribution",
        method_counts.to_dict() == {
            "GET": 20,
            "POST": 15,
            "HEAD": 5,
        },
        str(method_counts.to_dict()),
    )

    uploaded = pd.to_numeric(
        df["uploaded_bytes"],
        errors="coerce",
    )

    downloaded = pd.to_numeric(
        df["downloaded_bytes"],
        errors="coerce",
    )

    head = df["http_method"].eq("HEAD")
    get = df["http_method"].eq("GET")
    post = df["http_method"].eq("POST")

    check(
        "HEAD body counters are zero",
        (
            uploaded.loc[head].eq(0)
            & downloaded.loc[head].eq(0)
        ).all(),
    )

    check(
        "GET upload counters are zero",
        uploaded.loc[get].eq(0).all(),
    )

    get_expected = []

    for url in df.loc[get, "url"]:
        match = re.search(
            r"/bytes/(\d+)",
            urlparse(str(url)).path,
        )

        get_expected.append(
            int(match.group(1)) if match else None
        )

    get_expected = pd.Series(
        get_expected,
        index=df.index[get],
    )

    get_payload_match = (
        downloaded.loc[get]
        == get_expected
    )

    check(
        "GET downloaded bytes match requested size",
        get_expected.notna().all()
        and get_payload_match.all(),
    )

    expected_post = pd.to_numeric(
        df.loc[post, "expected_payload_bytes"],
        errors="coerce",
    )

    post_payload_match = (
        expected_post
        == uploaded.loc[post]
    )

    check(
        "POST uploaded bytes match expected payload",
        expected_post.notna().all()
        and post_payload_match.all(),
    )

    # --------------------------------------------------
    # 3. Timestamp and FLOW interval checks
    # --------------------------------------------------

    started = pd.to_datetime(
        df["started_at_utc"],
        utc=True,
        errors="coerce",
    )

    finished = pd.to_datetime(
        df["finished_at_utc"],
        utc=True,
        errors="coerce",
    )

    tls_time = pd.to_datetime(
        df["tls_timestamp"],
        utc=True,
        errors="coerce",
    )

    flow_start = pd.to_datetime(
        df["flow_start"],
        utc=True,
        errors="coerce",
    )

    flow_end = pd.to_datetime(
        df["flow_end"],
        utc=True,
        errors="coerce",
    )

    flow_event_time = pd.to_datetime(
        df["flow_event_timestamp"],
        utc=True,
        errors="coerce",
    )

    check(
        "Manifest timestamps valid",
        started.notna().all() and finished.notna().all(),
    )

    check(
        "TLS timestamps valid",
        tls_time.notna().all(),
    )

    check(
        "FLOW start/end timestamps valid",
        flow_start.notna().all() and flow_end.notna().all(),
    )

    check(
        "FLOW event timestamps valid",
        flow_event_time.notna().all(),
    )

    tls_within_request = (
        (tls_time >= started - pd.Timedelta(seconds=1))
        & (tls_time <= finished + pd.Timedelta(seconds=1))
    )

    check(
        "TLS timestamps overlap request windows",
        tls_within_request.all(),
    )

    interval_overlap = (
        (flow_start <= finished + pd.Timedelta(seconds=1))
        & (flow_end >= started - pd.Timedelta(seconds=1))
    )

    check(
        "FLOW intervals overlap request windows",
        interval_overlap.all(),
    )

    duration = pd.to_numeric(
        df["duration_seconds_exact"],
        errors="coerce",
    )

    calculated_duration = (
        flow_end - flow_start
    ).dt.total_seconds()

    duration_consistent = np.isclose(
        duration.to_numpy(dtype=float),
        calculated_duration.to_numpy(dtype=float),
        rtol=0,
        atol=0.002,
    )

    check(
        "Exact duration consistent with FLOW timestamps",
        duration.notna().all()
        and (duration >= 0).all()
        and duration_consistent.all(),
    )

    reported_delay = pd.to_numeric(
        df["flow_event_delay_seconds"],
        errors="coerce",
    )

    calculated_delay = (
        flow_event_time - flow_end
    ).dt.total_seconds()

    delay_consistent = np.isclose(
        reported_delay.to_numpy(dtype=float),
        calculated_delay.to_numpy(dtype=float),
        rtol=0,
        atol=0.002,
    )

    check(
        "FLOW event delay calculation consistent",
        reported_delay.notna().all()
        and delay_consistent.all(),
    )

    # --------------------------------------------------
    # 4. Network feature quality
    # --------------------------------------------------

    network_fields = [
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    for col in network_fields:
        df[col] = pd.to_numeric(
            df[col],
            errors="coerce",
        )

    network = df[network_fields]

    check(
        "Network counters contain no missing values",
        network.notna().all().all(),
    )

    check(
        "Network counters are non-negative",
        (network >= 0).all().all(),
    )

    total_packets = (
        df["packets_to_server"]
        + df["packets_to_client"]
    )

    total_bytes = (
        df["bytes_to_server"]
        + df["bytes_to_client"]
    )

    check(
        "All FLOW records have packets",
        (total_packets > 0).all(),
    )

    check(
        "All FLOW records have bytes",
        (total_bytes > 0).all(),
    )

    # --------------------------------------------------
    # 5. Descriptive statistics
    # --------------------------------------------------

    add("\n=== HTTP METHOD COUNTS ===")
    add(method_counts.to_string())

    add("\n=== NETWORK FEATURE SUMMARY ===")

    stats = df.copy()

    stats["total_packets"] = total_packets
    stats["total_bytes"] = total_bytes

    stats["mean_packet_size"] = (
        total_bytes / total_packets
    )

    stats["packet_direction_balance"] = (
        (
            df["packets_to_server"]
            - df["packets_to_client"]
        ) / total_packets
    )

    stats["byte_direction_balance"] = (
        (
            df["bytes_to_server"]
            - df["bytes_to_client"]
        ) / total_bytes
    )

    summary_fields = [
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "total_packets",
        "total_bytes",
        "mean_packet_size",
        "packet_direction_balance",
        "byte_direction_balance",
    ]

    add(
        stats[summary_fields]
        .describe()
        .round(4)
        .to_string()
    )

    add("\n=== FLOW EVENT DELAY ===")
    add(reported_delay.describe().round(4).to_string())

    add("\n=== FINAL AUDIT ===")

    passed = all(checks.values())

    add(f"Checks passed: {sum(checks.values())}/{len(checks)}")
    add("Overall integrity: " + ("PASS" if passed else "REVIEW REQUIRED"))

    add("\nLimitations:")
    add("Controlled experiments do not constitute attack ground truth.")
    add("HTTP method and payload are experiment metadata.")
    add("Suricata FLOW event emission time is not connection duration.")
    add("No normal/attack labels are generated.")

    OUTPUT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    add(f"\nAudit report: {OUTPUT}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
