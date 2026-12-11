import pandas as pd
import numpy as np
from pathlib import Path


BASE = Path("data/processed")

INVENTORY = BASE / "combined_flow_inventory.csv"
REPORT = BASE / "combined_full_quality_audit.txt"

GROUP_FILES = {
    "controlled_tls_candidate":
        "combined_tls_controlled_candidates.csv",
    "background_tls_unverified":
        "combined_tls_background_unverified.csv",
    "unknown_tcp_protocol":
        "combined_tcp_unknown_protocol.csv",
    "other_flows":
        "combined_other_flows.csv",
}


def main():
    if not INVENTORY.exists():
        raise FileNotFoundError(INVENTORY)

    df = pd.read_csv(
        INVENTORY,
        dtype={"flow_id": "string"}
    )

    lines = []

    def add(message=""):
        lines.append(str(message))
        print(message)

    add("=" * 70)
    add("HAA-SEC - COMBINED DATASET FULL AUDIT")
    add("=" * 70)

    # 1. General integrity
    add("\n=== GENERAL INTEGRITY ===")
    add(f"Total records: {len(df)}")
    add(f"Unique flow_id: {df['flow_id'].nunique()}")
    add(f"Missing flow_id: {df['flow_id'].isna().sum()}")
    add(f"Duplicate flow_id: {df['flow_id'].duplicated().sum()}")

    # 2. Session distribution
    add("\n=== SESSION DISTRIBUTION ===")
    add(df["session_id"].value_counts(dropna=False).to_string())

    # 3. Category distribution
    add("\n=== REVIEW GROUP DISTRIBUTION ===")
    add(df["review_group"].value_counts(dropna=False).to_string())

    add("\n=== REVIEW GROUP BY SESSION ===")
    add(pd.crosstab(
        df["session_id"],
        df["review_group"]
    ).to_string())

    # 4. Protocol distribution
    add("\n=== PROTOCOL DISTRIBUTION ===")
    add(df["protocol"].value_counts(dropna=False).to_string())

    add("\n=== APPLICATION PROTOCOL ===")
    add(df["app_protocol"].fillna("unknown")
        .value_counts().to_string())

    add("\n=== PROTOCOL BY APPLICATION ===")
    add(pd.crosstab(
        df["protocol"],
        df["app_protocol"].fillna("unknown")
    ).to_string())

    # 5. Compare category files with inventory
    add("\n=== CATEGORY FILE CONSISTENCY ===")

    for group, filename in GROUP_FILES.items():
        path = BASE / filename

        if not path.exists():
            add(f"{group}: FILE MISSING")
            continue

        group_df = pd.read_csv(
            path,
            dtype={"flow_id": "string"}
        )

        expected = int(
            (df["review_group"] == group).sum()
        )

        actual = len(group_df)

        ids_match = set(
            df.loc[
                df["review_group"] == group,
                "flow_id"
            ].dropna()
        ) == set(group_df["flow_id"].dropna())

        add(
            f"{group}: inventory={expected}, "
            f"file={actual}, flow_ids_match={ids_match}"
        )

    # 6. Duration integrity
    add("\n=== EXACT DURATION INTEGRITY ===")

    start = pd.to_datetime(
        df["flow_start"], utc=True, errors="coerce"
    )

    end = pd.to_datetime(
        df["flow_end"], utc=True, errors="coerce"
    )

    duration = pd.to_numeric(
        df["duration_seconds_exact"],
        errors="coerce"
    )

    recomputed = (end - start).dt.total_seconds()

    comparable = start.notna() & end.notna() & duration.notna()

    delta = (duration[comparable] -
             recomputed[comparable]).abs()

    add(f"Invalid start/end: {int((start.isna() | end.isna()).sum())}")
    add(f"Missing duration: {int(duration.isna().sum())}")
    add(f"Negative duration: {int((duration < 0).sum())}")
    add(f"Zero exact duration: {int((duration == 0).sum())}")
    add(f"Duration mismatch > 0.000002s: {int((delta > 0.000002).sum())}")

    # 7. Numeric feature integrity
    numeric_fields = [
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "total_packets",
        "total_bytes",
        "packets_per_second",
        "bytes_per_second",
    ]

    for column in numeric_fields:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        )

    add("\n=== MISSING AND INFINITE VALUES ===")

    for column in numeric_fields:
        missing = int(df[column].isna().sum())
        infinite = int(
            np.isinf(df[column].dropna()).sum()
        )

        add(
            f"{column}: missing={missing}, "
            f"infinite={infinite}"
        )

    # 8. Directional consistency
    add("\n=== DIRECTIONAL CONSISTENCY ===")

    expected_packets = (
        df["packets_to_server"] +
        df["packets_to_client"]
    )

    expected_bytes = (
        df["bytes_to_server"] +
        df["bytes_to_client"]
    )

    packet_ok = np.isclose(
        df["total_packets"],
        expected_packets,
        equal_nan=False
    )

    byte_ok = np.isclose(
        df["total_bytes"],
        expected_bytes,
        equal_nan=False
    )

    add(f"Packet totals consistent: {int(packet_ok.sum())}/{len(df)}")
    add(f"Byte totals consistent: {int(byte_ok.sum())}/{len(df)}")

    # 9. Rate consistency
    add("\n=== RATE CONSISTENCY ===")

    valid = duration > 0

    expected_pps = expected_packets / duration
    expected_bps = expected_bytes / duration

    actual_pps = df["packets_per_second"]
    actual_bps = df["bytes_per_second"]

    pps_ok = np.isclose(
        actual_pps,
        expected_pps,
        rtol=1e-5,
        atol=1e-5,
        equal_nan=False
    )

    bps_ok = np.isclose(
        actual_bps,
        expected_bps,
        rtol=1e-5,
        atol=1e-5,
        equal_nan=False
    )

    add(
        "Packets/s valid and consistent: "
        f"{int((pps_ok & valid).sum())}/{int(valid.sum())}"
    )

    add(
        "Bytes/s valid and consistent: "
        f"{int((bps_ok & valid).sum())}/{int(valid.sum())}"
    )

    add(
        "Zero-duration rows requiring missing rates: "
        f"{int((duration == 0).sum())}"
    )

    # 10. Repeated tuple analysis
    add("\n=== REPEATED 5-TUPLE ANALYSIS ===")

    tcp = df[df["protocol"] == "TCP"].copy()

    tuple_counts = tcp["tuple_hash"].value_counts()
    repeated = tuple_counts[tuple_counts > 1]

    add(f"TCP records: {len(tcp)}")
    add(f"Unique TCP tuple_hash: {tcp['tuple_hash'].nunique()}")
    add(f"Repeated TCP tuple groups: {len(repeated)}")

    if len(repeated):
        add(repeated.to_string())

    # Exact signature
    signature_columns = [
        "tuple_hash",
        "flow_start",
        "flow_end",
        "duration_seconds_exact",
        "total_packets",
        "total_bytes",
    ]

    exact_duplicates = df.duplicated(
        subset=signature_columns
    ).sum()

    add(f"Exact flow signature duplicates: {exact_duplicates}")

    # 11. Data leakage / privacy check
    add("\n=== EXPORT FIELD CHECK ===")

    sensitive_columns = [
        column for column in df.columns
        if column.lower() in ("src_ip", "dest_ip", "source_ip", "destination_ip")
    ]

    add(f"Raw IP columns exported: {sensitive_columns}")

    forbidden_features = [
        "flow_id",
        "timestamp",
        "tuple_hash",
        "sni",
        "ja3_hash",
        "ja3s_hash",
        "ja4",
        "session_id",
        "source_file",
    ]

    add("\nFields excluded from initial ML feature matrix:")
    add(forbidden_features)

    # 12. Save report
    REPORT.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )

    print("\nBáo cáo:", REPORT)
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
