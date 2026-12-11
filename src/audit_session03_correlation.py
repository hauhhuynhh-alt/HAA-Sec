import pandas as pd
from pathlib import Path


INPUT = Path(
    "data/processed/session03_experiment_flow_correlation.csv"
)

OUTPUT = Path(
    "data/processed/session03_correlation_audit.txt"
)


def main():
    if not INPUT.exists():
        raise FileNotFoundError(INPUT)

    df = pd.read_csv(
        INPUT,
        dtype={"flow_id": "string"}
    )

    lines = []

    def add(value=""):
        lines.append(str(value))
        print(value)

    add("=" * 65)
    add("HAA-SEC - SESSION 03 CORRELATION AUDIT")
    add("=" * 65)

    add(f"Total experiments: {len(df)}")
    add(f"Unique experiment IDs: {df['experiment_id'].nunique()}")
    add(f"Unique matched flow IDs: {df['flow_id'].nunique()}")

    add("\n=== CORRELATION STATUS ===")
    add(df["correlation_status"].value_counts().to_string())

    add("\n=== HTTP METHODS ===")
    add(df["http_method"].value_counts().to_string())

    add("\n=== HTTP STATUS ===")
    add(df["http_status"].value_counts(dropna=False).to_string())

    add("\n=== SUCCESS CHECK ===")
    success = df["experiment_success"].astype(str).str.lower() == "true"
    add(f"Successful experiments: {int(success.sum())}/{len(df)}")

    add("\n=== FLOW MATCH CHECK ===")
    matched = df["correlation_status"] == "matched_unique"
    unique_ids = df["flow_id"].nunique()
    duplicate_ids = df["flow_id"].duplicated().sum()

    add(f"Unique matched: {int(matched.sum())}/{len(df)}")
    add(f"Duplicate matched flow IDs: {duplicate_ids}")
    add(f"Candidate count != 1: {(df['candidate_flow_count'] != 1).sum()}")

    add("\n=== REQUEST TYPE CONSISTENCY ===")

    for method in ["HEAD", "GET", "POST"]:
        subset = df[df["http_method"] == method]

        add(f"\n{method}: {len(subset)} experiments")

        if method == "HEAD":
            downloaded = pd.to_numeric(
                subset["downloaded_bytes"],
                errors="coerce"
            )
            add(f"Zero response body: {(downloaded == 0).sum()}/{len(subset)}")

        elif method == "GET":
            downloaded = pd.to_numeric(
                subset["downloaded_bytes"],
                errors="coerce"
            )
            add(f"Non-empty response body: {(downloaded > 0).sum()}/{len(subset)}")

        elif method == "POST":
            uploaded = pd.to_numeric(
                subset["uploaded_bytes"],
                errors="coerce"
            )
            expected = pd.to_numeric(
                subset["expected_payload_bytes"],
                errors="coerce"
            )
            add(f"Upload size matches payload: {(uploaded == expected).sum()}/{len(subset)}")

    add("\n=== NETWORK FEATURE QUALITY ===")

    numeric_fields = [
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    for column in numeric_fields:
        values = pd.to_numeric(
            df[column],
            errors="coerce"
        )

        add(
            f"{column}: "
            f"missing={values.isna().sum()}, "
            f"min={values.min()}, "
            f"max={values.max()}"
        )

    duration = pd.to_numeric(
        df["duration_seconds_exact"],
        errors="coerce"
    )

    add(f"\nNegative durations: {(duration < 0).sum()}")

    add("\n=== MATCHED FLOW SUMMARY BY METHOD ===")

    summary = df.groupby("http_method").agg(
        samples=("flow_id", "count"),
        mean_duration=("duration_seconds_exact", "mean"),
        mean_packets_to_server=("packets_to_server", "mean"),
        mean_packets_to_client=("packets_to_client", "mean"),
        mean_bytes_to_server=("bytes_to_server", "mean"),
        mean_bytes_to_client=("bytes_to_client", "mean"),
    )

    add(summary.round(3).to_string())

    add("\n=== FINAL CHECK ===")

    passed = (
        len(df) == 10
        and df["experiment_id"].nunique() == 10
        and df["flow_id"].notna().all()
        and duplicate_ids == 0
        and matched.all()
        and success.all()
        and (df["http_status"].astype(str) == "200").all()
        and (df["candidate_flow_count"] == 1).all()
        and not duration.isna().any()
        and (duration >= 0).all()
    )

    add("Overall integrity: " + ("PASS" if passed else "REVIEW REQUIRED"))

    add("\nLimitation:")
    add("Correlation uses SNI and temporal overlap.")
    add("No packet-level HTTP method identification is claimed.")
    add("No normal/attack labels are generated.")

    OUTPUT.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )

    add(f"\nReport: {OUTPUT}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
