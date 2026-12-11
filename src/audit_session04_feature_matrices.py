
import re
import numpy as np
import pandas as pd
from pathlib import Path


BASE = Path("data/processed")

SOURCE = BASE / "session04_experiment_flow_correlation.csv"
MANIFEST = BASE / "session04_controlled_baseline_manifest.csv"

MATRICES = {
    "A": BASE / "session04_feature_matrix_variant_A.csv",
    "B": BASE / "session04_feature_matrix_variant_B.csv",
    "C": BASE / "session04_feature_matrix_variant_C.csv",
}

EXPECTED_COLUMNS = {
    "A": [
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ],
    "B": [
        "duration_seconds_exact",
        "total_packets",
        "mean_packet_size",
    ],
    "C": [
        "duration_seconds_exact",
        "total_packets",
        "packet_direction_balance",
        "byte_direction_balance",
    ],
}

REPORT = BASE / "session04_feature_matrix_audit.txt"


def activity_key(row):
    method = row["http_method"]

    if method == "HEAD":
        return "HEAD"

    if method == "GET":
        match = re.search(
            r"/bytes/(\d+)$",
            str(row["url"]).split("?")[0],
        )

        if not match:
            raise ValueError(
                f"Không xác định được GET size: {row['url']}"
            )

        return f"GET-{int(match.group(1))}"

    if method == "POST":
        size = int(row["expected_payload_bytes"])
        return f"POST-{size}"

    raise ValueError(f"HTTP method không hợp lệ: {method}")


def main():
    source = pd.read_csv(
        SOURCE,
        dtype={
            "experiment_id": "string",
            "flow_id": "string",
        },
    )

    manifest = pd.read_csv(
        MANIFEST,
        dtype={
            "experiment_id": "string",
            "flow_id": "string",
        },
    )

    report = []
    checks = {}

    def add(message=""):
        report.append(str(message))
        print(message)

    def check(name, condition, detail=""):
        checks[name] = bool(condition)
        add(
            f"{name}: "
            f"{'PASS' if condition else 'FAIL'}"
            + (f" | {detail}" if detail else "")
        )

    add("=" * 70)
    add("HAA-SEC - SESSION 04 FEATURE MATRIX AUDIT")
    add("=" * 70)

    # --------------------------------------------------
    # 1. Manifest identity and ordering
    # --------------------------------------------------

    check("Source rows", len(source) == 40)
    check("Manifest rows", len(manifest) == 40)

    check(
        "Unique source experiment IDs",
        source["experiment_id"].nunique() == 40,
    )

    check(
        "Unique manifest experiment IDs",
        manifest["experiment_id"].nunique() == 40,
    )

    check(
        "Unique manifest FLOW IDs",
        manifest["flow_id"].nunique() == 40,
    )

    check(
        "Manifest row_index sequential",
        np.array_equal(
            pd.to_numeric(manifest["row_index"]).to_numpy(),
            np.arange(40),
        ),
    )

    check(
        "Experiment order consistent",
        source["experiment_id"].astype(str).reset_index(drop=True)
        .equals(
            manifest["experiment_id"].astype(str).reset_index(drop=True)
        ),
    )

    check(
        "FLOW order consistent",
        source["flow_id"].astype(str).reset_index(drop=True)
        .equals(
            manifest["flow_id"].astype(str).reset_index(drop=True)
        ),
    )

    check(
        "Session ID is session04",
        manifest["session_id"].eq("session04").all(),
    )

    check(
        "Review group is controlled_http",
        manifest["review_group"].eq("controlled_http").all(),
    )

    # --------------------------------------------------
    # 2. Repeat and activity distribution
    # --------------------------------------------------

    source["repeat_index"] = pd.to_numeric(
        source["repeat_index"],
        errors="coerce",
    )

    source["activity"] = source.apply(
        activity_key,
        axis=1,
    )

    repeat_distribution = (
        source.groupby("activity")["repeat_index"]
        .agg(["count", "nunique", "min", "max"])
    )

    repeat_ok = (
        (repeat_distribution["count"] == 5).all()
        and (repeat_distribution["nunique"] == 5).all()
        and (repeat_distribution["min"] == 1).all()
        and (repeat_distribution["max"] == 5).all()
    )

    check(
        "Five repetitions per activity",
        repeat_ok,
    )

    duplicate_experiments = source.duplicated(
        ["activity", "repeat_index"]
    ).sum()

    check(
        "No duplicate activity/repeat combination",
        duplicate_experiments == 0,
        f"Duplicates={duplicate_experiments}",
    )

    add("\n=== ACTIVITY REPETITION DISTRIBUTION ===")
    add(repeat_distribution.to_string())

    add("\n=== HTTP METHOD DISTRIBUTION ===")
    add(source["http_method"].value_counts().to_string())

    # --------------------------------------------------
    # 3. Recalculate features from source
    # --------------------------------------------------

    expected = source.copy()

    numeric_columns = [
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    for col in numeric_columns:
        expected[col] = pd.to_numeric(
            expected[col],
            errors="coerce",
        )

    expected["total_packets"] = (
        expected["packets_to_server"]
        + expected["packets_to_client"]
    )

    expected["total_bytes"] = (
        expected["bytes_to_server"]
        + expected["bytes_to_client"]
    )

    expected["mean_packet_size"] = (
        expected["total_bytes"]
        / expected["total_packets"]
    )

    expected["packet_direction_balance"] = (
        (
            expected["packets_to_server"]
            - expected["packets_to_client"]
        )
        / expected["total_packets"]
    )

    expected["byte_direction_balance"] = (
        (
            expected["bytes_to_server"]
            - expected["bytes_to_client"]
        )
        / expected["total_bytes"]
    )

    # --------------------------------------------------
    # 4. Audit each feature matrix
    # --------------------------------------------------

    for variant, path in MATRICES.items():
        add("\n" + "=" * 65)
        add(f"VARIANT {variant}")
        add("=" * 65)

        X = pd.read_csv(path)
        columns = EXPECTED_COLUMNS[variant]

        check(
            f"Variant {variant} row count",
            len(X) == 40,
        )

        check(
            f"Variant {variant} columns",
            list(X.columns) == columns,
        )

        if list(X.columns) != columns:
            continue

        values = X.to_numpy(dtype=float)
        expected_values = expected[columns].to_numpy(dtype=float)

        check(
            f"Variant {variant} finite values",
            np.isfinite(values).all(),
        )

        formula_match = np.allclose(
            values,
            expected_values,
            rtol=1e-10,
            atol=1e-10,
        )

        check(
            f"Variant {variant} formula consistency",
            formula_match,
        )

        duplicate_mask = X.duplicated(keep=False)
        duplicate_count = X.duplicated().sum()

        add(f"Duplicate rows: {duplicate_count}")
        add(f"Unique feature vectors: {X.drop_duplicates().shape[0]}")

        if duplicate_mask.any():
            detail = manifest.loc[
                duplicate_mask,
                [
                    "experiment_id",
                    "http_method",
                    "expected_payload_bytes",
                    "repeat_index",
                    "flow_id",
                ],
            ]

            add("\nMetadata for duplicate feature vectors:")
            add(detail.to_string(index=False))

    # --------------------------------------------------
    # 5. Final result
    # --------------------------------------------------

    add("\n" + "=" * 70)
    add("FINAL RESULT")
    add("=" * 70)

    passed = all(checks.values())

    add(f"Checks passed: {sum(checks.values())}/{len(checks)}")
    add(
        "Overall integrity: "
        + ("PASS" if passed else "REVIEW REQUIRED")
    )

    add("\nLimitations:")
    add("Repeated experiments may produce identical feature vectors.")
    add("Duplicate vectors are retained.")
    add("HTTP methods and payloads remain metadata.")
    add("No normal/attack labels are generated.")
    add("No model is trained during this audit.")

    REPORT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    add(f"\nReport: {REPORT}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
