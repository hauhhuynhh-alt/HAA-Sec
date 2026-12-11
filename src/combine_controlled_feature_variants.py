import numpy as np
import pandas as pd
from pathlib import Path


BASE = Path("data/processed")

OLD_MANIFEST = BASE / "controlled_baseline_manifest.csv"
NEW_MANIFEST = BASE / "session03_controlled_baseline_manifest.csv"

OUTPUT_MANIFEST = BASE / "combined_controlled_baseline_manifest_33.csv"

OUTPUT_REPORT = BASE / "combined_controlled_feature_variants_33_audit.txt"

OLD_MATRICES = {
    "A": BASE / "feature_matrix_variant_A.csv",
    "B": BASE / "feature_matrix_variant_B.csv",
    "C": BASE / "feature_matrix_variant_C.csv",
}

NEW_MATRICES = {
    "A": BASE / "session03_feature_matrix_variant_A.csv",
    "B": BASE / "session03_feature_matrix_variant_B.csv",
    "C": BASE / "session03_feature_matrix_variant_C.csv",
}

OUTPUT_MATRICES = {
    "A": BASE / "combined_feature_matrix_variant_A_33.csv",
    "B": BASE / "combined_feature_matrix_variant_B_33.csv",
    "C": BASE / "combined_feature_matrix_variant_C_33.csv",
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

CORE_MANIFEST_COLUMNS = [
    "row_index",
    "flow_id",
    "session_id",
    "source_file",
    "review_group",
]


def load_manifest(path, expected_rows):
    if not path.exists():
        raise FileNotFoundError(path)

    df = pd.read_csv(
        path,
        dtype={
            "flow_id": "string",
            "session_id": "string",
            "source_file": "string",
            "review_group": "string",
        },
    )

    if len(df) != expected_rows:
        raise ValueError(
            f"{path.name}: expected {expected_rows} rows, got {len(df)}."
        )

    missing = [
        col for col in CORE_MANIFEST_COLUMNS
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"{path.name}: missing columns {missing}"
        )

    if df[CORE_MANIFEST_COLUMNS].isna().any().any():
        raise ValueError(
            f"{path.name}: missing value in core manifest fields."
        )

    expected_index = np.arange(len(df))

    if not np.array_equal(
        pd.to_numeric(df["row_index"]).to_numpy(),
        expected_index,
    ):
        raise ValueError(
            f"{path.name}: row_index is not sequential."
        )

    if df["flow_id"].duplicated().any():
        raise ValueError(
            f"{path.name}: duplicate flow_id."
        )

    return df


def load_matrix(path, expected_columns, expected_rows):
    if not path.exists():
        raise FileNotFoundError(path)

    df = pd.read_csv(path)

    if len(df) != expected_rows:
        raise ValueError(
            f"{path.name}: expected {expected_rows} rows, got {len(df)}."
        )

    if list(df.columns) != expected_columns:
        raise ValueError(
            f"{path.name}: unexpected feature columns.\n"
            f"Expected: {expected_columns}\n"
            f"Actual: {list(df.columns)}"
        )

    values = df.to_numpy(dtype=float)

    if not np.isfinite(values).all():
        raise ValueError(
            f"{path.name}: contains NaN or infinity."
        )

    return df


def main():
    report = []

    def add(message=""):
        report.append(str(message))
        print(message)

    add("=" * 70)
    add("HAA-SEC - COMBINE CONTROLLED FEATURE DATASETS")
    add("=" * 70)

    # --------------------------------------------------
    # 1. Load manifests
    # --------------------------------------------------

    old_manifest = load_manifest(
        OLD_MANIFEST,
        expected_rows=23,
    )

    new_manifest = load_manifest(
        NEW_MANIFEST,
        expected_rows=10,
    )

    add("\n=== INPUT MANIFESTS ===")
    add(f"Session 01-02: {len(old_manifest)}")
    add(f"Session 03: {len(new_manifest)}")

    # Kiểm tra ID giữa hai nhóm.
    cross_duplicates = set(
        old_manifest["flow_id"].astype(str)
    ).intersection(
        set(new_manifest["flow_id"].astype(str))
    )

    if cross_duplicates:
        raise ValueError(
            "flow_id trùng giữa hai nhóm: "
            + ", ".join(sorted(cross_duplicates))
        )

    # --------------------------------------------------
    # 2. Combine manifests
    # --------------------------------------------------

    old_manifest = old_manifest.copy()
    new_manifest = new_manifest.copy()

    # Giữ row_index nguồn để truy nguyên.
    old_manifest["source_row_index"] = old_manifest["row_index"]
    new_manifest["source_row_index"] = new_manifest["row_index"]

    combined_manifest = pd.concat(
        [old_manifest, new_manifest],
        ignore_index=True,
        sort=False,
    )

    combined_manifest["row_index"] = np.arange(
        len(combined_manifest)
    )

    if len(combined_manifest) != 33:
        raise ValueError("Combined manifest không có đúng 33 dòng.")

    if combined_manifest["flow_id"].duplicated().any():
        raise ValueError("Combined manifest có flow_id trùng.")

    if combined_manifest["experiment_id"].notna().sum() != 10:
        raise ValueError(
            "Số experiment_id Session 03 không đúng."
        )

    combined_manifest.to_csv(
        OUTPUT_MANIFEST,
        index=False,
    )

    add("\n=== COMBINED MANIFEST ===")
    add(f"Rows: {len(combined_manifest)}")
    add(f"Unique flow IDs: {combined_manifest['flow_id'].nunique()}")
    add(f"Output: {OUTPUT_MANIFEST}")

    add("\nSession distribution:")
    add(
        combined_manifest["session_id"]
        .value_counts(dropna=False)
        .sort_index()
        .to_string()
    )

    add("\nReview group distribution:")
    add(
        combined_manifest["review_group"]
        .value_counts(dropna=False)
        .to_string()
    )

    # --------------------------------------------------
    # 3. Combine feature matrices
    # --------------------------------------------------

    for variant in ["A", "B", "C"]:
        add("\n" + "=" * 65)
        add(f"VARIANT {variant}")
        add("=" * 65)

        expected_columns = EXPECTED_COLUMNS[variant]

        old_matrix = load_matrix(
            OLD_MATRICES[variant],
            expected_columns,
            expected_rows=23,
        )

        new_matrix = load_matrix(
            NEW_MATRICES[variant],
            expected_columns,
            expected_rows=10,
        )

        combined_matrix = pd.concat(
            [old_matrix, new_matrix],
            ignore_index=True,
        )

        if len(combined_matrix) != len(combined_manifest):
            raise ValueError(
                f"Variant {variant}: matrix không khớp manifest."
            )

        if list(combined_matrix.columns) != expected_columns:
            raise ValueError(
                f"Variant {variant}: feature columns bị thay đổi."
            )

        if not np.isfinite(
            combined_matrix.to_numpy(dtype=float)
        ).all():
            raise ValueError(
                f"Variant {variant}: dữ liệu không hữu hạn."
            )

        output_path = OUTPUT_MATRICES[variant]

        combined_matrix.to_csv(
            output_path,
            index=False,
        )

        duplicate_count = combined_matrix.duplicated().sum()

        add(f"Rows: {len(combined_matrix)}")
        add(f"Features: {len(expected_columns)}")
        add(f"Duplicate feature rows: {duplicate_count}")
        add(f"Output: {output_path}")

        add("\nDescriptive statistics:")
        add(
            combined_matrix.describe()
            .round(4)
            .to_string()
        )

    # --------------------------------------------------
    # 4. Final checks
    # --------------------------------------------------

    add("\n" + "=" * 70)
    add("FINAL INTEGRITY CHECK")
    add("=" * 70)

    add(
        "Manifest rows: "
        + str(len(combined_manifest))
    )

    add(
        "Manifest unique flow IDs: "
        + str(combined_manifest["flow_id"].nunique())
    )

    add(
        "Cross-session duplicate flow IDs: "
        + str(len(cross_duplicates))
    )

    all_outputs_exist = all(
        path.exists()
        for path in OUTPUT_MATRICES.values()
    )

    add(
        "All feature matrices generated: "
        + str(all_outputs_exist)
    )

    add("\nIMPORTANT LIMITATIONS:")
    add("33 samples are controlled candidates, not validated attack/normal labels.")
    add("Review groups and session metadata are preserved separately.")
    add("Feature matrices contain numerical features only.")
    add("Duplicate feature rows are retained.")
    add("No model is trained in this pipeline.")

    if (
        len(combined_manifest) != 33
        or combined_manifest["flow_id"].nunique() != 33
        or not all_outputs_exist
    ):
        raise ValueError("Final integrity check failed.")

    add("\nOverall integrity: PASS")
    add("Hoàn tất.")

    OUTPUT_REPORT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    print(f"\nAudit report: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
