from pathlib import Path

import numpy as np
import pandas as pd


BASE = Path("data/processed")

MANIFEST_FILE = (
    BASE / "session04_controlled_baseline_manifest.csv"
)

RESULT_FILE = (
    BASE / "cross_session/session04_repeat_holdout_all_variants.csv"
)

MATRIX_FILES = {
    "A": BASE / "session04_feature_matrix_variant_A.csv",
    "B": BASE / "session04_feature_matrix_variant_B.csv",
    "C": BASE / "session04_feature_matrix_variant_C.csv",
}

FEATURES = {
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

# Phải giữ đúng cách biến đổi trong Isolation Forest.
LOG_FEATURES = {
    "A": FEATURES["A"],
    "B": FEATURES["B"],
    "C": [
        "duration_seconds_exact",
        "total_packets",
    ],
}

OUTPUT_DIR = BASE / "cross_session"

DETAIL_OUTPUT = (
    OUTPUT_DIR / "session04_repeat_feature_deviations.csv"
)

SUMMARY_OUTPUT = (
    OUTPUT_DIR / "session04_repeat_feature_deviation_summary.csv"
)

TOP_OUTPUT = (
    OUTPUT_DIR / "session04_repeat_top_deviations.csv"
)

REPORT_OUTPUT = (
    OUTPUT_DIR / "session04_anomaly_explanation_report.txt"
)


def transform_features(X, variant):
    """Áp dụng cùng phép log1p như pipeline Isolation Forest."""

    transformed = X.copy()

    for column in LOG_FEATURES[variant]:
        if (transformed[column] < 0).any():
            raise ValueError(
                f"{column} có giá trị âm, không thể log1p."
            )

        transformed[column] = np.log1p(
            transformed[column]
        )

    return transformed


def main():
    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    manifest = pd.read_csv(
        MANIFEST_FILE,
        dtype={
            "experiment_id": "string",
            "flow_id": "string",
        },
    )

    results = pd.read_csv(
        RESULT_FILE,
        dtype={
            "experiment_id": "string",
            "flow_id": "string",
        },
    )

    if len(manifest) != 40:
        raise ValueError("Manifest phải có 40 mẫu.")

    if manifest["experiment_id"].nunique() != 40:
        raise ValueError("Manifest có experiment_id trùng.")

    if manifest["flow_id"].nunique() != 40:
        raise ValueError("Manifest có flow_id trùng.")

    if len(results) != 120:
        raise ValueError(
            f"Expected 120 predictions, got {len(results)}."
        )

    if results.duplicated(
        ["experiment_id", "variant"]
    ).any():
        raise ValueError("Có prediction bị trùng.")

    if not set(results["variant"]) == {"A", "B", "C"}:
        raise ValueError("Thiếu variant A, B hoặc C.")

    # Đảm bảo mỗi experiment được đánh giá đúng một lần
    # và fold tương ứng với repeat_index.
    for variant in ["A", "B", "C"]:
        subset = results[
            results["variant"] == variant
        ]

        if subset["experiment_id"].nunique() != 40:
            raise ValueError(
                f"Variant {variant}: thiếu experiment."
            )

        if not (
            pd.to_numeric(
                subset["fold"], errors="coerce"
            )
            ==
            pd.to_numeric(
                subset["repeat_index"], errors="coerce"
            )
        ).all():
            raise ValueError(
                f"Variant {variant}: fold không khớp repeat_index."
            )

    report = []
    details = []

    def add(message=""):
        report.append(str(message))
        print(message)

    add("=" * 70)
    add("HAA-SEC - ANOMALY FEATURE EXPLANATION")
    add("=" * 70)

    add("Experiments: 40")
    add("Variants: 3")
    add("Predictions: 120")
    add("Evaluation strategy: Repeat-index holdout")

    # --------------------------------------------------
    # Phân tích từng variant
    # --------------------------------------------------

    for variant in ["A", "B", "C"]:

        add("\n" + "=" * 65)
        add(f"VARIANT {variant}")
        add("=" * 65)

        matrix = pd.read_csv(
            MATRIX_FILES[variant]
        )

        expected_columns = FEATURES[variant]

        if list(matrix.columns) != expected_columns:
            raise ValueError(
                f"Variant {variant}: feature schema sai."
            )

        if len(matrix) != 40:
            raise ValueError(
                f"Variant {variant}: phải có 40 dòng."
            )

        matrix = matrix.apply(
            pd.to_numeric,
            errors="coerce",
        )

        if matrix.isna().any().any():
            raise ValueError(
                f"Variant {variant}: có giá trị thiếu."
            )

        transformed = transform_features(
            matrix,
            variant,
        )

        variant_results = results[
            results["variant"] == variant
        ].copy()

        # --------------------------------------------------
        # Mỗi fold: 32 mẫu tham chiếu, 8 mẫu đánh giá
        # --------------------------------------------------

        for fold in range(1, 6):

            train_rows = manifest[
                manifest["repeat_index"] != fold
            ]

            test_rows = variant_results[
                variant_results["fold"] == fold
            ]

            if len(train_rows) != 32:
                raise ValueError(
                    f"Variant {variant}, fold {fold}: "
                    "training không có 32 mẫu."
                )

            if len(test_rows) != 8:
                raise ValueError(
                    f"Variant {variant}, fold {fold}: "
                    "test không có 8 mẫu."
                )

            train_indices = train_rows[
                "row_index"
            ].astype(int).to_numpy()

            # Mỗi experiment chỉ được sử dụng một lần
            # trong phần đánh giá của từng variant.
            for _, sample in test_rows.iterrows():

                row_index = int(sample["row_index"])

                if row_index in train_indices:
                    raise ValueError(
                        "Data leakage: mẫu test xuất hiện trong training."
                    )

                if int(sample["repeat_index"]) != fold:
                    raise ValueError("Fold không khớp repeat.")

                reference = transformed.iloc[
                    train_indices
                ]

                reference_row = reference[expected_columns]

                test_features = transformed.iloc[
                    row_index
                ]

                for feature in expected_columns:

                    values = reference_row[
                        feature
                    ].to_numpy(dtype=float)

                    raw_value = float(
                        matrix.iloc[row_index][feature]
                    )

                    transformed_value = float(
                        test_features[feature]
                    )

                    q1 = float(
                        np.quantile(values, 0.25)
                    )

                    median = float(
                        np.median(values)
                    )

                    q3 = float(
                        np.quantile(values, 0.75)
                    )

                    iqr = q3 - q1

                    # Dùng IQR làm thước đo độ phân tán.
                    # Nếu IQR bằng 0, dùng std làm phương án dự phòng.
                    if iqr > 1e-12:
                        scale = iqr
                    else:
                        scale = float(np.std(values))

                    if scale <= 1e-12:
                        scale = 1.0

                    signed_deviation = (
                        transformed_value - median
                    ) / scale

                    absolute_deviation = abs(
                        signed_deviation
                    )

                    lower_fence = q1 - 1.5 * iqr
                    upper_fence = q3 + 1.5 * iqr

                    outside_fence = (
                        transformed_value < lower_fence
                        or transformed_value > upper_fence
                    )

                    details.append({
                        "experiment_id": sample["experiment_id"],
                        "flow_id": sample["flow_id"],
                        "activity": sample["activity"],
                        "http_method": sample["http_method"],
                        "repeat_index": int(sample["repeat_index"]),
                        "fold": fold,
                        "variant": variant,
                        "prediction": sample["prediction"],
                        "anomaly_score": float(
                            sample["anomaly_score"]
                        ),

                        "feature": feature,

                        "raw_value": raw_value,
                        "transformed_value": transformed_value,

                        "reference_samples": len(values),
                        "reference_median": median,
                        "reference_q1": q1,
                        "reference_q3": q3,
                        "reference_iqr": iqr,

                        "signed_iqr_deviation": signed_deviation,
                        "absolute_iqr_deviation": absolute_deviation,

                        "outside_1_5_iqr_fence": outside_fence,
                    })

    # --------------------------------------------------
    # Xuất bảng chi tiết
    # --------------------------------------------------

    detail_df = pd.DataFrame(details)

    expected_records = len(manifest) * sum(
        len(FEATURES[variant])
        for variant in ["A", "B", "C"]
    )

    if len(detail_df) != expected_records:
        raise ValueError(
            f"Expected {expected_records} feature records, "
            f"got {len(detail_df)}."
        )

    detail_df.to_csv(
        DETAIL_OUTPUT,
        index=False,
    )

    # --------------------------------------------------
    # Tổng hợp theo activity và prediction
    # --------------------------------------------------

    summary = detail_df.groupby(
        [
            "variant",
            "activity",
            "prediction",
            "feature",
        ],
        as_index=False,
    ).agg(
        samples=("experiment_id", "count"),

        median_raw_value=("raw_value", "median"),

        median_reference_deviation=(
            "signed_iqr_deviation",
            "median",
        ),

        median_absolute_deviation=(
            "absolute_iqr_deviation",
            "median",
        ),

        max_absolute_deviation=(
            "absolute_iqr_deviation",
            "max",
        ),

        outside_fence_count=(
            "outside_1_5_iqr_fence",
            "sum",
        ),
    )

    summary["outside_fence_rate_percent"] = (
        summary["outside_fence_count"]
        / summary["samples"] * 100
    )

    summary.to_csv(
        SUMMARY_OUTPUT,
        index=False,
    )

    # --------------------------------------------------
    # Top 2 đặc trưng lệch mạnh nhất của từng experiment
    # --------------------------------------------------

    top = (
        detail_df.sort_values(
            [
                "variant",
                "experiment_id",
                "absolute_iqr_deviation",
            ],
            ascending=[True, True, False],
        )
        .groupby(
            ["variant", "experiment_id"],
            as_index=False,
        )
        .head(2)
    )

    top.to_csv(
        TOP_OUTPUT,
        index=False,
    )

    # --------------------------------------------------
    # Báo cáo
    # --------------------------------------------------

    add("\n=== TOP FEATURE DEVIATIONS ===")

    for variant in ["A", "B", "C"]:

        add(f"\nVariant {variant}:")

        candidate = top[
            (top["variant"] == variant)
            & (top["prediction"] == "outlier_candidate")
        ]

        add(
            candidate[
                [
                    "experiment_id",
                    "activity",
                    "feature",
                    "raw_value",
                    "signed_iqr_deviation",
                    "absolute_iqr_deviation",
                ]
            ]
            .round(4)
            .to_string(index=False)
        )

    add("\n=== DEVIATION SUMMARY ===")

    summary_stats = detail_df.groupby(
        ["variant", "prediction"]
    ).agg(
        sample_feature_records=(
            "absolute_iqr_deviation",
            "count",
        ),
        median_absolute_deviation=(
            "absolute_iqr_deviation",
            "median",
        ),
        records_outside_1_5_iqr=(
            "outside_1_5_iqr_fence",
            "sum",
        ),
    )

    add(summary_stats.round(4).to_string())

    add("\n=== OUTPUT FILES ===")
    add(str(DETAIL_OUTPUT))
    add(str(SUMMARY_OUTPUT))
    add(str(TOP_OUTPUT))

    add("\nLIMITATIONS:")
    add("IQR deviation is descriptive, not feature attribution.")
    add("Isolation Forest uses multivariate tree-based partitioning.")
    add("A feature outside 1.5 IQR is not proof of an attack.")
    add("All reference statistics are calculated within each fold.")
    add("No normal/attack ground truth is available.")

    add("\nOverall integrity: PASS")
    add("Hoàn tất.")

    REPORT_OUTPUT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
