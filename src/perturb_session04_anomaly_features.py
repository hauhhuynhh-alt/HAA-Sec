from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer


BASE = Path("data/processed")
OUTPUT_DIR = BASE / "cross_session"

MANIFEST_FILE = (
    BASE / "session04_controlled_baseline_manifest.csv"
)

RESULT_FILE = (
    OUTPUT_DIR / "session04_repeat_holdout_all_variants.csv"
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

LOG_FEATURES = {
    "A": FEATURES["A"],
    "B": FEATURES["B"],
    "C": [
        "duration_seconds_exact",
        "total_packets",
    ],
}

SIGNED_FEATURES = {
    "A": [],
    "B": [],
    "C": [
        "packet_direction_balance",
        "byte_direction_balance",
    ],
}

DETAIL_FILE = (
    OUTPUT_DIR / "session04_feature_perturbation.csv"
)

SUMMARY_FILE = (
    OUTPUT_DIR / "session04_feature_perturbation_summary.csv"
)

REPORT_FILE = (
    OUTPUT_DIR / "session04_feature_perturbation_report.txt"
)


def build_pipeline(variant):
    transformers = [
        (
            "log_features",
            Pipeline([
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "log1p",
                    FunctionTransformer(
                        np.log1p,
                        feature_names_out="one-to-one",
                    ),
                ),
            ]),
            LOG_FEATURES[variant],
        )
    ]

    if SIGNED_FEATURES[variant]:
        transformers.append(
            (
                "signed_features",
                SimpleImputer(strategy="median"),
                SIGNED_FEATURES[variant],
            )
        )

    preprocessing = ColumnTransformer(
        transformers,
        remainder="drop",
    )

    return Pipeline([
        ("preprocessing", preprocessing),
        (
            "isolation_forest",
            IsolationForest(
                n_estimators=200,
                contamination="auto",
                random_state=42,
                n_jobs=1,
            ),
        ),
    ])


def main():
    manifest = pd.read_csv(
        MANIFEST_FILE,
        dtype={
            "experiment_id": "string",
            "flow_id": "string",
        },
    )

    previous_results = pd.read_csv(
        RESULT_FILE,
        dtype={
            "experiment_id": "string",
            "flow_id": "string",
        },
    )

    if len(manifest) != 40:
        raise ValueError("Manifest phải có 40 mẫu.")

    if len(previous_results) != 120:
        raise ValueError("Cần đúng 120 prediction records.")

    if manifest["experiment_id"].nunique() != 40:
        raise ValueError("Experiment ID bị trùng.")

    details = []
    checks = []

    print("=" * 70)
    print("HAA-SEC - LOCAL FEATURE PERTURBATION ANALYSIS")
    print("=" * 70)

    for variant in ["A", "B", "C"]:
        print(f"\nVariant {variant}")

        matrix = pd.read_csv(MATRIX_FILES[variant])

        if len(matrix) != 40:
            raise ValueError(
                f"Variant {variant}: sai số dòng."
            )

        if list(matrix.columns) != FEATURES[variant]:
            raise ValueError(
                f"Variant {variant}: sai feature schema."
            )

        matrix = matrix.apply(
            pd.to_numeric,
            errors="coerce",
        )

        if matrix.isna().any().any():
            raise ValueError(
                f"Variant {variant}: có giá trị thiếu."
            )

        results_variant = previous_results[
            previous_results["variant"] == variant
        ]

        for fold in range(1, 6):
            train_mask = manifest["repeat_index"] != fold
            test_mask = manifest["repeat_index"] == fold

            train = matrix.loc[train_mask].reset_index(drop=True)
            test_metadata = manifest.loc[
                test_mask
            ].reset_index(drop=True)

            test_results = results_variant[
                results_variant["fold"] == fold
            ]

            if len(train) != 32 or len(test_metadata) != 8:
                raise ValueError(
                    f"Variant {variant}, fold {fold}: "
                    "sai kích thước train/test."
                )

            if set(test_metadata["experiment_id"]) != set(
                test_results["experiment_id"]
            ):
                raise ValueError(
                    f"Variant {variant}, fold {fold}: "
                    "experiment không đồng bộ."
                )

            model = build_pipeline(variant)
            model.fit(train)

            reference_scores = -model.decision_function(train)

            medians = train.median()

            for _, meta in test_metadata.iterrows():
                row_index = int(meta["row_index"])

                original = matrix.iloc[
                    row_index
                ].copy()

                original_df = pd.DataFrame(
                    [original],
                    columns=FEATURES[variant],
                )

                original_score = float(
                    -model.decision_function(original_df)[0]
                )

                saved = test_results[
                    test_results["experiment_id"]
                    == meta["experiment_id"]
                ]

                if len(saved) != 1:
                    raise ValueError(
                        "Không xác định được prediction gốc."
                    )

                saved_score = float(
                    saved.iloc[0]["anomaly_score"]
                )

                score_match = np.isclose(
                    original_score,
                    saved_score,
                    rtol=1e-8,
                    atol=1e-8,
                )

                checks.append(score_match)

                if not score_match:
                    raise ValueError(
                        f"Score không tái lập: "
                        f"{meta['experiment_id']} {variant} fold {fold}"
                    )

                # Reconstruct activity from manifest metadata.
                method = str(meta["http_method"]).strip().upper()
                if method == "HEAD":
                    activity = "HEAD"
                elif method == "GET":
                    url = str(meta["url"]).strip()
                    if "/bytes/" not in url:
                        raise ValueError(
                            f"GET URL không hợp lệ: {url}"
                        )
                    payload_bytes = int(
                        url.rstrip("/").rsplit("/", 1)[-1]
                    )
                    allowed_payloads = {
                        1024, 8192, 16384, 65536
                    }
                    if payload_bytes not in allowed_payloads:
                        raise ValueError(
                            f"GET payload không hợp lệ: {payload_bytes}"
                        )
                    activity = f"GET{payload_bytes // 1024}K"
                elif method == "POST":
                    payload_value = meta["expected_payload_bytes"]
                    if pd.isna(payload_value):
                        raise ValueError(
                            "POST thiếu expected_payload_bytes: "
                            f"{meta['experiment_id']}"
                        )
                    payload_float = float(payload_value)
                    if not payload_float.is_integer():
                        raise ValueError(
                            f"POST payload không phải số nguyên: "
                            f"{payload_value}"
                        )
                    payload_bytes = int(payload_float)
                    allowed_payloads = {
                        1024, 8192, 32768
                    }
                    if payload_bytes not in allowed_payloads:
                        raise ValueError(
                            f"POST payload không hợp lệ: {payload_bytes}"
                        )
                    activity = f"POST{payload_bytes // 1024}K"
                else:
                    raise ValueError(
                        f"HTTP method không hợp lệ: {method}"
                    )

                # Local perturbation:
                # thay từng feature bằng median của tập train.
                for feature in FEATURES[variant]:
                    modified = original.astype("float64").copy()

                    original_value = float(
                        modified[feature]
                    )

                    reference_median = float(
                        medians[feature]
                    )

                    modified[feature] = reference_median

                    modified_df = pd.DataFrame(
                        [modified],
                        columns=FEATURES[variant],
                    )

                    perturbed_score = float(
                        -model.decision_function(modified_df)[0]
                    )

                    score_change = (
                        original_score - perturbed_score
                    )

                    details.append({
                        "experiment_id": meta["experiment_id"],
                        "flow_id": meta["flow_id"],
                        "activity": activity,
                        "repeat_index": int(meta["repeat_index"]),
                        "fold": fold,
                        "variant": variant,
                        "original_prediction": saved.iloc[0]["prediction"],
                        "feature": feature,
                        "original_value": original_value,
                        "reference_median": reference_median,
                        "original_anomaly_score": original_score,
                        "perturbed_anomaly_score": perturbed_score,
                        "score_change": score_change,
                    })

    detail = pd.DataFrame(details)

    expected_rows = 40 * (
        len(FEATURES["A"])
        + len(FEATURES["B"])
        + len(FEATURES["C"])
    )

    if len(detail) != expected_rows:
        raise ValueError(
            f"Expected {expected_rows} rows, got {len(detail)}."
        )

    detail.to_csv(DETAIL_FILE, index=False)

    summary = detail.groupby(
        ["variant", "activity", "feature"],
        as_index=False,
    ).agg(
        samples=("experiment_id", "count"),
        median_score_change=("score_change", "median"),
        mean_score_change=("score_change", "mean"),
        positive_change_rate=(
            "score_change",
            lambda x: (x > 0).mean() * 100,
        ),
        min_score_change=("score_change", "min"),
        max_score_change=("score_change", "max"),
    )

    summary.to_csv(
        SUMMARY_FILE,
        index=False,
    )

    print("\n=== MODEL REPRODUCIBILITY ===")
    print(f"Saved scores matched: {sum(checks)}/{len(checks)}")

    print("\n=== FEATURE PERTURBATION SUMMARY ===")
    print(
        summary.round(5).to_string(index=False)
    )

    print("\nINTERPRETATION:")
    print("Positive score_change: replacing feature by reference median reduced anomaly score.")
    print("Negative score_change: replacing feature increased anomaly score.")
    print("This is a local perturbation sensitivity, not causal attribution.")
    print("Feature replacement may produce combinations not observed in real traffic.")
    print("No normal/attack labels are generated.")

    REPORT_FILE.write_text(
        "\n".join([
            "HAA-SEC - SESSION 04 FEATURE PERTURBATION",
            f"Feature records: {len(detail)}",
            f"Model score reproducibility: {sum(checks)}/{len(checks)}",
            "No ground-truth attack labels.",
            "Local perturbation is not causal attribution.",
            "Overall integrity: PASS",
        ]) + "\n",
        encoding="utf-8",
    )

    print("\nDetail:", DETAIL_FILE)
    print("Summary:", SUMMARY_FILE)
    print("Report:", REPORT_FILE)
    print("Overall integrity: PASS")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
