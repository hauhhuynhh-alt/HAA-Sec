
from pathlib import Path
from urllib.parse import urlparse
import re

import joblib
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer


BASE = Path("data/processed")
OUTPUT_DIR = BASE / "cross_session"

MANIFEST_FILE = BASE / "session04_controlled_baseline_manifest.csv"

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

N_ESTIMATORS = 200
RANDOM_STATE = 42

RESULT_FILE = (
    OUTPUT_DIR / "session04_repeat_holdout_all_variants.csv"
)

SUMMARY_FILE = (
    OUTPUT_DIR / "session04_repeat_holdout_summary.csv"
)

REPORT_FILE = (
    OUTPUT_DIR / "session04_repeat_holdout_report.txt"
)


def derive_activity(row):
    method = str(row["http_method"]).upper()

    if method == "HEAD":
        return "HEAD"

    if method == "GET":
        match = re.search(
            r"/bytes/(\d+)$",
            urlparse(str(row["url"])).path,
        )

        if not match:
            raise ValueError("Không xác định được GET payload.")

        return f"GET-{int(match.group(1)) // 1024}K"

    if method == "POST":
        size = int(float(row["expected_payload_bytes"]))
        return f"POST-{size // 1024}K"

    raise ValueError(f"HTTP method không hợp lệ: {method}")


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
                n_estimators=N_ESTIMATORS,
                contamination="auto",
                random_state=RANDOM_STATE,
                n_jobs=1,
            ),
        ),
    ])


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    manifest = pd.read_csv(
        MANIFEST_FILE,
        dtype={
            "flow_id": "string",
            "experiment_id": "string",
        },
    )

    if len(manifest) != 40:
        raise ValueError("Session 04 phải có đúng 40 mẫu.")

    if manifest["flow_id"].nunique() != 40:
        raise ValueError("FLOW ID bị trùng.")

    if manifest["experiment_id"].nunique() != 40:
        raise ValueError("Experiment ID bị trùng.")

    manifest["repeat_index"] = pd.to_numeric(
        manifest["repeat_index"],
        errors="raise",
    ).astype(int)

    manifest["activity"] = manifest.apply(
        derive_activity,
        axis=1,
    )

    if not manifest["repeat_index"].isin(
        [1, 2, 3, 4, 5]
    ).all():
        raise ValueError("repeat_index không hợp lệ.")

    expected_activities = {
        "HEAD",
        "GET-1K",
        "GET-8K",
        "GET-16K",
        "GET-64K",
        "POST-1K",
        "POST-8K",
        "POST-32K",
    }

    if set(manifest["activity"]) != expected_activities:
        raise ValueError("Activity distribution không đúng.")

    counts = manifest.groupby(
        ["activity", "repeat_index"]
    ).size()

    if len(counts) != 40 or not counts.eq(1).all():
        raise ValueError(
            "Mỗi activity phải có đúng một mẫu cho mỗi repeat."
        )

    matrices = {}

    for variant, path in MATRIX_FILES.items():
        X = pd.read_csv(path)

        if len(X) != 40:
            raise ValueError(f"Variant {variant}: sai số dòng.")

        if list(X.columns) != FEATURES[variant]:
            raise ValueError(f"Variant {variant}: sai feature schema.")

        X = X.apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan)

        if X.isna().any().any():
            raise ValueError(f"Variant {variant}: có dữ liệu thiếu.")

        values = X.to_numpy(dtype=float)

        if not np.isfinite(values).all():
            raise ValueError(f"Variant {variant}: giá trị không hữu hạn.")

        if (X[LOG_FEATURES[variant]] < 0).any().any():
            raise ValueError(
                f"Variant {variant}: log feature có giá trị âm."
            )

        matrices[variant] = X

    all_results = []
    summaries = []

    print("=" * 70)
    print("HAA-SEC - SESSION 04 REPEAT-INDEX HOLDOUT")
    print("=" * 70)

    for variant in ["A", "B", "C"]:
        print(f"\n{'=' * 65}")
        print(f"VARIANT {variant}")
        print("=" * 65)

        X = matrices[variant]

        for fold in range(1, 6):
            train_mask = manifest["repeat_index"] != fold
            test_mask = manifest["repeat_index"] == fold

            train = X.loc[train_mask].reset_index(drop=True)
            test = X.loc[test_mask].reset_index(drop=True)

            train_meta = manifest.loc[
                train_mask
            ].reset_index(drop=True)

            test_meta = manifest.loc[
                test_mask
            ].reset_index(drop=True)

            if len(train) != 32 or len(test) != 8:
                raise ValueError(
                    f"Fold {fold}: train/test size không đúng."
                )

            if set(train_meta["experiment_id"]).intersection(
                set(test_meta["experiment_id"])
            ):
                raise ValueError("Có experiment bị leakage.")

            if test_meta["activity"].nunique() != 8:
                raise ValueError("Test fold thiếu activity.")

            model = build_pipeline(variant)
            model.fit(train)

            predictions = model.predict(test)
            scores = -model.decision_function(test)

            reference_scores = -model.decision_function(train)

            percentiles = [
                float((reference_scores <= score).mean() * 100)
                for score in scores
            ]

            result = test_meta.copy()

            result["variant"] = variant
            result["fold"] = fold
            result["anomaly_score"] = scores
            result["reference_score_percentile"] = percentiles

            result["prediction"] = np.where(
                predictions == -1,
                "outlier_candidate",
                "reference_distribution_like",
            )

            all_results.append(result)

            candidate_count = int(
                (predictions == -1).sum()
            )

            summaries.append({
                "variant": variant,
                "fold": fold,
                "training_samples": len(train),
                "test_samples": len(test),
                "outlier_candidates": candidate_count,
                "reference_distribution_like": (
                    len(test) - candidate_count
                ),
                "candidate_rate_percent": (
                    candidate_count / len(test) * 100
                ),
            })

            print(
                f"Fold {fold}: train={len(train)}, "
                f"test={len(test)}, "
                f"outliers={candidate_count}/8"
            )

    combined = pd.concat(
        all_results,
        ignore_index=True,
    )

    summary = pd.DataFrame(summaries)

    # Mỗi experiment phải được đánh giá đúng một lần/variant.
    for variant in ["A", "B", "C"]:
        subset = combined[combined["variant"] == variant]

        if len(subset) != 40:
            raise ValueError(
                f"Variant {variant}: tổng số dự đoán không bằng 40."
            )

        if subset["experiment_id"].nunique() != 40:
            raise ValueError(
                f"Variant {variant}: experiment bị trùng hoặc thiếu."
            )

    combined.to_csv(
        RESULT_FILE,
        index=False,
    )

    summary.to_csv(
        SUMMARY_FILE,
        index=False,
    )

    print("\n" + "=" * 70)
    print("FOLD SUMMARY")
    print("=" * 70)

    print(summary.to_string(index=False))

    print("\n=== OVERALL OUTLIER RATE ===")

    overall = combined.groupby("variant").agg(
        samples=("prediction", "size"),
        outlier_candidates=(
            "prediction",
            lambda x: (x == "outlier_candidate").sum(),
        ),
    )

    overall["candidate_rate_percent"] = (
        overall["outlier_candidates"]
        / overall["samples"] * 100
    )

    print(overall.to_string())

    print("\n=== BY ACTIVITY ===")

    activity_summary = combined.groupby(
        ["variant", "activity"]
    ).agg(
        samples=("prediction", "size"),
        candidates=(
            "prediction",
            lambda x: (x == "outlier_candidate").sum(),
        ),
        median_score=("anomaly_score", "median"),
    )

    activity_summary["candidate_rate_percent"] = (
        activity_summary["candidates"]
        / activity_summary["samples"] * 100
    )

    print(activity_summary.round(4).to_string())

    report = [
        "HAA-SEC - SESSION 04 REPEAT-INDEX HOLDOUT",
        "Five folds; each fold holds out one repeat across eight activities.",
        "Training: 32 samples per fold.",
        "Evaluation: 8 samples per fold.",
        "Each experiment is evaluated once per feature variant.",
        "No normal/attack labels are available.",
        "Outlier candidates are not confirmed attacks.",
        "No accuracy, precision, recall or F1 is calculated.",
        "Percentiles are descriptive ranks, not probabilities.",
        "",
        "Overall integrity: PASS",
    ]

    REPORT_FILE.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    print("\nResults:", RESULT_FILE)
    print("Summary:", SUMMARY_FILE)
    print("Report:", REPORT_FILE)
    print("Overall integrity: PASS")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
