
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer


BASE = Path("data/processed")
MODEL_DIR = BASE / "models"

MANIFEST_FILE = (
    BASE / "combined_controlled_baseline_manifest_33.csv"
)

MATRIX_FILES = {
    "A": BASE / "combined_feature_matrix_variant_A_33.csv",
    "B": BASE / "combined_feature_matrix_variant_B_33.csv",
    "C": BASE / "combined_feature_matrix_variant_C_33.csv",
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

# Các đặc trưng không âm được chuyển đổi bằng log1p.
LOG_FEATURES = {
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
    ],
}

# Direction balance có thể âm nên không áp dụng log1p.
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

RESULT_FILES = {
    name: BASE / f"controlled_33_iforest_variant_{name}_session03.csv"
    for name in FEATURES
}

MODEL_FILES = {
    name: MODEL_DIR / f"iforest_variant_{name}_session01_02.joblib"
    for name in FEATURES
}

COMBINED_RESULT = (
    BASE / "controlled_33_iforest_session03_all_variants.csv"
)

SUMMARY_FILE = (
    BASE / "controlled_33_iforest_experiment_summary.csv"
)

REPORT_FILE = (
    BASE / "controlled_33_iforest_experiment_report.txt"
)


def load_and_validate_manifest():
    if not MANIFEST_FILE.exists():
        raise FileNotFoundError(MANIFEST_FILE)

    manifest = pd.read_csv(
        MANIFEST_FILE,
        dtype={
            "flow_id": "string",
            "session_id": "string",
            "experiment_id": "string",
        },
    )

    required = [
        "row_index",
        "flow_id",
        "session_id",
        "review_group",
    ]

    missing = [
        col for col in required
        if col not in manifest.columns
    ]

    if missing:
        raise ValueError(
            f"Manifest thiếu cột: {missing}"
        )

    if len(manifest) != 33:
        raise ValueError(
            f"Expected 33 samples, got {len(manifest)}."
        )

    if manifest["flow_id"].isna().any():
        raise ValueError("Manifest có flow_id bị thiếu.")

    if manifest["flow_id"].duplicated().any():
        raise ValueError("Manifest có flow_id trùng.")

    if not np.array_equal(
        manifest["row_index"].to_numpy(),
        np.arange(len(manifest)),
    ):
        raise ValueError("row_index không liên tục.")

    reference_mask = manifest["session_id"].isin(
        ["session01", "session02"]
    )

    evaluation_mask = manifest["session_id"].eq(
        "session03"
    )

    if reference_mask.sum() != 23:
        raise ValueError("Reference set không có đúng 23 mẫu.")

    if evaluation_mask.sum() != 10:
        raise ValueError("Evaluation set không có đúng 10 mẫu.")

    if not (
        manifest.loc[reference_mask, "review_group"]
        == "controlled_tls_candidate"
    ).all():
        raise ValueError(
            "Reference set có review_group không mong đợi."
        )

    if not (
        manifest.loc[evaluation_mask, "review_group"]
        == "controlled_http"
    ).all():
        raise ValueError(
            "Session 03 có review_group không mong đợi."
        )

    return manifest, reference_mask, evaluation_mask


def build_pipeline(variant):
    log_features = LOG_FEATURES[variant]
    signed_features = SIGNED_FEATURES[variant]

    transformers = [
        (
            "log_traffic",
            Pipeline([
                (
                    "imputer",
                    SimpleImputer(strategy="median"),
                ),
                (
                    "log1p",
                    FunctionTransformer(
                        np.log1p,
                        feature_names_out="one-to-one",
                    ),
                ),
            ]),
            log_features,
        )
    ]

    if signed_features:
        transformers.append(
            (
                "direction_balance",
                SimpleImputer(strategy="median"),
                signed_features,
            )
        )

    preprocessing = ColumnTransformer(
        transformers,
        remainder="drop",
    )

    model = Pipeline([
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

    return model


def main():
    BASE.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    report = []
    all_results = []
    summaries = []

    def add(message=""):
        message = str(message)
        report.append(message)
        print(message)

    add("=" * 70)
    add("HAA-SEC - CONTROLLED 33 FLOW EXPERIMENT")
    add("=" * 70)

    manifest, reference_mask, evaluation_mask = (
        load_and_validate_manifest()
    )

    reference_metadata = (
        manifest.loc[reference_mask].reset_index(drop=True)
    )

    evaluation_metadata = (
        manifest.loc[evaluation_mask].reset_index(drop=True)
    )

    add(f"Total samples: {len(manifest)}")
    add(f"Reference samples: {len(reference_metadata)}")
    add(f"Evaluation samples: {len(evaluation_metadata)}")

    add("\nReference session distribution:")
    add(
        reference_metadata["session_id"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    add("\nEvaluation HTTP method distribution:")
    add(
        evaluation_metadata["http_method"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    for variant in ["A", "B", "C"]:
        add("\n" + "=" * 70)
        add(f"ISOLATION FOREST - VARIANT {variant}")
        add("=" * 70)

        matrix_path = MATRIX_FILES[variant]

        if not matrix_path.exists():
            raise FileNotFoundError(matrix_path)

        X = pd.read_csv(matrix_path)

        expected_features = FEATURES[variant]

        if len(X) != len(manifest):
            raise ValueError(
                f"Variant {variant}: số dòng không khớp manifest."
            )

        if list(X.columns) != expected_features:
            raise ValueError(
                f"Variant {variant}: sai danh sách đặc trưng."
            )

        X = X.apply(
            pd.to_numeric,
            errors="coerce",
        )

        X = X.replace(
            [np.inf, -np.inf],
            np.nan,
        )

        # Kiểm tra các đặc trưng được log1p phải không âm.
        if (
            X[LOG_FEATURES[variant]] < 0
        ).any().any():
            raise ValueError(
                f"Variant {variant}: có giá trị âm ở log features."
            )

        # Kiểm tra directional balance nếu có.
        if SIGNED_FEATURES[variant]:
            for col in SIGNED_FEATURES[variant]:
                if (
                    (X[col] < -1.000001)
                    | (X[col] > 1.000001)
                ).any():
                    raise ValueError(
                        f"{col} nằm ngoài [-1, 1]."
                    )

        X_reference = (
            X.loc[reference_mask]
            .reset_index(drop=True)
        )

        X_evaluation = (
            X.loc[evaluation_mask]
            .reset_index(drop=True)
        )

        if len(X_reference) != 23 or len(X_evaluation) != 10:
            raise ValueError("Chia reference/evaluation không đúng.")

        model = build_pipeline(variant)

        add("Reference samples: 23")
        add("Evaluation samples: 10")
        add(f"Features: {expected_features}")
        add("Training model...")

        # Chỉ fit trên Session 01 và Session 02.
        model.fit(X_reference)

        # Chỉ score/predict trên Session 03.
        predictions = model.predict(X_evaluation)

        # Điểm cao hơn biểu thị mức độ bất thường cao hơn.
        anomaly_scores = -model.decision_function(
            X_evaluation
        )

        # Điểm tham chiếu trên tập đã fit.
        # Percentile chỉ là thước đo thứ hạng mô tả,
        # không phải xác suất hoặc p-value.
        reference_scores = -model.decision_function(
            X_reference
        )

        reference_percentiles = [
            float(
                (reference_scores <= score).mean() * 100
            )
            for score in anomaly_scores
        ]

        prediction_labels = np.where(
            predictions == -1,
            "outlier_candidate",
            "reference_distribution_like",
        )

        # Metadata được ghép sau dự đoán, không đưa vào model.
        result = evaluation_metadata.copy()

        result["variant"] = variant
        result["anomaly_score"] = anomaly_scores
        result["reference_score_percentile"] = (
            reference_percentiles
        )
        result["prediction"] = prediction_labels

        result = result[
            [
                col for col in [
                    "row_index",
                    "flow_id",
                    "session_id",
                    "review_group",
                    "experiment_id",
                    "http_method",
                    "expected_payload_bytes",
                    "uploaded_bytes",
                    "downloaded_bytes",
                    "variant",
                    "anomaly_score",
                    "reference_score_percentile",
                    "prediction",
                ]
                if col in result.columns
            ]
        ]

        result.to_csv(
            RESULT_FILES[variant],
            index=False,
        )

        joblib.dump(
            model,
            MODEL_FILES[variant],
        )

        all_results.append(result)

        candidates = int(
            (predictions == -1).sum()
        )

        reference_like = int(
            (predictions == 1).sum()
        )

        summaries.append({
            "variant": variant,
            "reference_samples": len(X_reference),
            "evaluation_samples": len(X_evaluation),
            "feature_count": len(expected_features),
            "outlier_candidates": candidates,
            "reference_distribution_like": reference_like,
            "candidate_rate_percent": (
                candidates / len(X_evaluation) * 100
            ),
            "reference_score_min": float(
                reference_scores.min()
            ),
            "reference_score_max": float(
                reference_scores.max()
            ),
            "evaluation_score_min": float(
                anomaly_scores.min()
            ),
            "evaluation_score_max": float(
                anomaly_scores.max()
            ),
            "evaluation_score_median": float(
                np.median(anomaly_scores)
            ),
        })

        add("\nPrediction distribution:")
        add(
            pd.Series(prediction_labels)
            .value_counts()
            .to_string()
        )

        add("\nAnomaly score statistics:")
        add(
            pd.Series(anomaly_scores)
            .describe()
            .round(6)
            .to_string()
        )

        add("\nEvaluation results:")
        add(
            result[
                [
                    "experiment_id",
                    "http_method",
                    "anomaly_score",
                    "reference_score_percentile",
                    "prediction",
                ]
            ].to_string(index=False)
        )

        add(f"\nResult: {RESULT_FILES[variant]}")
        add(f"Model: {MODEL_FILES[variant]}")

    # --------------------------------------------------
    # Tổng hợp ba biến thể
    # --------------------------------------------------

    combined = pd.concat(
        all_results,
        ignore_index=True,
    )

    combined.to_csv(
        COMBINED_RESULT,
        index=False,
    )

    summary = pd.DataFrame(summaries)

    summary.to_csv(
        SUMMARY_FILE,
        index=False,
    )

    add("\n" + "=" * 70)
    add("CROSS-VARIANT SUMMARY")
    add("=" * 70)

    add(
        summary[
            [
                "variant",
                "reference_samples",
                "evaluation_samples",
                "feature_count",
                "outlier_candidates",
                "reference_distribution_like",
                "candidate_rate_percent",
            ]
        ].to_string(index=False)
    )

    add("\nIMPORTANT LIMITATIONS:")
    add("Reference group consists of 23 controlled TLS candidates.")
    add("Evaluation group consists of 10 controlled HTTP experiments.")
    add("No validated normal/attack labels are available.")
    add("Outlier candidates are not confirmed attacks.")
    add("No accuracy, precision, recall or F1 is calculated.")
    add("Reference score percentiles are descriptive ranks, not probabilities.")
    add("Small reference and evaluation sets limit generalization.")
    add("Cross-session differences may influence anomaly scores.")
    add("The three variants are exploratory feature representations.")

    add("\nOverall execution: COMPLETED")
    add("No ground-truth classification was performed.")

    REPORT_FILE.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    add(f"\nCombined results: {COMBINED_RESULT}")
    add(f"Summary: {SUMMARY_FILE}")
    add(f"Report: {REPORT_FILE}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
