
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

SESSIONS = {
    "session03": {
        "manifest": BASE / "session03_controlled_baseline_manifest.csv",
        "matrices": {
            "A": BASE / "session03_feature_matrix_variant_A.csv",
            "B": BASE / "session03_feature_matrix_variant_B.csv",
            "C": BASE / "session03_feature_matrix_variant_C.csv",
        },
        "expected_rows": 10,
    },
    "session04": {
        "manifest": BASE / "session04_controlled_baseline_manifest.csv",
        "matrices": {
            "A": BASE / "session04_feature_matrix_variant_A.csv",
            "B": BASE / "session04_feature_matrix_variant_B.csv",
            "C": BASE / "session04_feature_matrix_variant_C.csv",
        },
        "expected_rows": 40,
    },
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

DIRECTIONS = [
    ("session03", "session04"),
    ("session04", "session03"),
]

EXPECTED_ACTIVITIES = {
    "HEAD",
    "GET-1K",
    "GET-8K",
    "GET-16K",
    "GET-64K",
    "POST-1K",
    "POST-8K",
    "POST-32K",
}

RESULT_DIR = BASE / "cross_session"

N_ESTIMATORS = 200
RANDOM_STATE = 42


def derive_activity(row):
    method = str(row["http_method"]).upper()

    if method == "HEAD":
        return "HEAD"

    if method == "GET":
        import re
        from urllib.parse import urlparse

        path = urlparse(str(row["url"])).path
        match = re.search(r"/bytes/(\d+)$", path)

        if not match:
            raise ValueError(
                f"Không xác định được GET size: {row['url']}"
            )

        size = int(match.group(1))
        return f"GET-{size // 1024}K"

    if method == "POST":
        size = int(float(row["expected_payload_bytes"]))
        return f"POST-{size // 1024}K"

    raise ValueError(f"HTTP method không hợp lệ: {method}")


def load_session(session_name):
    config = SESSIONS[session_name]

    manifest = pd.read_csv(
        config["manifest"],
        dtype={
            "flow_id": "string",
            "experiment_id": "string",
        },
    )

    expected_rows = config["expected_rows"]

    if len(manifest) != expected_rows:
        raise ValueError(
            f"{session_name}: manifest không đúng {expected_rows} mẫu."
        )

    if manifest["flow_id"].isna().any():
        raise ValueError(f"{session_name}: thiếu flow_id.")

    if manifest["flow_id"].duplicated().any():
        raise ValueError(f"{session_name}: flow_id bị trùng.")

    if manifest["experiment_id"].duplicated().any():
        raise ValueError(f"{session_name}: experiment_id bị trùng.")

    if not np.array_equal(
        pd.to_numeric(manifest["row_index"]).to_numpy(),
        np.arange(expected_rows),
    ):
        raise ValueError(
            f"{session_name}: row_index không liên tục."
        )

    if not manifest["session_id"].eq(session_name).all():
        raise ValueError(
            f"{session_name}: session_id không đồng nhất."
        )

    manifest["activity"] = manifest.apply(
        derive_activity,
        axis=1,
    )

    actual_activities = set(manifest["activity"])

    if actual_activities != EXPECTED_ACTIVITIES:
        raise ValueError(
            f"{session_name}: activity groups không khớp.\n"
            f"Thiếu: {EXPECTED_ACTIVITIES - actual_activities}\n"
            f"Thừa: {actual_activities - EXPECTED_ACTIVITIES}"
        )

    matrices = {}

    for variant, path in config["matrices"].items():
        X = pd.read_csv(path)

        if len(X) != expected_rows:
            raise ValueError(
                f"{session_name} Variant {variant}: sai số dòng."
            )

        if list(X.columns) != FEATURES[variant]:
            raise ValueError(
                f"{session_name} Variant {variant}: sai feature schema."
            )

        X = X.apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan)

        if X.isna().any().any():
            raise ValueError(
                f"{session_name} Variant {variant}: có giá trị thiếu."
            )

        if not np.isfinite(X.to_numpy(dtype=float)).all():
            raise ValueError(
                f"{session_name} Variant {variant}: giá trị không hữu hạn."
            )

        if (
            X[LOG_FEATURES[variant]] < 0
        ).any().any():
            raise ValueError(
                f"{session_name} Variant {variant}: giá trị âm ở log features."
            )

        matrices[variant] = X

    return manifest, matrices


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


def run_experiment(
    variant,
    train_session,
    evaluation_session,
    manifests,
    matrices,
):
    train_manifest = manifests[train_session].reset_index(drop=True)
    eval_manifest = manifests[evaluation_session].reset_index(drop=True)

    X_train = (
        matrices[train_session][variant]
        .reset_index(drop=True)
    )

    X_eval = (
        matrices[evaluation_session][variant]
        .reset_index(drop=True)
    )

    model = build_pipeline(variant)

    model.fit(X_train)

    predictions = model.predict(X_eval)
    scores = -model.decision_function(X_eval)

    reference_scores = -model.decision_function(X_train)

    percentiles = [
        float((reference_scores <= score).mean() * 100)
        for score in scores
    ]

    result = eval_manifest.copy()

    result["variant"] = variant
    result["train_session"] = train_session
    result["evaluation_session"] = evaluation_session
    result["anomaly_score"] = scores

    result["reference_score_percentile"] = percentiles

    result["prediction"] = np.where(
        predictions == -1,
        "outlier_candidate",
        "reference_distribution_like",
    )

    result = result[
        [
            col for col in [
                "session_id",
                "flow_id",
                "experiment_id",
                "activity",
                "http_method",
                "repeat_index",
                "expected_payload_bytes",
                "uploaded_bytes",
                "downloaded_bytes",
                "variant",
                "train_session",
                "evaluation_session",
                "anomaly_score",
                "reference_score_percentile",
                "prediction",
            ]
            if col in result.columns
        ]
    ]

    output_name = (
        f"iforest_{variant}_"
        f"train_{train_session}_test_{evaluation_session}.csv"
    )

    result_path = RESULT_DIR / output_name
    result.to_csv(result_path, index=False)

    model_name = (
        f"iforest_{variant}_"
        f"train_{train_session}_test_{evaluation_session}.joblib"
    )

    model_path = MODEL_DIR / model_name
    joblib.dump(model, model_path)

    candidates = int(
        (predictions == -1).sum()
    )

    summary = {
        "variant": variant,
        "train_session": train_session,
        "evaluation_session": evaluation_session,
        "reference_samples": len(X_train),
        "evaluation_samples": len(X_eval),
        "feature_count": len(FEATURES[variant]),
        "outlier_candidates": candidates,
        "reference_distribution_like": len(X_eval) - candidates,
        "candidate_rate_percent": (
            candidates / len(X_eval) * 100
        ),
        "anomaly_score_median": float(np.median(scores)),
        "anomaly_score_min": float(np.min(scores)),
        "anomaly_score_max": float(np.max(scores)),
    }

    return result, summary, model_path, result_path


def main():
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    manifests = {}
    matrices = {}

    for session_name in SESSIONS:
        manifest, matrix = load_session(session_name)
        manifests[session_name] = manifest
        matrices[session_name] = matrix

    print("=" * 70)
    print("HAA-SEC - CROSS-SESSION ISOLATION FOREST")
    print("=" * 70)

    for session_name, manifest in manifests.items():
        print(f"\n{session_name}: {len(manifest)} samples")
        print(manifest["activity"].value_counts().sort_index().to_string())

    all_results = []
    summaries = []

    for train_session, evaluation_session in DIRECTIONS:
        for variant in ["A", "B", "C"]:
            print("\n" + "=" * 70)
            print(
                f"Variant {variant}: "
                f"train={train_session}, "
                f"test={evaluation_session}"
            )
            print("=" * 70)

            result, summary, model_path, result_path = run_experiment(
                variant,
                train_session,
                evaluation_session,
                manifests,
                matrices,
            )

            all_results.append(result)
            summaries.append(summary)

            print(
                result["prediction"]
                .value_counts()
                .to_string()
            )

            print("\nBy activity:")
            activity_summary = result.groupby("activity").agg(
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

            print("\nResult:", result_path)
            print("Model:", model_path)

    combined = pd.concat(
        all_results,
        ignore_index=True,
    )

    summary_df = pd.DataFrame(summaries)

    combined_path = (
        RESULT_DIR / "cross_session_all_results.csv"
    )

    summary_path = (
        RESULT_DIR / "cross_session_summary.csv"
    )

    combined.to_csv(combined_path, index=False)
    summary_df.to_csv(summary_path, index=False)

    print("\n" + "=" * 70)
    print("CROSS-SESSION SUMMARY")
    print("=" * 70)

    print(
        summary_df[
            [
                "variant",
                "train_session",
                "evaluation_session",
                "reference_samples",
                "evaluation_samples",
                "outlier_candidates",
                "candidate_rate_percent",
            ]
        ].to_string(index=False)
    )

    print("\nIMPORTANT LIMITATIONS:")
    print("No validated normal/attack labels are available.")
    print("Anomaly candidates are not confirmed attacks.")
    print("Session 03 training contains only 10 samples.")
    print("Forward and reverse experiments use different reference sizes.")
    print("Percentiles are descriptive ranks, not probabilities.")
    print("No accuracy, precision, recall or F1 is calculated.")
    print("No sessions are combined during model fitting.")

    print("\nCombined results:", combined_path)
    print("Summary:", summary_path)
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
