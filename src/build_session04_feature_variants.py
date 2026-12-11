
import re
from itertools import combinations
from pathlib import Path

import numpy as np
import pandas as pd


BASE = Path("data/processed")

INPUT = BASE / "session04_experiment_flow_correlation.csv"

OUTPUTS = {
    "A": BASE / "session04_feature_matrix_variant_A.csv",
    "B": BASE / "session04_feature_matrix_variant_B.csv",
    "C": BASE / "session04_feature_matrix_variant_C.csv",
}

MANIFEST = BASE / "session04_controlled_baseline_manifest.csv"
REPORT = BASE / "session04_feature_variants_audit.txt"

SOURCE_FILE = "eve_controlled_session04_20261211_capture01.json"

VARIANTS = {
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

    if len(df) != 40:
        raise ValueError(
            f"Session 04 phải có 40 mẫu, hiện có {len(df)}."
        )

    required = [
        "experiment_id",
        "flow_id",
        "http_method",
        "url",
        "expected_payload_bytes",
        "uploaded_bytes",
        "downloaded_bytes",
        "experiment_success",
        "http_status",
        "candidate_flow_count",
        "candidate_flow_ids",
        "correlation_status",
        "duration_seconds_exact",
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

    if missing:
        raise ValueError(f"Thiếu cột: {missing}")

    # --------------------------------------------------
    # 1. Kiểm tra định danh và correlation
    # --------------------------------------------------

    for col in ["experiment_id", "flow_id"]:
        if df[col].isna().any():
            raise ValueError(f"{col} có giá trị thiếu.")

        if df[col].duplicated().any():
            raise ValueError(f"{col} có giá trị trùng.")

    if not df["correlation_status"].eq("matched_unique").all():
        raise ValueError("Có FLOW chưa được ghép duy nhất.")

    candidate_count = pd.to_numeric(
        df["candidate_flow_count"],
        errors="coerce",
    )

    if not candidate_count.eq(1).all():
        raise ValueError("Có experiment không có đúng một candidate.")

    candidate_match = (
        df["candidate_flow_ids"].astype(str)
        == df["flow_id"].astype(str)
    )

    if not candidate_match.all():
        raise ValueError("Candidate FLOW ID không khớp FLOW ID.")

    if not df["sni"].astype(str).str.lower().eq("httpbin.org").all():
        raise ValueError("Có mẫu không thuộc SNI httpbin.org.")

    # --------------------------------------------------
    # 2. Kiểm tra HTTP experiments
    # --------------------------------------------------

    success = (
        df["experiment_success"]
        .astype(str)
        .str.lower()
        .isin(["true", "1"])
    )

    if not success.all():
        raise ValueError("Có experiment thất bại.")

    status = pd.to_numeric(
        df["http_status"],
        errors="coerce",
    )

    if not status.eq(200).all():
        raise ValueError("Có HTTP status khác 200.")

    methods = df["http_method"].value_counts().to_dict()

    expected_methods = {
        "GET": 20,
        "POST": 15,
        "HEAD": 5,
    }

    if methods != expected_methods:
        raise ValueError(
            f"HTTP method distribution không đúng: {methods}"
        )

    for col in [
        "uploaded_bytes",
        "downloaded_bytes",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "duration_seconds_exact",
    ]:
        df[col] = pd.to_numeric(
            df[col],
            errors="coerce",
        )

    df["expected_payload_bytes"] = pd.to_numeric(
        df["expected_payload_bytes"],
        errors="coerce",
    )

    head = df["http_method"].eq("HEAD")
    get = df["http_method"].eq("GET")
    post = df["http_method"].eq("POST")

    if not (
        df.loc[head, "uploaded_bytes"].eq(0).all()
        and df.loc[head, "downloaded_bytes"].eq(0).all()
    ):
        raise ValueError("HEAD payload không hợp lệ.")

    if not df.loc[get, "uploaded_bytes"].eq(0).all():
        raise ValueError("GET có upload body không mong đợi.")

    # Đối chiếu GET response size với URL /bytes/{size}.
    get_expected = []

    for url in df.loc[get, "url"]:
        match = re.search(
            r"/bytes/(\d+)$",
            str(url).split("?")[0],
        )

        get_expected.append(
            int(match.group(1)) if match else None
        )

    get_expected = pd.Series(
        get_expected,
        index=df.index[get],
    )

    if get_expected.isna().any():
        raise ValueError("Không phân tích được kích thước GET từ URL.")

    if not (
        df.loc[get, "downloaded_bytes"]
        == get_expected
    ).all():
        raise ValueError("GET downloaded bytes không khớp URL.")

    # Đối chiếu POST uploaded bytes với payload dự kiến.
    if df.loc[post, "expected_payload_bytes"].isna().any():
        raise ValueError("POST thiếu expected_payload_bytes.")

    if not (
        df.loc[post, "uploaded_bytes"]
        == df.loc[post, "expected_payload_bytes"]
    ).all():
        raise ValueError("POST upload không khớp payload.")

    # --------------------------------------------------
    # 3. Kiểm tra network features
    # --------------------------------------------------

    network_features = [
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    values = df[network_features].to_numpy(dtype=float)

    if not np.isfinite(values).all():
        raise ValueError("Network features chứa NaN hoặc infinity.")

    if (df[network_features] < 0).any().any():
        raise ValueError("Network features chứa giá trị âm.")

    # --------------------------------------------------
    # 4. Feature engineering
    #    Giữ nguyên công thức Session 01-03
    # --------------------------------------------------

    df = df.reset_index(drop=True)

    df["total_packets"] = (
        df["packets_to_server"]
        + df["packets_to_client"]
    )

    df["total_bytes"] = (
        df["bytes_to_server"]
        + df["bytes_to_client"]
    )

    if (df["total_packets"] <= 0).any():
        raise ValueError("Có FLOW không có packet.")

    if (df["total_bytes"] <= 0).any():
        raise ValueError("Có FLOW không có byte.")

    df["mean_packet_size"] = (
        df["total_bytes"] / df["total_packets"]
    )

    df["packet_direction_balance"] = (
        (
            df["packets_to_server"]
            - df["packets_to_client"]
        )
        / df["total_packets"]
    )

    df["byte_direction_balance"] = (
        (
            df["bytes_to_server"]
            - df["bytes_to_client"]
        )
        / df["total_bytes"]
    )

    # --------------------------------------------------
    # 5. Tạo manifest metadata riêng
    # --------------------------------------------------

    manifest_columns = {
        "row_index": range(len(df)),
        "flow_id": df["flow_id"],
        "session_id": ["session04"] * len(df),
        "source_file": [SOURCE_FILE] * len(df),
        "review_group": ["controlled_http"] * len(df),

        "experiment_id": df["experiment_id"],
        "sequence_index": df["sequence_index"],
        "repeat_index": df["repeat_index"],

        "http_method": df["http_method"],
        "url": df["url"],
        "expected_payload_bytes": df["expected_payload_bytes"],
        "uploaded_bytes": df["uploaded_bytes"],
        "downloaded_bytes": df["downloaded_bytes"],
        "experiment_success": success,
        "http_status": status,

        "correlation_status": df["correlation_status"],
        "candidate_flow_count": candidate_count,

        "tls_timestamp": df["tls_timestamp"],
        "flow_event_timestamp": df["flow_event_timestamp"],
        "flow_start": df["flow_start"],
        "flow_end": df["flow_end"],
        "flow_event_delay_seconds": df["flow_event_delay_seconds"],

        "app_protocol": df["app_protocol"],
        "tls_version": df["tls_version"],
        "sni": df["sni"],
    }

    manifest = pd.DataFrame(manifest_columns)

    manifest.to_csv(
        MANIFEST,
        index=False,
    )

    # --------------------------------------------------
    # 6. Xuất Feature Matrix A, B, C
    # --------------------------------------------------

    report = []

    def add(message=""):
        report.append(str(message))
        print(message)

    add("=" * 70)
    add("HAA-SEC - SESSION 04 FEATURE MATRIX BUILD")
    add("=" * 70)

    add(f"Input samples: {len(df)}")
    add(f"Unique experiment IDs: {df['experiment_id'].nunique()}")
    add(f"Unique flow IDs: {df['flow_id'].nunique()}")

    add("\nHTTP method distribution:")
    add(df["http_method"].value_counts().to_string())

    add("\nDerived feature formulas:")
    add("total_packets = packets_to_server + packets_to_client")
    add("total_bytes = bytes_to_server + bytes_to_client")
    add("mean_packet_size = total_bytes / total_packets")
    add("packet_direction_balance = (packets_to_server - packets_to_client) / total_packets")
    add("byte_direction_balance = (bytes_to_server - bytes_to_client) / total_bytes")

    for name, features in VARIANTS.items():
        X = df[features].copy()

        if X.isna().any().any():
            raise ValueError(f"Variant {name} có dữ liệu thiếu.")

        matrix_values = X.to_numpy(dtype=float)

        if not np.isfinite(matrix_values).all():
            raise ValueError(
                f"Variant {name} có NaN hoặc infinity."
            )

        if (X.nunique() <= 1).any():
            raise ValueError(
                f"Variant {name} chứa đặc trưng hằng."
            )

        X.to_csv(
            OUTPUTS[name],
            index=False,
        )

        pearson = X.corr(method="pearson")
        spearman = X.corr(method="spearman")

        add("\n" + "=" * 65)
        add(f"VARIANT {name}")
        add("=" * 65)

        add(f"Samples: {len(X)}")
        add(f"Features: {len(features)}")
        add(f"Columns: {features}")
        add(f"Duplicate feature rows: {X.duplicated().sum()}")

        add("\nDescriptive statistics:")
        add(X.describe().round(4).to_string())

        add("\nPearson correlation:")
        add(pearson.round(3).to_string())

        add("\nSpearman correlation:")
        add(spearman.round(3).to_string())

        add("\nHigh correlation pairs:")
        found = False

        for first, second in combinations(features, 2):
            p = pearson.loc[first, second]
            s = spearman.loc[first, second]

            if (
                (pd.notna(p) and abs(p) >= 0.90)
                or (pd.notna(s) and abs(s) >= 0.90)
            ):
                found = True

                reasons = []

                if pd.notna(p) and abs(p) >= 0.90:
                    reasons.append("Pearson cao")

                if pd.notna(s) and abs(s) >= 0.90:
                    reasons.append("Spearman cao")

                add(
                    f"{first} <-> {second}: "
                    f"Pearson={p:.3f}, "
                    f"Spearman={s:.3f} "
                    f"[{', '.join(reasons)}]"
                )

        if not found:
            add("Không có cặp Pearson hoặc Spearman >= 0.90.")

        add(f"Output: {OUTPUTS[name]}")

    # --------------------------------------------------
    # 7. Kiểm tra đồng bộ manifest
    # --------------------------------------------------

    if not (
        manifest["flow_id"].astype(str).to_numpy()
        == df["flow_id"].astype(str).to_numpy()
    ).all():
        raise ValueError("Manifest không khớp thứ tự FLOW.")

    if not (
        manifest["experiment_id"].astype(str).to_numpy()
        == df["experiment_id"].astype(str).to_numpy()
    ).all():
        raise ValueError("Manifest không khớp thứ tự experiment.")

    add("\n=== MANIFEST ===")
    add(f"Rows: {len(manifest)}")
    add(f"Unique FLOW IDs: {manifest['flow_id'].nunique()}")
    add(f"Unique experiment IDs: {manifest['experiment_id'].nunique()}")
    add(f"Output: {MANIFEST}")

    add("\nIMPORTANT LIMITATIONS:")
    add("Feature matrices contain numerical network features only.")
    add("HTTP method and payload information are stored separately.")
    add("FLOW ID and experiment ID are metadata, not model features.")
    add("Duplicate feature rows are retained.")
    add("No normal/attack labels are generated.")
    add("No model is trained in this pipeline.")
    add("Session 04 contains 40 controlled HTTP experiments.")
    add("TLS SNI and time correlation are used for experiment tracing.")

    REPORT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    add(f"\nAudit report: {REPORT}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
