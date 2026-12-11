import numpy as np
import pandas as pd
from pathlib import Path
from itertools import combinations


BASE = Path("data/processed")

INPUT = BASE / "session03_experiment_flow_correlation.csv"

OUTPUTS = {
    "A": BASE / "session03_feature_matrix_variant_A.csv",
    "B": BASE / "session03_feature_matrix_variant_B.csv",
    "C": BASE / "session03_feature_matrix_variant_C.csv",
}

MANIFEST = BASE / "session03_controlled_baseline_manifest.csv"
REPORT = BASE / "session03_feature_variants_audit.txt"

SOURCE_FILE = "eve_controlled_session03_20261209_084041.json"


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
        }
    )

    if df.empty:
        raise ValueError("Session 03 không có mẫu.")

    # Các cột nguồn bắt buộc.
    required = [
        "experiment_id",
        "flow_id",
        "http_method",
        "expected_payload_bytes",
        "uploaded_bytes",
        "downloaded_bytes",
        "experiment_success",
        "http_status",
        "candidate_flow_count",
        "correlation_status",
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    missing = [
        col for col in required
        if col not in df.columns
    ]

    if missing:
        raise ValueError(f"Thiếu cột bắt buộc: {missing}")

    # Kiểm tra định danh.
    if df["experiment_id"].isna().any():
        raise ValueError("Có experiment_id bị thiếu.")

    if df["experiment_id"].duplicated().any():
        raise ValueError("Có experiment_id trùng.")

    if df["flow_id"].isna().any():
        raise ValueError("Có flow_id bị thiếu.")

    if df["flow_id"].duplicated().any():
        raise ValueError("Có flow_id trùng.")

    # Chuyển các trường số về numeric.
    numeric_columns = [
        "uploaded_bytes",
        "downloaded_bytes",
        "http_status",
        "candidate_flow_count",
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    for col in numeric_columns:
        df[col] = pd.to_numeric(
            df[col],
            errors="coerce"
        )

    if df[numeric_columns].isna().any().any():
        raise ValueError(
            "Có dữ liệu thiếu hoặc không hợp lệ ở trường số bắt buộc."
        )

    # Không yêu cầu expected_payload_bytes phải đầy đủ:
    # HEAD và GET không có request body.
    df["expected_payload_bytes"] = pd.to_numeric(
        df["expected_payload_bytes"],
        errors="coerce"
    )

    # Kiểm tra trạng thái thực nghiệm.
    success = (
        df["experiment_success"]
        .astype(str)
        .str.lower()
        .isin(["true", "1"])
    )

    if not success.all():
        raise ValueError("Có HTTP experiment chưa thành công.")

    if not (df["http_status"] == 200).all():
        raise ValueError("Có HTTP status khác 200.")

    if not (df["correlation_status"] == "matched_unique").all():
        raise ValueError("Có flow chưa được ghép duy nhất.")

    if not (df["candidate_flow_count"] == 1).all():
        raise ValueError("Có experiment không có đúng một candidate.")

    # Kiểm tra phương thức HTTP và payload.
    methods = set(df["http_method"].dropna())

    if not methods.issubset({"HEAD", "GET", "POST"}):
        raise ValueError(f"Phương thức HTTP không mong đợi: {methods}")

    head = df["http_method"] == "HEAD"
    get = df["http_method"] == "GET"
    post = df["http_method"] == "POST"

    if not (
        (df.loc[head, "uploaded_bytes"] == 0).all()
        and
        (df.loc[head, "downloaded_bytes"] == 0).all()
    ):
        raise ValueError("HEAD có payload không mong đợi.")

    if not (
        (df.loc[get, "uploaded_bytes"] == 0).all()
        and
        (df.loc[get, "downloaded_bytes"] > 0).all()
    ):
        raise ValueError("GET có dữ liệu payload không hợp lệ.")

    post_expected = df.loc[post, "expected_payload_bytes"]
    post_uploaded = df.loc[post, "uploaded_bytes"]

    if post_expected.isna().any():
        raise ValueError("POST thiếu expected_payload_bytes.")

    if not (post_expected == post_uploaded).all():
        raise ValueError("POST upload không khớp payload dự kiến.")

    # Kiểm tra đặc trưng mạng.
    network_features = [
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    values = df[network_features].to_numpy(dtype=float)

    if not np.isfinite(values).all():
        raise ValueError("Đặc trưng mạng có NaN hoặc infinity.")

    if (df["duration_seconds_exact"] < 0).any():
        raise ValueError("Phát hiện duration âm.")

    directional_columns = [
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    if (df[directional_columns] < 0).any().any():
        raise ValueError("Phát hiện packet hoặc byte âm.")

    # Giữ nguyên thứ tự của correlation CSV.
    # Thứ tự này được dùng chung cho cả manifest và các matrix.
    df = df.reset_index(drop=True)

    # Feature engineering.
    # Session 03 không có total_packets và total_bytes trong CSV nguồn,
    # vì vậy tính lại từ hai chiều giống công thức của script cũ.

    df["total_packets"] = (
        df["packets_to_server"]
        + df["packets_to_client"]
    )

    df["total_bytes"] = (
        df["bytes_to_server"]
        + df["bytes_to_client"]
    )

    if (df["total_packets"] <= 0).any():
        raise ValueError("Có flow không có packet.")

    if (df["total_bytes"] <= 0).any():
        raise ValueError("Có flow không có byte.")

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

    # Kiểm tra tổng packet và byte.
    if not np.allclose(
        df["total_packets"],
        df["packets_to_server"] + df["packets_to_client"]
    ):
        raise ValueError("Total packets không khớp.")

    if not np.allclose(
        df["total_bytes"],
        df["bytes_to_server"] + df["bytes_to_client"]
    ):
        raise ValueError("Total bytes không khớp.")

    # Manifest: metadata và thông tin truy nguyên.
    # Không đưa các trường này vào Feature Matrix.

    manifest_columns = {
        "row_index": range(len(df)),
        "flow_id": df["flow_id"],
        "session_id": ["session03"] * len(df),
        "source_file": [SOURCE_FILE] * len(df),
        "review_group": ["controlled_http"] * len(df),
        "experiment_id": df["experiment_id"],
        "http_method": df["http_method"],
        "url": df["url"] if "url" in df.columns else "",
        "expected_payload_bytes": df["expected_payload_bytes"],
        "uploaded_bytes": df["uploaded_bytes"],
        "downloaded_bytes": df["downloaded_bytes"],
        "experiment_success": success,
        "http_status": df["http_status"],
        "correlation_status": df["correlation_status"],
        "candidate_flow_count": df["candidate_flow_count"],
        "flow_start": df["flow_start"] if "flow_start" in df.columns else "",
        "flow_end": df["flow_end"] if "flow_end" in df.columns else "",
        "app_protocol": df["app_protocol"] if "app_protocol" in df.columns else "",
        "tls_version": df["tls_version"] if "tls_version" in df.columns else "",
        "sni": df["sni"] if "sni" in df.columns else "",
    }

    manifest = pd.DataFrame(manifest_columns)

    manifest.to_csv(
        MANIFEST,
        index=False
    )

    # Báo cáo kiểm toán.
    report = []

    def add(message=""):
        report.append(str(message))
        print(message)

    add("=" * 70)
    add("HAA-SEC - SESSION 03 FEATURE MATRIX BUILD")
    add("=" * 70)

    add(f"Input samples: {len(df)}")
    add(f"Unique experiment IDs: {df['experiment_id'].nunique()}")
    add(f"Unique flow IDs: {df['flow_id'].nunique()}")

    add("\nHTTP method distribution:")
    add(df["http_method"].value_counts().to_string())

    add("\nDerived features:")
    add("total_packets = packets_to_server + packets_to_client")
    add("total_bytes = bytes_to_server + bytes_to_client")
    add("mean_packet_size = total_bytes / total_packets")
    add("packet_direction_balance = (packets_to_server - packets_to_client) / total_packets")
    add("byte_direction_balance = (bytes_to_server - bytes_to_client) / total_bytes")

    # Xuất từng biến thể.
    for name, features in VARIANTS.items():
        X = df[features].copy()

        if X.isna().any().any():
            raise ValueError(f"Variant {name} có dữ liệu thiếu.")

        matrix_values = X.to_numpy(dtype=float)

        if not np.isfinite(matrix_values).all():
            raise ValueError(
                f"Variant {name} chứa NaN hoặc infinity."
            )

        if (X.nunique() <= 1).any():
            raise ValueError(
                f"Variant {name} chứa đặc trưng hằng."
            )

        X.to_csv(
            OUTPUTS[name],
            index=False
        )

        add(f"\n{'=' * 60}")
        add(f"VARIANT {name}")
        add(f"{'=' * 60}")

        add(f"Samples: {len(X)}")
        add(f"Features: {len(features)}")
        add(f"Columns: {features}")
        add(f"Duplicate feature rows: {X.duplicated().sum()}")

        add("\nDescriptive statistics:")
        add(X.describe().round(4).to_string())

        pearson = X.corr(method="pearson")
        spearman = X.corr(method="spearman")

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
                or
                (pd.notna(s) and abs(s) >= 0.90)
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

    # Kiểm tra sự đồng bộ row_index.
    if not (
        manifest["flow_id"].astype(str).reset_index(drop=True)
        == df["flow_id"].astype(str).reset_index(drop=True)
    ).all():
        raise ValueError("Manifest không đồng bộ với Feature Matrix.")

    add("\n" + "=" * 70)
    add("MANIFEST")
    add("=" * 70)

    add(f"Rows: {len(manifest)}")
    add(f"Unique flow IDs: {manifest['flow_id'].nunique()}")
    add(f"Output: {MANIFEST}")

    add("\nIMPORTANT LIMITATIONS:")
    add("Feature matrices contain only numerical network features.")
    add("HTTP method and payload metadata are stored separately.")
    add("Flow IDs and experiment IDs are not model features.")
    add("No normal/attack labels are generated.")
    add("No model is trained in this pipeline.")
    add("Session 03 contains only 10 controlled experiments.")
    add("Correlation is based on SNI and temporal overlap.")

    REPORT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8"
    )

    add(f"\nAudit report: {REPORT}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
