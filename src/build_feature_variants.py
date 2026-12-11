import numpy as np
import pandas as pd
from pathlib import Path
from itertools import combinations


BASE = Path("data/processed")

INPUT = BASE / "combined_tls_controlled_candidates.csv"

OUTPUTS = {
    "A": BASE / "feature_matrix_variant_A.csv",
    "B": BASE / "feature_matrix_variant_B.csv",
    "C": BASE / "feature_matrix_variant_C.csv",
}

MANIFEST = BASE / "controlled_baseline_manifest.csv"
REPORT = BASE / "feature_variants_audit.txt"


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
        dtype={"flow_id": "string"}
    )

    if df.empty:
        raise ValueError("Controlled dataset không có mẫu.")

    required = [
        "flow_id",
        "session_id",
        "source_file",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "duration_seconds_exact",
    ]

    missing = [
        column for column in required
        if column not in df.columns
    ]

    if missing:
        raise ValueError(f"Thiếu cột: {missing}")

    if df["flow_id"].isna().any():
        raise ValueError("Có mẫu thiếu flow_id.")

    if df["flow_id"].duplicated().any():
        raise ValueError("Có flow_id trùng.")

    # Sắp xếp cố định để giữ thứ tự giữa manifest và matrices.
    df = df.sort_values(
        ["session_id", "flow_id"]
    ).reset_index(drop=True)

    numeric_columns = [
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "duration_seconds_exact",
        "total_packets",
        "total_bytes",
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    # Kiểm tra dữ liệu đầu vào.
    required_numeric = numeric_columns

    if df[required_numeric].isna().any().any():
        raise ValueError(
            "Có giá trị thiếu ở đặc trưng đầu vào bắt buộc."
        )

    if (df["duration_seconds_exact"] < 0).any():
        raise ValueError("Phát hiện duration âm.")

    # Feature engineering.
    total_packets = (
        df["packets_to_server"] +
        df["packets_to_client"]
    )

    total_bytes = (
        df["bytes_to_server"] +
        df["bytes_to_client"]
    )

    if (total_packets <= 0).any():
        raise ValueError("Có flow không có packet.")

    if (total_bytes <= 0).any():
        raise ValueError("Có flow không có byte.")

    df["mean_packet_size"] = (
        total_bytes / total_packets
    )

    df["packet_direction_balance"] = (
        (df["packets_to_server"] -
         df["packets_to_client"]) /
        total_packets
    )

    df["byte_direction_balance"] = (
        (df["bytes_to_server"] -
         df["bytes_to_client"]) /
        total_bytes
    )

    # Kiểm tra tổng.
    if not np.allclose(
        total_packets,
        df["total_packets"]
    ):
        raise ValueError("Total packets không khớp.")

    if not np.allclose(
        total_bytes,
        df["total_bytes"]
    ):
        raise ValueError("Total bytes không khớp.")

    # Manifest phục vụ truy xuất nguồn gốc.
    # Không đưa metadata vào feature matrices.
    manifest = pd.DataFrame({
        "row_index": range(len(df)),
        "flow_id": df["flow_id"],
        "session_id": df["session_id"],
        "source_file": df["source_file"],
        "review_group": df["review_group"],
    })

    manifest.to_csv(MANIFEST, index=False)

    report = []

    def add(message=""):
        report.append(str(message))
        print(message)

    add("=" * 70)
    add("HAA-SEC - FEATURE MATRIX BUILD")
    add("=" * 70)

    add(f"Input samples: {len(df)}")
    add(f"Unique flow_id: {df['flow_id'].nunique()}")

    for name, features in VARIANTS.items():
        X = df[features].copy()

        if X.isna().any().any():
            raise ValueError(
                f"Variant {name} có dữ liệu thiếu."
            )

        values = X.to_numpy(dtype=float)

        if not np.isfinite(values).all():
            raise ValueError(
                f"Variant {name} chứa NaN hoặc infinity."
            )

        if (X.nunique() <= 1).any():
            raise ValueError(
                f"Variant {name} chứa đặc trưng hằng."
            )

        X.to_csv(OUTPUTS[name], index=False)

        add(f"\n=== VARIANT {name} ===")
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
            add("Không có cặp Pearson >= 0.90.")

        add(f"\nOutput: {OUTPUTS[name]}")

    add("\n=== MANIFEST ===")
    add(f"Rows: {len(manifest)}")
    add(f"Output: {MANIFEST}")

    add("\n=== IMPORTANT LIMITATIONS ===")
    add("Feature matrices contain features only.")
    add("Metadata is stored separately in manifest.")
    add("No normal/attack labels are generated.")
    add("No model is trained in this pipeline.")
    add("Only 23 controlled TLS candidate samples are available.")

    REPORT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8"
    )

    add(f"\nAudit report: {REPORT}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
