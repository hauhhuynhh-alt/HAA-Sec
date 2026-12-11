import numpy as np
import pandas as pd
from pathlib import Path


INPUT_FILE = Path(
    "data/processed/tls_controlled_baseline_precise.csv"
)

OUTPUT_FILE = Path(
    "data/processed/precise_feature_audit.txt"
)

FEATURES = [
    "duration_seconds_exact",
    "packets_to_server",
    "packets_to_client",
    "bytes_to_server",
    "bytes_to_client",
    "packets_per_second_exact",
    "bytes_per_second_exact",
]


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    df = pd.read_csv(INPUT_FILE)

    X = df[FEATURES].apply(
        pd.to_numeric,
        errors="coerce"
    )

    if X.empty:
        raise ValueError("Dataset không có mẫu.")

    lines = []

    def add(value=""):
        lines.append(str(value))
        print(value)

    add("=" * 70)
    add("HAA-SEC - PRECISE FEATURE SET AUDIT")
    add("=" * 70)

    add(f"Số mẫu: {len(X)}")
    add(f"Số đặc trưng: {len(FEATURES)}")

    add("\n=== FEATURE DISTRIBUTION ===")

    distribution = X.describe().T
    add(distribution.to_string())

    add("\n=== MISSING VALUES ===")

    missing = X.isna().sum()
    add(missing.to_string())

    add("\n=== INFINITE VALUES ===")

    infinite = pd.Series({
        column: int(np.isinf(X[column].dropna()).sum())
        for column in FEATURES
    })

    add(infinite.to_string())

    add("\n=== CONSTANT FEATURES ===")

    constants = [
        column
        for column in FEATURES
        if X[column].nunique(dropna=True) <= 1
    ]

    add(constants if constants else "Không có.")

    add("\n=== PEARSON CORRELATION ===")

    pearson = X.corr(method="pearson")
    add(pearson.round(3).to_string())

    add("\n=== SPEARMAN CORRELATION ===")

    spearman = X.corr(method="spearman")
    add(spearman.round(3).to_string())

    add("\n=== HIGH CORRELATION PAIRS ===")

    pairs = []

    for i, first in enumerate(FEATURES):
        for second in FEATURES[i + 1:]:
            p = pearson.loc[first, second]
            s = spearman.loc[first, second]

            if (
                pd.notna(p)
                and abs(p) >= 0.90
            ):
                pairs.append(
                    (first, second, p, s)
                )

    if pairs:
        for first, second, p, s in pairs:
            add(
                f"{first} <-> {second}: "
                f"Pearson={p:.3f}, Spearman={s:.3f}"
            )
    else:
        add("Không có cặp đạt ngưỡng Pearson 0.90.")

    add("\n=== DUPLICATE FEATURE ROWS ===")
    add(f"Trùng toàn bộ 7 features: {X.duplicated().sum()}")

    add("\n=== RECOMMENDED FEATURE VARIANTS ===")

    add("Variant A - Directional volume:")
    add([
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ])

    add("\nVariant B - Volume + duration:")
    add([
        "duration_seconds_exact",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ])

    add("\nVariant C - Volume + duration + rates:")
    add(FEATURES)

    add("\n=== IMPORTANT LIMITATION ===")
    add(
        "Correlation results are descriptive only. "
        "The dataset contains only 19 samples."
    )
    add(
        "Do not use this small dataset to claim "
        "model accuracy or generalization."
    )

    OUTPUT_FILE.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )

    print("\nBáo cáo:", OUTPUT_FILE)
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
