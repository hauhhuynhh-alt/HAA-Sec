import numpy as np
import pandas as pd
from pathlib import Path


INPUT = Path(
    "data/processed/tls_controlled_baseline_precise.csv"
)

OUTPUT = Path(
    "data/processed/engineered_feature_audit.txt"
)

FEATURES = [
    "duration_seconds_exact",
    "total_packets",
    "mean_packet_size",
    "packet_direction_balance",
    "byte_direction_balance",
]


def main():
    df = pd.read_csv(INPUT)

    packet_s = pd.to_numeric(
        df["packets_to_server"], errors="coerce"
    )
    packet_c = pd.to_numeric(
        df["packets_to_client"], errors="coerce"
    )

    byte_s = pd.to_numeric(
        df["bytes_to_server"], errors="coerce"
    )
    byte_c = pd.to_numeric(
        df["bytes_to_client"], errors="coerce"
    )

    total_packets = packet_s + packet_c
    total_bytes = byte_s + byte_c

    X = pd.DataFrame({
        "duration_seconds_exact": pd.to_numeric(
            df["duration_seconds_exact"], errors="coerce"
        ),
        "total_packets": total_packets,
        "mean_packet_size": total_bytes / total_packets,
        "packet_direction_balance": (
            (packet_s - packet_c) / total_packets
        ),
        "byte_direction_balance": (
            (byte_s - byte_c) / total_bytes
        ),
    })

    print("=" * 65)
    print("HAA-SEC - ENGINEERED FEATURE AUDIT")
    print("=" * 65)

    print("\n=== FEATURE DISTRIBUTION ===")
    print(X.describe().T.to_string())

    print("\n=== MISSING VALUES ===")
    print(X.isna().sum().to_string())

    print("\n=== INFINITE VALUES ===")
    print(
        pd.Series(
            np.isinf(X).sum(),
            index=X.columns
        ).to_string()
    )

    print("\n=== PEARSON CORRELATION ===")
    pearson = X.corr(method="pearson")
    print(pearson.round(3).to_string())

    print("\n=== SPEARMAN CORRELATION ===")
    spearman = X.corr(method="spearman")
    print(spearman.round(3).to_string())

    print("\n=== HIGH CORRELATION PAIRS ===")

    found = False

    for i, first in enumerate(FEATURES):
        for second in FEATURES[i + 1:]:
            p = pearson.loc[first, second]
            s = spearman.loc[first, second]

            if abs(p) >= 0.90:
                found = True
                print(
                    f"{first} <-> {second}: "
                    f"Pearson={p:.3f}, Spearman={s:.3f}"
                )

    if not found:
        print("Không có cặp đạt Pearson >= 0.90.")

    print("\n=== BALANCE FEATURE RANGE ===")

    for column in [
        "packet_direction_balance",
        "byte_direction_balance",
    ]:
        print(
            column,
            "min =", round(X[column].min(), 4),
            "max =", round(X[column].max(), 4)
        )

    OUTPUT.write_text(
        "HAA-SEC - ENGINEERED FEATURE AUDIT\n\n"
        + X.describe().T.to_string()
        + "\n\nPEARSON\n"
        + pearson.to_string()
        + "\n\nSPEARMAN\n"
        + spearman.to_string(),
        encoding="utf-8"
    )

    print("\nBáo cáo:", OUTPUT)
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
