import pandas as pd
from pathlib import Path

FILE = Path("data/processed/tls_controlled_baseline.csv")

FEATURES = [
    "duration_seconds",
    "packets_to_server",
    "packets_to_client",
    "bytes_to_server",
    "bytes_to_client",
    "total_packets",
    "total_bytes",
    "packets_per_second",
    "bytes_per_second",
    "tcp_fin",
    "tcp_syn",
    "tcp_rst",
    "tcp_psh",
    "tcp_ack",
    "tcp_urg",
]

def main():
    if not FILE.exists():
        print("Không tìm thấy dataset:", FILE)
        return

    df = pd.read_csv(FILE)

    print("=" * 65)
    print("HAA-SEC - CONTROLLED BASELINE FEATURE AUDIT")
    print("=" * 65)

    print("\n=== DATASET OVERVIEW ===")
    print("Số bản ghi:", len(df))
    print("Số cột:", len(df.columns))
    print("Số flow_id duy nhất:", df["flow_id"].nunique())
    print(
        "Bản ghi trùng hoàn toàn:",
        df.duplicated().sum()
    )

    available = [c for c in FEATURES if c in df.columns]
    X = df[available].apply(pd.to_numeric, errors="coerce")

    print("\n=== FEATURE QUALITY ===")

    report = []

    for column in available:
        values = X[column]

        report.append({
            "feature": column,
            "missing": values.isna().sum(),
            "unique": values.nunique(dropna=True),
            "minimum": values.min(),
            "median": values.median(),
            "maximum": values.max(),
            "std": values.std(),
        })

    result = pd.DataFrame(report)
    print(result.to_string(index=False))

    print("\n=== CONSTANT FEATURES ===")

    constants = [
        column
        for column in available
        if X[column].nunique(dropna=True) <= 1
    ]

    print(constants if constants else "Không có.")

    print("\n=== ZERO DURATION ===")

    print(
        int((X["duration_seconds"] == 0).sum())
    )

    print("\n=== DIRECTIONAL CONSISTENCY ===")

    packet_check = (
        df["total_packets"]
        == df["packets_to_server"] + df["packets_to_client"]
    )

    byte_check = (
        df["total_bytes"]
        == df["bytes_to_server"] + df["bytes_to_client"]
    )

    print("Total packets consistent:",
          int(packet_check.sum()), "/", len(df))

    print("Total bytes consistent:",
          int(byte_check.sum()), "/", len(df))

    print("\n=== TCP STATE ===")
    print(df["tcp_state"].fillna("missing").value_counts())

    print("\n=== REVIEW GROUP ===")
    print(df["review_group"].value_counts())

    print("\nHoàn tất.")

if __name__ == "__main__":
    main()
