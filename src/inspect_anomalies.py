
"""
HAA-Sec - Kiểm tra các luồng được Isolation Forest
đánh dấu là ứng viên bất thường.

Không sử dụng IP hoặc timestamp làm đầu vào mô hình.
Timestamp chỉ phục vụ truy xuất dữ liệu gốc.
"""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from src.train_isolation_forest import (
    FEATURES,
    INPUT_FILE,
    MODEL_FILE,
)


OUTPUT_FILE = Path(
    "data/processed/anomaly_candidates_review.csv"
)


def main():
    if not INPUT_FILE.is_file():
        raise FileNotFoundError(INPUT_FILE)

    if not MODEL_FILE.is_file():
        raise FileNotFoundError(MODEL_FILE)

    df = pd.read_csv(INPUT_FILE)

    # Tái tạo đúng thứ tự dữ liệu như lúc huấn luyện.
    df["parsed_timestamp"] = pd.to_datetime(
        df["timestamp"],
        utc=True,
        errors="coerce",
    )

    df = (
        df.dropna(subset=["parsed_timestamp"])
        .sort_values("parsed_timestamp")
        .reset_index(drop=True)
    )

    X = df[FEATURES].copy()

    for column in FEATURES:
        X[column] = pd.to_numeric(
            X[column],
            errors="coerce",
        )

    X = X.replace([np.inf, -np.inf], np.nan)

    split_index = int(len(df) * 0.8)

    test_df = df.iloc[split_index:].copy()
    X_test = X.iloc[split_index:]

    model = joblib.load(MODEL_FILE)

    predictions = model.predict(X_test)
    scores = -model.decision_function(X_test)

    # Chọn các luồng bị đánh dấu là ứng viên bất thường.
    candidates = test_df.loc[
        predictions == -1,
        [
            "timestamp",
            "duration_seconds",
            "packets_to_server",
            "packets_to_client",
            "bytes_to_server",
            "bytes_to_client",
            "total_packets",
            "total_bytes",
            "packets_per_second",
            "bytes_per_second",
            "tcp_syn",
            "tcp_ack",
            "tcp_fin",
            "tcp_rst",
            "tcp_psh",
        ],
    ].copy()

    candidates["anomaly_score"] = scores[predictions == -1]

    candidates = candidates.sort_values(
        "anomaly_score",
        ascending=False,
    )

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    candidates.to_csv(
        OUTPUT_FILE,
        index=False,
    )

    print("=" * 65)
    print("HAA-SEC - ANOMALY CANDIDATE INSPECTION")
    print("=" * 65)

    print("Tổng mẫu kiểm tra:", len(X_test))
    print("Số ứng viên bất thường:", len(candidates))

    print("\n=== CHI TIẾT CÁC ỨNG VIÊN ===")

    if candidates.empty:
        print("Không có ứng viên bất thường.")
    else:
        print(
            candidates.round(4).to_string(index=False)
        )

    print("\nTệp kết quả:", OUTPUT_FILE)
    print("Hoàn tất phân tích.")


if __name__ == "__main__":
    main()
