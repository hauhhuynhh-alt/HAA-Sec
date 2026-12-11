
"""
HAA-Sec - Mô hình phát hiện bất thường mạng Isolation Forest.

Thí nghiệm ban đầu:
- Dữ liệu TCP từ Suricata.
- Học không giám sát.
- Chia dữ liệu theo thời gian 80/20.
- Không sử dụng nhãn tấn công giả.
"""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer


INPUT_FILE = Path("data/processed/flow_candidates_tcp.csv")
OUTPUT_DIR = Path("data/processed")

MODEL_FILE = OUTPUT_DIR / "isolation_forest_tcp.joblib"
RESULT_FILE = OUTPUT_DIR / "isolation_forest_test_results.csv"

# Đặc trưng lưu lượng có giá trị không âm.
TRAFFIC_FEATURES = [
    "duration_seconds",
    "packets_to_server",
    "packets_to_client",
    "bytes_to_server",
    "bytes_to_client",
    "packets_per_second",
    "bytes_per_second",
]

# Đặc trưng cờ TCP.
TCP_FLAG_FEATURES = [
    "tcp_syn",
    "tcp_ack",
    "tcp_fin",
    "tcp_rst",
    "tcp_psh",
]

FEATURES = TRAFFIC_FEATURES + TCP_FLAG_FEATURES


def main():
    if not INPUT_FILE.is_file():
        raise FileNotFoundError(
            f"Không tìm thấy dữ liệu: {INPUT_FILE}"
        )

    df = pd.read_csv(INPUT_FILE)

    missing_columns = set(
        ["timestamp", "protocol"] + FEATURES
    ) - set(df.columns)

    if missing_columns:
        raise ValueError(
            f"Thiếu thuộc tính: {sorted(missing_columns)}"
        )

    # Chỉ sử dụng TCP.
    df = df.loc[df["protocol"].eq("TCP")].copy()

    # Sắp xếp theo thời gian để chia tập tuần tự.
    df["parsed_timestamp"] = pd.to_datetime(
        df["timestamp"],
        utc=True,
        errors="coerce"
    )

    invalid_timestamps = df["parsed_timestamp"].isna().sum()

    df = (
        df.dropna(subset=["parsed_timestamp"])
        .sort_values("parsed_timestamp")
        .reset_index(drop=True)
    )

    if len(df) < 50:
        raise ValueError(
            "Dữ liệu quá ít để thực hiện thí nghiệm ban đầu."
        )

    X = df[FEATURES].copy()

    for column in FEATURES:
        X[column] = pd.to_numeric(
            X[column],
            errors="coerce"
        )

    X = X.replace([np.inf, -np.inf], np.nan)

    # Kiểm tra giá trị âm trước khi dùng log1p.
    if (X[TRAFFIC_FEATURES] < 0).any().any():
        raise ValueError(
            "Phát hiện giá trị âm trong đặc trưng lưu lượng."
        )

    # Chia theo thời gian: 80% đầu làm dữ liệu tham chiếu,
    # 20% sau làm tập đánh giá theo thời gian.
    split_index = int(len(df) * 0.8)

    X_train = X.iloc[:split_index]
    X_test = X.iloc[split_index:]

    if len(X_train) < 30 or len(X_test) < 10:
        raise ValueError(
            "Kích thước tập huấn luyện hoặc kiểm tra quá nhỏ."
        )

    # Xử lý đặc trưng lưu lượng:
    # điền thiếu bằng median của tập huấn luyện,
    # sau đó log1p giảm ảnh hưởng của phân bố lệch.
    traffic_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        (
            "log_transform",
            FunctionTransformer(
                np.log1p,
                feature_names_out="one-to-one"
            )
        ),
    ])

    # TCP Flags là biến nhị phân, không áp dụng log.
    flag_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
    ])

    preprocessing = ColumnTransformer([
        (
            "traffic",
            traffic_pipeline,
            TRAFFIC_FEATURES
        ),
        (
            "tcp_flags",
            flag_pipeline,
            TCP_FLAG_FEATURES
        ),
    ])

    model = Pipeline([
        ("preprocessing", preprocessing),
        (
            "isolation_forest",
            IsolationForest(
                n_estimators=200,
                contamination="auto",
                random_state=42,
                n_jobs=1,
            )
        ),
    ])

    print("=" * 60)
    print("HAA-SEC - ISOLATION FOREST")
    print("=" * 60)

    print("Tổng TCP flow:", len(df))
    print("Số đặc trưng:", len(FEATURES))
    print("Tập huấn luyện:", len(X_train))
    print("Tập kiểm tra:", len(X_test))
    print("Timestamp không hợp lệ:", invalid_timestamps)

    print("\nĐang huấn luyện mô hình...")

    model.fit(X_train)

    # -1: ứng viên bất thường
    #  1: phù hợp hơn với phân bố tham chiếu
    predictions = model.predict(X_test)

    # Điểm càng cao: càng bất thường theo mô hình.
    anomaly_scores = -model.decision_function(X_test)

    result = pd.DataFrame({
        "timestamp": df.iloc[split_index:]["timestamp"].values,
        "anomaly_score": anomaly_scores,
        "prediction": np.where(
            predictions == -1,
            "outlier_candidate",
            "baseline_like"
        ),
    })

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    result.to_csv(RESULT_FILE, index=False)

    joblib.dump(model, MODEL_FILE)

    # Thống kê kết quả.
    candidates = int((predictions == -1).sum())
    baseline_like = int((predictions == 1).sum())

    print("\n=== KẾT QUẢ THỬ NGHIỆM ===")
    print("Tổng mẫu kiểm tra:", len(X_test))
    print("Ứng viên bất thường:", candidates)
    print("Phù hợp với phân bố tham chiếu:", baseline_like)

    print("\n=== ANOMALY SCORE ===")
    print(
        pd.Series(anomaly_scores).describe().round(5)
    )

    print("\nMô hình:", MODEL_FILE)
    print("Kết quả:", RESULT_FILE)

    print("\nHOÀN TẤT THỬ NGHIỆM BAN ĐẦU.")


if __name__ == "__main__":
    main()
