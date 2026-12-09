
"""
HAA-Sec - Đánh giá chất lượng dữ liệu FLOW.

Chương trình chỉ đọc CSV, không thay đổi dữ liệu gốc.
"""

from pathlib import Path

import numpy as np
import pandas as pd


DATA_PATH = Path("data/processed/flow_features.csv")


def main():
    if not DATA_PATH.is_file():
        print(f"Không tìm thấy dữ liệu: {DATA_PATH}")
        return 1

    df = pd.read_csv(DATA_PATH)

    print("=" * 60)
    print("HAA-SEC - DATA QUALITY ASSESSMENT")
    print("=" * 60)

    # 1. Kích thước dữ liệu
    print("\n[1] TỔNG QUAN")
    print("Số bản ghi:", len(df))
    print("Số thuộc tính:", len(df.columns))
    print("Số bản ghi trùng:", df.duplicated().sum())

    # 2. Giá trị thiếu
    print("\n[2] GIÁ TRỊ BỊ THIẾU")

    missing = df.isna().sum()
    missing = missing[missing > 0]

    if missing.empty:
        print("Không có giá trị thiếu.")
    else:
        for column, count in missing.items():
            percentage = count / len(df) * 100
            print(
                f"{column}: {count} "
                f"({percentage:.2f}%)"
            )

    # 3. Phân bố giao thức
    print("\n[3] PHÂN BỐ GIAO THỨC")

    for column in ["protocol", "app_protocol",
                   "flow_state", "flow_reason"]:
        if column in df.columns:
            print(f"\n{column}:")
            print(df[column].value_counts(
                dropna=False
            ).head(15).to_string())

    # 4. Thống kê đặc trưng số
    print("\n[4] THỐNG KÊ ĐẶC TRƯNG SỐ")

    numeric_columns = [
        "duration_seconds",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
        "total_packets",
        "total_bytes",
        "packets_per_second",
        "bytes_per_second",
    ]

    available = [
        col for col in numeric_columns
        if col in df.columns
    ]

    if available:
        print(
            df[available].describe().round(3).to_string()
        )

    # 5. Kiểm tra tính nhất quán
    print("\n[5] KIỂM TRA TÍNH NHẤT QUÁN")

    checks = {}

    if {
        "packets_to_server",
        "packets_to_client",
        "total_packets"
    }.issubset(df.columns):
        expected = (
            df["packets_to_server"]
            + df["packets_to_client"]
        )
        checks["Tổng gói tin"] = (
            expected == df["total_packets"]
        ).sum()

    if {
        "bytes_to_server",
        "bytes_to_client",
        "total_bytes"
    }.issubset(df.columns):
        expected = (
            df["bytes_to_server"]
            + df["bytes_to_client"]
        )
        checks["Tổng byte"] = (
            expected == df["total_bytes"]
        ).sum()

    for name, passed in checks.items():
        print(f"{name}: {passed}/{len(df)} bản ghi đúng")

    # 6. Kiểm tra giá trị âm và vô hạn
    print("\n[6] KIỂM TRA GIÁ TRỊ BẤT THƯỜNG")

    for column in available:
        values = pd.to_numeric(
            df[column], errors="coerce"
        )

        negative = (values < 0).sum()
        infinite = np.isinf(values).sum()

        if negative or infinite:
            print(
                f"{column}: âm={negative}, "
                f"vô hạn={infinite}"
            )

    # 7. Trường alert không phải nhãn chuẩn
    print("\n[7] KIỂM TRA TRẠNG THÁI ALERT")

    if "flow_alerted" in df.columns:
        print(
            df["flow_alerted"].value_counts(
                dropna=False
            ).to_string()
        )

    print("\nLưu ý: Dataset hiện chưa có nhãn")
    print("tấn công/bình thường được xác minh.")

    print("\n" + "=" * 60)
    print("HOÀN TẤT ĐÁNH GIÁ CHẤT LƯỢNG DỮ LIỆU")
    print("=" * 60)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
