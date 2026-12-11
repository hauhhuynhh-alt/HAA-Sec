import pandas as pd
from pathlib import Path


SOURCE = Path("data/processed/tls_controlled_baseline.csv")

OUTPUT = Path(
    "data/processed/tls_controlled_baseline_precise.csv"
)


def main():
    if not SOURCE.exists():
        raise FileNotFoundError(SOURCE)

    df = pd.read_csv(SOURCE)

    required = [
        "flow_start",
        "flow_end",
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    missing_columns = [
        column for column in required
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Thiếu cột bắt buộc: {missing_columns}"
        )

    # Parse timestamp theo UTC.
    start = pd.to_datetime(
        df["flow_start"],
        utc=True,
        errors="coerce"
    )

    end = pd.to_datetime(
        df["flow_end"],
        utc=True,
        errors="coerce"
    )

    duration = (end - start).dt.total_seconds()

    # Kiểm tra timestamp.
    invalid_time = start.isna() | end.isna()
    negative_duration = duration < 0

    print("=" * 65)
    print("HAA-SEC - PRECISE FEATURE ENRICHMENT")
    print("=" * 65)

    print("Tổng số mẫu:", len(df))
    print("Timestamp không hợp lệ:", int(invalid_time.sum()))
    print("Thời lượng âm:", int(negative_duration.sum()))

    if invalid_time.any() or negative_duration.any():
        raise ValueError(
            "Dữ liệu thời gian không hợp lệ. "
            "Không tạo dataset mới."
        )

    # Giữ nguyên duration_seconds ban đầu.
    # Thêm trường thời lượng chính xác.
    df["duration_seconds_exact"] = duration.round(6)

    # Chuẩn hóa kiểu số.
    numeric_columns = [
        "packets_to_server",
        "packets_to_client",
        "bytes_to_server",
        "bytes_to_client",
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    # Tính lại tổng gói và byte.
    df["total_packets_exact"] = (
        df["packets_to_server"]
        + df["packets_to_client"]
    )

    df["total_bytes_exact"] = (
        df["bytes_to_server"]
        + df["bytes_to_client"]
    )

    # Chỉ tính tốc độ khi duration > 0.
    valid_duration = duration > 0

    df["packets_per_second_exact"] = (
        df["total_packets_exact"] / duration
    ).where(valid_duration).round(6)

    df["bytes_per_second_exact"] = (
        df["total_bytes_exact"] / duration
    ).where(valid_duration).round(6)

    # Kiểm tra kết quả.
    print("\n=== PRECISE DURATION ===")

    print(
        df["duration_seconds_exact"]
        .describe()
        .to_string()
    )

    print("\n=== RATE FEATURES ===")

    print(
        "Packets/s hợp lệ:",
        int(df["packets_per_second_exact"].notna().sum()),
        "/", len(df)
    )

    print(
        "Bytes/s hợp lệ:",
        int(df["bytes_per_second_exact"].notna().sum()),
        "/", len(df)
    )

    print("\n=== DATA CONSISTENCY ===")

    packet_ok = (
        df["total_packets_exact"]
        == df["packets_to_server"] + df["packets_to_client"]
    )

    byte_ok = (
        df["total_bytes_exact"]
        == df["bytes_to_server"] + df["bytes_to_client"]
    )

    print("Packet totals:", int(packet_ok.sum()), "/", len(df))
    print("Byte totals:", int(byte_ok.sum()), "/", len(df))

    # Xuất dataset mới.
    df.to_csv(OUTPUT, index=False)

    print("\nDataset mới:", OUTPUT)
    print("Kích thước:", OUTPUT.stat().st_size, "bytes")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
