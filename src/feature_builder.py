
"""
HAA-Sec - Xây dựng hai bộ đặc trưng ứng viên cho nghiên cứu.

1. Bộ đa giao thức: TCP, UDP, IPv6-ICMP.
2. Bộ TCP: bổ sung cờ TCP và cổng mạng.

Không tự điền giá trị thiếu.
Không gán nhãn tấn công/bình thường.
Không sử dụng flow_alerted làm nhãn.
"""

from pathlib import Path

import pandas as pd


INPUT_FILE = Path("data/processed/flow_features.csv")
OUTPUT_DIR = Path("data/processed")

COMMON_COLUMNS = [
    "timestamp",
    "protocol",
    "app_protocol",
    "ip_version",
    "duration_seconds",
    "packets_to_server",
    "packets_to_client",
    "bytes_to_server",
    "bytes_to_client",
    "total_packets",
    "total_bytes",
    "packets_per_second",
    "bytes_per_second",
    "transactions",
]

TCP_EXTRA_COLUMNS = [
    "source_port",
    "destination_port",
    "tcp_syn",
    "tcp_ack",
    "tcp_fin",
    "tcp_rst",
    "tcp_psh",
]


def main():
    if not INPUT_FILE.is_file():
        raise FileNotFoundError(
            f"Không tìm thấy dữ liệu đầu vào: {INPUT_FILE}"
        )

    df = pd.read_csv(INPUT_FILE)

    required = set(COMMON_COLUMNS + TCP_EXTRA_COLUMNS)
    missing_columns = required - set(df.columns)

    if missing_columns:
        raise ValueError(
            f"CSV thiếu các cột bắt buộc: {sorted(missing_columns)}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Bộ dữ liệu đa giao thức.
    all_columns = COMMON_COLUMNS

    all_protocols = df[all_columns].copy()

    all_output = OUTPUT_DIR / "flow_candidates_all.csv"
    all_protocols.to_csv(all_output, index=False)

    # Bộ dữ liệu riêng cho TCP.
    tcp_columns = COMMON_COLUMNS + TCP_EXTRA_COLUMNS

    tcp_only = df.loc[
        df["protocol"].eq("TCP"),
        tcp_columns
    ].copy()

    tcp_output = OUTPUT_DIR / "flow_candidates_tcp.csv"
    tcp_only.to_csv(tcp_output, index=False)

    print("=" * 60)
    print("HAA-SEC - FEATURE DATASET BUILDER")
    print("=" * 60)

    print("\n[1] BỘ DỮ LIỆU ĐA GIAO THỨC")
    print("Số bản ghi:", len(all_protocols))
    print("Số thuộc tính:", len(all_protocols.columns))
    print("Tệp:", all_output)

    print("\n[2] BỘ DỮ LIỆU TCP")
    print("Số bản ghi:", len(tcp_only))
    print("Số thuộc tính:", len(tcp_only.columns))
    print("Tệp:", tcp_output)

    print("\n[3] KIỂM TRA GIÁ TRỊ THIẾU")

    for name, dataset in [
        ("Đa giao thức", all_protocols),
        ("TCP", tcp_only),
    ]:
        print(f"\n{name}:")

        missing = dataset.isna().sum()
        missing = missing[missing > 0]

        if missing.empty:
            print("Không có giá trị thiếu.")
        else:
            for column, count in missing.items():
                ratio = count / len(dataset) * 100
                print(
                    f"{column}: {count} "
                    f"({ratio:.2f}%)"
                )

    print("\n[4] NGUYÊN TẮC XỬ LÝ")
    print("- Không tự điền giá trị thiếu.")
    print("- Không tạo nhãn giả.")
    print("- Không sử dụng IP làm đặc trưng.")
    print("- Timestamp chỉ dùng để đối chiếu.")

    print("\nHOÀN TẤT XÂY DỰNG BỘ ĐẶC TRƯNG.")


if __name__ == "__main__":
    main()
