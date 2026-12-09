
"""
HAA-Sec - Kiểm toán tính toàn vẹn của các bộ dữ liệu ứng viên.
"""

from pathlib import Path

import pandas as pd


DATASETS = {
    "Đa giao thức": Path("data/processed/flow_candidates_all.csv"),
    "TCP": Path("data/processed/flow_candidates_tcp.csv"),
}

FORBIDDEN_COLUMNS = {
    "src_ip",
    "dest_ip",
    "source_ip",
    "destination_ip",
    "label",
    "attack_label",
    "flow_alerted",
}

def audit_dataset(name, path):
    print("\n" + "=" * 60)
    print(f"KIỂM TOÁN: {name}")
    print("=" * 60)

    if not path.is_file():
        print(f"[FAIL] Không tìm thấy: {path}")
        return False

    df = pd.read_csv(path)

    print("Số bản ghi:", len(df))
    print("Số thuộc tính:", len(df.columns))
    print("Số bản ghi trùng:", df.duplicated().sum())

    print("\nDanh sách thuộc tính:")
    for column in df.columns:
        print("-", column)

    # Kiểm tra các trường không được phép xuất hiện.
    forbidden = FORBIDDEN_COLUMNS.intersection(df.columns)

    print("\nKiểm tra dữ liệu nhạy cảm và rò rỉ nhãn:")
    if forbidden:
        print("[FAIL] Phát hiện trường không phù hợp:", forbidden)
    else:
        print("[PASS] Không có IP hoặc nhãn giả trong các cột.")

    # Kiểm tra timestamp.
    print("\nTimestamp:")
    print(
        "[PASS] Có timestamp để đối chiếu."
        if "timestamp" in df.columns
        else "[FAIL] Thiếu timestamp."
    )
    print("Lưu ý: Không sử dụng timestamp trực tiếp làm đặc trưng ML.")

    # Kiểm tra giao thức.
    print("\nPhân bố giao thức:")
    if "protocol" in df.columns:
        print(df["protocol"].value_counts(dropna=False).to_string())

    if name == "TCP":
        tcp_only = (
            df["protocol"].eq("TCP").all()
            if len(df) > 0
            else False
        )
        print("\nKiểm tra chỉ chứa TCP:")
        print("[PASS]" if tcp_only else "[FAIL]")
    else:
        tcp_only = True

    # Kiểm tra giá trị thiếu.
    print("\nGiá trị thiếu:")
    missing = df.isna().sum()
    missing = missing[missing > 0]

    if missing.empty:
        print("Không có giá trị thiếu.")
    else:
        print(missing.to_string())

    # Kiểm tra dữ liệu số vô hạn.
    numeric = df.select_dtypes(include="number")
    infinite_count = (
        numeric.isin([float("inf"), float("-inf")])
        .sum()
        .sum()
    )

    print("\nGiá trị vô hạn:", infinite_count)

    valid = (
        len(df) > 0
        and not forbidden
        and "timestamp" in df.columns
        and tcp_only
        and infinite_count == 0
    )

    print("\nKẾT QUẢ:", "PASS" if valid else "FAIL")
    return valid


def main():
    results = []

    for name, path in DATASETS.items():
        results.append(audit_dataset(name, path))

    print("\n" + "=" * 60)
    print("TỔNG KẾT KIỂM TOÁN HAA-SEC")
    print("=" * 60)

    print(f"Số bộ dữ liệu đạt: {sum(results)}/{len(results)}")

    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
