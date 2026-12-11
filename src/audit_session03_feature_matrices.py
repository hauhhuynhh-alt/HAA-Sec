import numpy as np
import pandas as pd
from pathlib import Path


BASE = Path("data/processed")

SOURCE = BASE / "session03_experiment_flow_correlation.csv"
MANIFEST = BASE / "session03_controlled_baseline_manifest.csv"

MATRICES = {
    "A": BASE / "session03_feature_matrix_variant_A.csv",
    "B": BASE / "session03_feature_matrix_variant_B.csv",
    "C": BASE / "session03_feature_matrix_variant_C.csv",
}

EXPECTED_COLUMNS = {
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
    source = pd.read_csv(
        SOURCE,
        dtype={
            "flow_id": "string",
            "experiment_id": "string",
        },
    )

    manifest = pd.read_csv(
        MANIFEST,
        dtype={
            "flow_id": "string",
            "experiment_id": "string",
        },
    )

    if len(source) != 10 or len(manifest) != 10:
        raise ValueError("Số dòng nguồn hoặc manifest không bằng 10.")

    report = []

    def add(message=""):
        report.append(str(message))
        print(message)

    add("=" * 65)
    add("HAA-SEC - SESSION 03 FEATURE MATRIX AUDIT")
    add("=" * 65)

    # Kiểm tra thứ tự manifest.
    if not np.array_equal(
        manifest["row_index"].to_numpy(),
        np.arange(len(source)),
    ):
        raise ValueError("row_index không liên tục hoặc sai thứ tự.")

    for column in ["flow_id", "experiment_id"]:
        if not (
            source[column].reset_index(drop=True)
            == manifest[column].reset_index(drop=True)
        ).all():
            raise ValueError(f"Manifest không khớp {column}.")

    if manifest["flow_id"].duplicated().any():
        raise ValueError("Manifest có flow_id trùng.")

    if manifest["experiment_id"].duplicated().any():
        raise ValueError("Manifest có experiment_id trùng.")

    # Tính lại đặc trưng từ dữ liệu nguồn.
    expected = source.copy()

    expected["total_packets"] = (
        expected["packets_to_server"]
        + expected["packets_to_client"]
    )

    expected["total_bytes"] = (
        expected["bytes_to_server"]
        + expected["bytes_to_client"]
    )

    expected["mean_packet_size"] = (
        expected["total_bytes"]
        / expected["total_packets"]
    )

    expected["packet_direction_balance"] = (
        (
            expected["packets_to_server"]
            - expected["packets_to_client"]
        )
        / expected["total_packets"]
    )

    expected["byte_direction_balance"] = (
        (
            expected["bytes_to_server"]
            - expected["bytes_to_client"]
        )
        / expected["total_bytes"]
    )

    add("\n=== MANIFEST ===")
    add(f"Rows: {len(manifest)}")
    add(f"Unique flow IDs: {manifest['flow_id'].nunique()}")
    add(f"Unique experiments: {manifest['experiment_id'].nunique()}")

    all_passed = True

    for name, path in MATRICES.items():
        add(f"\n=== VARIANT {name} ===")

        if not path.exists():
            raise FileNotFoundError(path)

        X = pd.read_csv(path)
        columns = EXPECTED_COLUMNS[name]

        if list(X.columns) != columns:
            raise ValueError(
                f"Variant {name}: danh sách cột không đúng."
            )

        if len(X) != len(manifest):
            raise ValueError(
                f"Variant {name}: số dòng không khớp manifest."
            )

        actual_values = X.to_numpy(dtype=float)
        expected_values = expected[columns].to_numpy(dtype=float)

        if not np.isfinite(actual_values).all():
            raise ValueError(
                f"Variant {name}: có NaN hoặc infinity."
            )

        formula_match = np.allclose(
            actual_values,
            expected_values,
            rtol=1e-10,
            atol=1e-10,
        )

        add(f"Rows: {len(X)}")
        add(f"Features: {len(columns)}")
        add(f"Formula consistency: {'PASS' if formula_match else 'FAIL'}")

        if not formula_match:
            all_passed = False

        duplicate_count = X.duplicated().sum()
        add(f"Duplicate feature rows: {duplicate_count}")

        duplicate_mask = X.duplicated(keep=False)

        if duplicate_mask.any():
            add("Duplicate rows and corresponding metadata:")

            detail = manifest.loc[
                duplicate_mask,
                ["row_index", "experiment_id", "http_method", "flow_id"],
            ]

            add(detail.to_string(index=False))

        # Bảo đảm không có cột metadata trong matrix.
        forbidden = {
            "flow_id",
            "experiment_id",
            "http_method",
            "url",
            "sni",
            "http_status",
            "uploaded_bytes",
            "downloaded_bytes",
        }

        leaked = forbidden.intersection(X.columns)

        if leaked:
            raise ValueError(
                f"Variant {name}: chứa metadata không được phép: {leaked}"
            )

    add("\n=== FINAL RESULT ===")
    add(
        "Overall integrity: "
        + ("PASS" if all_passed else "REVIEW REQUIRED")
    )

    add("No model was trained.")
    add("No normal/attack labels were created.")

    output = BASE / "session03_feature_matrix_audit.txt"

    output.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    add(f"\nReport: {output}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
