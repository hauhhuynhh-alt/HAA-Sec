
import pandas as pd
from pathlib import Path


BASE = Path("data/processed/cross_session")

INPUT = BASE / "session04_repeat_holdout_all_variants.csv"

OUTPUT = BASE / "session04_repeat_holdout_consensus.csv"

REPORT = BASE / "session04_repeat_holdout_consensus_report.txt"


def main():
    df = pd.read_csv(
        INPUT,
        dtype={
            "experiment_id": "string",
            "flow_id": "string",
        },
    )

    report = []

    def add(message=""):
        report.append(str(message))
        print(message)

    add("=" * 70)
    add("HAA-SEC - SESSION 04 REPEAT HOLDOUT CONSENSUS")
    add("=" * 70)

    required = [
        "experiment_id",
        "flow_id",
        "activity",
        "http_method",
        "repeat_index",
        "variant",
        "prediction",
        "anomaly_score",
        "fold",
    ]

    missing = [
        col for col in required
        if col not in df.columns
    ]

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    if len(df) != 120:
        raise ValueError(f"Expected 120 rows, got {len(df)}")

    if df.duplicated(["experiment_id", "variant"]).any():
        raise ValueError("Duplicate experiment/variant pair.")

    expected_variants = {"A", "B", "C"}

    variant_counts = df.groupby(
        "experiment_id"
    )["variant"].agg(lambda x: set(x))

    if not variant_counts.map(
        lambda x: x == expected_variants
    ).all():
        raise ValueError("Experiment không có đủ A, B, C.")

    # Metadata phải nhất quán giữa ba biến thể.
    metadata = [
        "flow_id",
        "activity",
        "http_method",
        "repeat_index",
        "fold",
    ]

    for col in metadata:
        if (
            df.groupby("experiment_id")[col].nunique().max()
            != 1
        ):
            raise ValueError(
                f"Metadata {col} không nhất quán."
            )

    wide = df.pivot(
        index="experiment_id",
        columns="variant",
        values="prediction",
    ).reset_index()

    wide.columns.name = None

    meta = (
        df.sort_values("variant")
        .drop_duplicates("experiment_id")
        [["experiment_id"] + metadata]
    )

    wide = wide.merge(
        meta,
        on="experiment_id",
        validate="one_to_one",
    )

    variants = ["A", "B", "C"]

    wide["outlier_vote_count"] = (
        wide[variants]
        .eq("outlier_candidate")
        .sum(axis=1)
    )

    wide["consensus"] = wide[
        "outlier_vote_count"
    ].map({
        3: "consistent_outlier_candidate",
        2: "variant_sensitive",
        1: "variant_sensitive",
        0: "consistent_reference_distribution_like",
    })

    wide = wide.sort_values(
        ["activity", "repeat_index"]
    ).reset_index(drop=True)

    wide.to_csv(
        OUTPUT,
        index=False,
    )

    add(f"Experiments: {len(wide)}")
    add("Predictions per experiment: 3")

    add("\n=== CONSENSUS DISTRIBUTION ===")

    add(
        wide["consensus"]
        .value_counts()
        .to_string()
    )

    add("\n=== VOTE DISTRIBUTION ===")

    add(
        wide["outlier_vote_count"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    add("\n=== CONSENSUS BY ACTIVITY ===")

    summary = wide.groupby("activity").agg(
        samples=("experiment_id", "count"),
        all_three_outlier=(
            "outlier_vote_count",
            lambda x: (x == 3).sum(),
        ),
        variant_sensitive=(
            "consensus",
            lambda x: (x == "variant_sensitive").sum(),
        ),
        all_three_reference_like=(
            "outlier_vote_count",
            lambda x: (x == 0).sum(),
        ),
    )

    add(summary.to_string())

    add("\n=== INDIVIDUAL EXPERIMENTS ===")

    add(
        wide[
            [
                "experiment_id",
                "activity",
                "repeat_index",
                "A",
                "B",
                "C",
                "outlier_vote_count",
                "consensus",
            ]
        ].to_string(index=False)
    )

    passed = (
        len(wide) == 40
        and wide["experiment_id"].nunique() == 40
        and wide["flow_id"].nunique() == 40
        and wide["outlier_vote_count"].between(0, 3).all()
    )

    add("\n=== FINAL CHECK ===")
    add("Overall integrity: " + ("PASS" if passed else "FAIL"))

    add("\nLimitations:")
    add("Consensus compares three feature representations.")
    add("Consensus does not establish attack ground truth.")
    add("Anomaly candidates are not confirmed attacks.")
    add("Each sample is evaluated out-of-fold.")

    REPORT.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8",
    )

    add(f"\nOutput: {OUTPUT}")
    add(f"Report: {REPORT}")
    add("Hoàn tất.")


if __name__ == "__main__":
    main()
