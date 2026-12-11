# HAA-Sec Research Results and Experimental Findings

## 1. Overview

This document summarizes the experimental findings obtained during the development and evaluation of the HAA-Sec cybersecurity research prototype.

The experiments investigate the behavior of Isolation Forest under multiple network-flow feature representations and evaluation protocols.

The reported analyses include:

- Initial controlled-data evaluation using a 33-sample dataset.
- Cross-session evaluation between Session 03 and Session 04.
- Session 04 repeat-index holdout.
- Prediction consensus across feature variants.
- Feature deviation analysis.
- Local feature perturbation analysis.

The primary objective is to understand model behavior, prediction consistency, and feature sensitivity under controlled experimental conditions.

> **Important:** The reported anomaly candidates are model-generated observations. They are not confirmed attacks or independently verified intrusions.

## 2. Experimental Dataset Overview

### 2.1 Session 03

Session 03 contains 10 successful controlled HTTP experiments:

| Activity | Samples |
|---|---:|
| HEAD | 3 |
| GET | 4 |
| POST | 3 |
| **Total** | **10** |

GET requests use response sizes of 1 KB, 8 KB, 16 KB, and 64 KB.

POST requests use payload sizes of 1 KB, 8 KB, and 32 KB.

Session 03 provides an initial controlled dataset but has limited repetitions within each activity group.

### 2.2 Session 04

Session 04 contains 40 successful HTTP experiments.

Eight activity groups are evaluated with five repetitions each.

| Activity | Samples |
|---|---:|
| HEAD | 5 |
| GET1K | 5 |
| GET8K | 5 |
| GET16K | 5 |
| GET64K | 5 |
| POST1K | 5 |
| POST8K | 5 |
| POST32K | 5 |
| **Total** | **40** |

All 40 requests completed successfully with HTTP status 200.

The Session 04 correlation and feature matrix audits verified:

- 40 controlled experiments.
- 40 unique experiment identifiers.
- 40 unique FLOW identifiers.
- Unique experiment-to-flow matching.
- Valid network-flow durations.
- Temporal overlap between FLOW intervals and HTTP experiment intervals.
- Valid numerical network features.

The feature matrix audit passed all 24 validation checks.

### 2.3 Feature Representations

Three feature variants are evaluated:

| Variant | Feature count | Main characteristics |
|---|---:|---|
| A | 4 | Directional packets and bytes |
| B | 3 | Duration, total packets, mean packet size |
| C | 4 | Duration, total packets, directional balance |

The variants are trained and evaluated separately.

Experiment identifiers, FLOW identifiers, HTTP methods, payload sizes, and other metadata are excluded from the numerical model input features.

## 3. Initial Controlled-Data Evaluation

### 3.1 Dataset

An initial experiment combines 33 observations from earlier controlled-data collection sessions and Session 03.

The evaluation uses:

- 23 earlier controlled TLS candidates as the reference training set.
- 10 Session 03 controlled HTTP observations as the evaluation set.

The earlier 23 observations are retained as controlled TLS candidates rather than assumed to be independently verified benign or malicious traffic.

### 3.2 Results

| Variant | Anomaly candidates | Evaluation samples | Candidate rate |
|---|---:|---:|---:|
| A | 7 | 10 | 70% |
| B | 8 | 10 | 80% |
| C | 9 | 10 | 90% |

### 3.3 Interpretation

The initial experiment shows that different feature representations produce different anomaly candidate rates on the Session 03 observations.

Variant C identifies the largest number of candidates in this particular experiment, followed by B and A.

However, the dataset is small and the reference set contains controlled TLS candidates with different evidence levels.

These results should be treated as exploratory observations, not as a comparative measurement of detection accuracy.

## 4. Cross-Session Evaluation

### 4.1 Objective

Cross-session evaluation investigates how model predictions change when the training and evaluation datasets originate from different controlled experimental sessions.

Two evaluation directions are considered:

1. Training on Session 03 and evaluating on Session 04.
2. Training on Session 04 and evaluating on Session 03.

### 4.2 Results: Session 03 to Session 04

| Variant | Training samples | Evaluation samples | Candidates | Candidate rate |
|---|---:|---:|---:|---:|
| A | 10 | 40 | 15 | 37.5% |
| B | 10 | 40 | 20 | 50.0% |
| C | 10 | 40 | 24 | 60.0% |

Variant C produces the highest candidate rate in this direction.

### 4.3 Results: Session 04 to Session 03

| Variant | Training samples | Evaluation samples | Candidates | Candidate rate |
|---|---:|---:|---:|---:|
| A | 40 | 10 | 10 | 100.0% |
| B | 40 | 10 | 9 | 90.0% |
| C | 40 | 10 | 6 | 60.0% |

Variant A identifies all 10 Session 03 evaluation observations as anomaly candidates in this direction.

### 4.4 Interpretation

The two evaluation directions produce different candidate rates.

This difference may be associated with several factors:

- Training dataset size.
- Activity representation.
- Differences between experimental sessions.
- Feature distribution differences.
- Limited sample size in Session 03.

The training and evaluation sizes are not symmetric:

- Session 03 to Session 04: 10 training and 40 evaluation observations.
- Session 04 to Session 03: 40 training and 10 evaluation observations.

Therefore, the observed asymmetry cannot be attributed solely to distribution shift.

The results provide exploratory evidence that feature representation and training-set composition influence the model's anomaly candidate behavior.

**Published summary:** `reports/cross_session/cross_session_summary.csv`

## 5. Session 04 Repeat-Index Holdout

### 5.1 Evaluation Design

The repeat-index holdout protocol uses five folds.

For each fold:

- 32 observations are used for training.
- 8 observations are used for testing.
- Every activity group contributes one held-out repetition.
- Each of the 40 observations is evaluated exactly once per feature variant.

This evaluates held-out repetitions of known activity groups, not entirely unseen activity classes.

### 5.2 Fold-Level Results

| Variant | Fold 1 | Fold 2 | Fold 3 | Fold 4 | Fold 5 |
|---|---:|---:|---:|---:|---:|
| A | 4/8 | 5/8 | 5/8 | 4/8 | 5/8 |
| B | 8/8 | 7/8 | 8/8 | 7/8 | 4/8 |
| C | 6/8 | 5/8 | 6/8 | 6/8 | 5/8 |

Each entry represents the number of anomaly candidates among the eight held-out observations.

### 5.3 Overall Results

| Variant | Anomaly candidates | Evaluation samples | Candidate rate |
|---|---:|---:|---:|
| A | 23 | 40 | 57.5% |
| B | 34 | 40 | 85.0% |
| C | 28 | 40 | 70.0% |

Variant B produces the highest candidate rate in this evaluation protocol.

Variant A has the lowest overall candidate rate.

### 5.4 Candidate Distribution by Activity

The following table reports the number of anomaly candidates among five repetitions of each activity group.

| Activity | Variant A | Variant B | Variant C |
|---|---:|---:|---:|
| GET16K | 2/5 | 4/5 | 5/5 |
| GET1K | 0/5 | 4/5 | 0/5 |
| GET64K | 5/5 | 5/5 | 5/5 |
| GET8K | 0/5 | 5/5 | 5/5 |
| HEAD | 5/5 | 5/5 | 3/5 |
| POST1K | 1/5 | 3/5 | 0/5 |
| POST32K | 5/5 | 5/5 | 5/5 |
| POST8K | 5/5 | 3/5 | 5/5 |

### 5.5 Interpretation

The candidate rates vary across feature variants and activity groups.

Some observations are consistently identified as candidates across all three variants, while others depend strongly on feature representation.

In particular:

- GET64K and POST32K are consistently identified as anomaly candidates in all three variants.
- GET1K is not identified as an anomaly candidate by A or C in this evaluation.
- GET8K is not identified by A but is identified in all five repetitions by B and C.
- HEAD predictions also vary across feature representations.

The differences indicate that the model's output depends on the numerical representation of network activity.

A higher candidate rate should not automatically be interpreted as better anomaly detection.

**Published summary:** `reports/session04/session04_repeat_holdout_summary.csv`

## 6. Prediction Consensus Across Feature Variants

### 6.1 Objective

Consensus analysis compares predictions from variants A, B, and C for the same 40 Session 04 observations.

This produces:

$$
40 \times 3 = 120
$$

prediction records.

### 6.2 Overall Consensus Results

| Consensus category | Number of observations | Percentage |
|---|---:|---:|
| Consistent outlier candidate (3/3) | 18 | 45% |
| Variant-sensitive (1/3 or 2/3) | 20 | 50% |
| Consistent reference-distribution-like (0/3) | 2 | 5% |
| **Total** | **40** | **100%** |

The 20 variant-sensitive observations consist of:

- 11 observations identified by two of the three variants.
- 9 observations identified by one of the three variants.

### 6.3 Consensus by Activity

| Activity | Consistent outlier (3/3) | Majority candidate (2/3) | Minority candidate (1/3) | Reference-like (0/3) |
|---|---:|---:|---:|---:|
| GET16K | 2 | 2 | 1 | 0 |
| GET1K | 0 | 0 | 4 | 1 |
| GET64K | 5 | 0 | 0 | 0 |
| GET8K | 0 | 5 | 0 | 0 |
| HEAD | 3 | 2 | 0 | 0 |
| POST1K | 0 | 0 | 4 | 1 |
| POST32K | 5 | 0 | 0 | 0 |
| POST8K | 3 | 2 | 0 | 0 |
| **Total** | **18** | **11** | **9** | **2** |

### 6.4 Interpretation

The results indicate that feature representation has a substantial influence on the prediction of some observations.

GET64K and POST32K show complete agreement across all three variants in this evaluation.

GET1K and POST1K are predominantly variant-sensitive.

This suggests that different numerical descriptions of network activity can produce different Isolation Forest decisions.

However, the three variants use the same underlying observations. Their agreement is not independent evidence of malicious activity.

Consensus should therefore be interpreted as representation-level consistency rather than attack confirmation.

## 7. Feature Deviation Analysis

### 7.1 Objective

Feature deviation analysis investigates how individual network-flow features differ from their reference-training distributions.

The analysis is grouped by:

- Feature variant.
- HTTP activity.
- Model prediction category.
- Numerical feature.

The reported statistics include:

- Median raw feature value.
- Median reference deviation.
- Median absolute deviation.
- Maximum absolute deviation.
- Outside-fence count.
- Outside-fence rate.

### 7.2 Summary Results

| Variant | Prediction category | Feature records | Median absolute deviation | Records outside 1.5-IQR fence |
|---|---|---:|---:|---:|
| A | Outlier candidates | 92 | 0.5912 | 7 |
| A | Reference-like | 68 | 0.3039 | 0 |
| B | Outlier candidates | 102 | 0.5370 | 0 |
| B | Reference-like | 18 | 0.2292 | 0 |
| C | Outlier candidates | 112 | 0.5299 | 3 |
| C | Reference-like | 48 | 0.2413 | 0 |

The deviation values are descriptive, univariate measures relative to the corresponding reference distributions.

They are not directly comparable as model scores across different feature variants.

### 7.3 Key Observations

**Variant A**

Some GET64K and POST32K observations show higher directional packet and byte volumes relative to the reference distribution.

POST32K includes notable deviations in `bytes_to_server` and `packets_to_server`.

**Variant B**

GET64K and POST32K observations show variation in connection duration and total packet count.

Some anomaly candidate predictions occur without individual feature records exceeding the 1.5-IQR descriptive fence.

**Variant C**

GET64K shows directional packet-balance deviations.

Other activities demonstrate different combinations of duration, packet count, and directional balance behavior.

### 7.4 Interpretation

The Variant B result is particularly noteworthy.

Although Variant B produces 34 anomaly candidates in repeat-index holdout, its summarized candidate feature records contain no values beyond the 1.5-IQR fence.

This demonstrates that univariate extreme-value checks alone do not explain all model-generated anomaly candidates.

It is consistent with the possibility that Isolation Forest responds to multivariate feature combinations rather than individual extreme values alone.

However, the analysis does not establish causal feature effects or provide a formal attribution of individual model decisions.

**Published summary:** `reports/session04/session04_repeat_feature_deviation_summary.csv`

## 8. Local Feature Perturbation Analysis

### 8.1 Objective

The perturbation experiment examines how replacing one network-flow feature with its corresponding training-fold median affects the anomaly score.

The analysis is performed separately for feature variants A, B, and C.

### 8.2 Experimental Procedure

For each held-out observation:

1. Reconstruct the corresponding five-fold training model.
2. Recompute the original anomaly score.
3. Verify the recomputed score against the previously saved result.
4. Replace one feature with its training-fold median.
5. Recompute the anomaly score.
6. Record the difference.
7. Repeat for each feature.

The score change is defined as:

$$
\Delta S_j = S(x) - S(x'_j)
$$

Where:

- \(S(x)\) is the original anomaly score.
- \(S(x'_j)\) is the score after replacing feature \(j\).
- \(x'_j\) is the modified observation.

A positive score change means that the replacement reduced the anomaly score.

A negative score change means that the replacement increased the anomaly score.

### 8.3 Model Reproducibility

The perturbation procedure reconstructed the models for all three feature variants.

| Validation item | Result |
|---|---:|
| Expected original prediction scores | 120 |
| Recomputed scores matched | 120 |
| Score tolerance | 1e-8 |
| Overall integrity | PASS |

The result confirms numerical reproducibility of the saved prediction scores under the reconstructed experimental configuration.

It does not independently establish model detection effectiveness.

### 8.4 Selected Positive Sensitivity Results

The following examples show features whose replacement by the training-fold median reduced the anomaly score in all five observations of the corresponding activity group.

| Variant | Activity | Feature | Median score change | Positive change rate |
|---|---|---|---:|---:|
| A | POST32K | `bytes_to_server` | +0.03005 | 100% |
| A | POST8K | `bytes_to_server` | +0.02129 | 100% |
| A | GET64K | `bytes_to_client` | +0.01784 | 100% |
| A | GET64K | `packets_to_client` | +0.01756 | 100% |
| B | GET64K | `duration_seconds_exact` | +0.01864 | 100% |
| B | HEAD | `mean_packet_size` | +0.01815 | 100% |
| C | GET64K | `packet_direction_balance` | +0.01965 | 100% |
| C | POST8K | `byte_direction_balance` | +0.01878 | 100% |

### 8.5 Selected Negative Sensitivity Results

Some feature replacements increased the anomaly score.

Examples include:

| Variant | Activity | Feature | Median score change |
|---|---|---|---:|
| A | GET8K | `bytes_to_client` | -0.03173 |
| A | GET8K | `bytes_to_server` | -0.02107 |
| B | GET16K | `mean_packet_size` | -0.04215 |
| C | POST1K | `packet_direction_balance` | -0.02997 |

These observations show that replacing a feature with its reference median does not always move a sample toward a lower anomaly score.

### 8.6 Interpretation

The perturbation findings demonstrate that feature sensitivity depends on the activity group and feature representation.

Some individual feature replacements consistently reduce anomaly scores, while others increase them.

This is compatible with the behavior of a multivariate anomaly detection model in which a feature's effect depends on the remaining feature values.

The analysis is local sensitivity assessment, not:

- SHAP attribution.
- Causal inference.
- Global feature importance.
- Proof that a particular feature causes an anomaly.

Feature replacement may create combinations that do not occur in real network traffic.

**Published summary:** `reports/session04/session04_feature_perturbation_summary.csv`

## 9. Integrated Findings

The experimental results provide several observations.

### 9.1 Feature Representation Influences Model Behavior

Variants A, B, and C produce different anomaly candidate rates in both cross-session and repeat-index holdout experiments.

The model's output is therefore dependent on how network activity is represented numerically.

### 9.2 Training and Evaluation Composition Matter

Cross-session results differ between evaluation directions.

Because the training and evaluation sample sizes are unequal, multiple factors may contribute to this difference.

### 9.3 Some Activities Show Consistent Predictions

GET64K and POST32K are consistently identified as anomaly candidates across all three variants in Session 04 repeat-index holdout.

This indicates representation-level agreement for these controlled activity groups.

It does not establish maliciousness.

### 9.4 Other Activities Are Feature-Sensitive

GET1K and POST1K exhibit substantial differences among feature variants.

This highlights the importance of examining feature design rather than relying solely on one model configuration.

### 9.5 Univariate Deviation Is Not Sufficient

Variant B produces many anomaly candidates without any summarized feature record exceeding the 1.5-IQR fence.

This observation supports further investigation of multivariate anomaly behavior.

It does not provide direct causal evidence.

### 9.6 Perturbation Shows Context-Dependent Sensitivity

Replacing a feature with its training reference median can either reduce or increase the anomaly score.

The result indicates that the contribution of a feature to a model decision depends on the context of the other features.

## 10. Limitations

The current experimental work has important limitations.

1. The controlled HTTP traffic is not attack traffic.
2. Independently verified normal/attack ground-truth labels are not available for these experiments.
3. The Session 03 dataset contains only 10 observations.
4. Session 04 contains 40 observations across eight known activity groups.
5. Cross-session evaluation uses unequal training and evaluation sizes.
6. Repeat-index holdout assesses repetitions of known activities, not unseen activity classes.
7. Candidate rates are not accuracy or attack detection rates.
8. Consensus among feature variants is not independent confirmation.
9. Feature deviation analysis is univariate and descriptive.
10. Perturbation analysis is local and may create feature combinations not observed in actual traffic.
11. The experimental environment is a controlled virtualized environment and does not establish production network performance.
12. LLM-assisted security analysis and automated incident response have not been implemented in the current experimental pipeline.

These limitations must be considered when interpreting the findings.

## 11. Future Research Directions

Further research should investigate:

- Larger controlled datasets.
- Independently verified benign and malicious traffic.
- More diverse network protocols and activity types.
- Evaluation under different environments and network conditions.
- Additional anomaly detection algorithms.
- More comprehensive model explainability methods.
- Temporal and sequential network behavior.
- LLM-assisted security alert explanation.
- Human-in-the-loop alert triage.
- Safe and controlled incident response evaluation.

Future experiments should prioritize independent ground-truth verification and evaluation protocols that distinguish known activities from genuinely unseen behavior.

## 12. Conclusion

The current HAA-Sec experiments demonstrate that Isolation Forest anomaly candidate behavior varies across network-flow feature representations and evaluation protocols.

Cross-session evaluation reveals differences in candidate rates between training and evaluation directions.

Repeat-index holdout highlights both consistent and feature-sensitive activity groups.

Consensus analysis quantifies agreement among feature variants, while feature deviation and local perturbation analyses provide additional perspectives on the characteristics and sensitivity of model predictions.

Together, these analyses provide an experimental foundation for further research into hybrid AI-assisted cybersecurity systems.

However, the current results are evidence of model behavior under controlled conditions, not proof of confirmed intrusion detection effectiveness.

---

## Published Result Files

| Analysis | Repository path |
|---|---|
| Cross-session evaluation | `reports/cross_session/cross_session_summary.csv` |
| Session 04 repeat holdout | `reports/session04/session04_repeat_holdout_summary.csv` |
| Feature deviation | `reports/session04/session04_repeat_feature_deviation_summary.csv` |
| Feature perturbation | `reports/session04/session04_feature_perturbation_summary.csv` |

**Project:** HAA-Sec — Hybrid AI-Assisted Security

**Repository:** https://github.com/hauhhuynhh-alt/HAA-Sec
