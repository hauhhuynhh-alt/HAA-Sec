# HAA-Sec Experimental Methodology

## 1. Overview

This document describes the experimental methodology used to evaluate the HAA-Sec network anomaly detection prototype.

The experiments investigate the behavior of Isolation Forest under different network-flow feature representations and evaluation protocols.

The methodology focuses on:

- Controlled HTTP traffic generation.
- Suricata-based network telemetry collection.
- Experiment-to-flow correlation.
- Network-flow feature engineering.
- Unsupervised anomaly detection.
- Cross-session evaluation.
- Repeat-index holdout evaluation.
- Prediction consensus analysis.
- Feature deviation analysis.
- Local feature perturbation analysis.

The experiments are designed to investigate model behavior under controlled conditions. They are not intended to establish production intrusion detection performance.

## 2. Research Questions

The current experimental work investigates the following questions:

**RQ1. Feature representation**

How does the choice of network-flow feature representation affect Isolation Forest anomaly candidate identification?

**RQ2. Cross-session behavior**

How does the anomaly detection behavior change when training and evaluation are performed on different controlled experimental sessions?

**RQ3. Repeat stability**

How consistent are anomaly candidate predictions when different repetitions of the same activity groups are held out?

**RQ4. Feature agreement**

To what extent do different feature representations agree on anomaly candidate predictions?

**RQ5. Feature sensitivity**

How does replacing individual features with training-reference medians affect the local anomaly score of an observation?

These questions concern model behavior, consistency, and sensitivity. They do not assume that an anomaly candidate is a confirmed attack.

## 3. Experimental Environment

The current experimental environment consists of:

| Component | Configuration |
|---|---|
| Operating system | Kali Linux |
| Virtualization | Oracle VirtualBox |
| Python | 3.14.10 |
| Network IDS | Suricata 8.0.8 |
| Machine learning framework | Scikit-learn |
| Data processing | Pandas and NumPy |
| Network interface | `eth0` |
| Capture method | AF_PACKET |
| Event format | Suricata EVE JSON |

The experiments use controlled HTTP requests to HTTPBin endpoints.

Suricata records network telemetry, which is subsequently processed and correlated with experiment manifests.

## 4. Controlled Experimental Dataset

### 4.1 Session 03

Session 03 contains 10 successful controlled HTTP experiments.

| Activity | Number of samples | Description |
|---|---:|---|
| HEAD | 3 | Three HEAD requests |
| GET | 4 | One request for each tested response size |
| POST | 3 | Three POST payload sizes |
| **Total** | **10** | |

The tested GET response sizes are:

- 1,024 bytes.
- 8,192 bytes.
- 16,384 bytes.
- 65,536 bytes.

The tested POST payload sizes are:

- 1,024 bytes.
- 8,192 bytes.
- 32,768 bytes.

Session 03 provides an initial controlled dataset. However, it has limited repetitions within individual activity groups.

### 4.2 Session 04

Session 04 contains 40 successful controlled HTTP experiments.

Eight activity groups are tested, with five repetitions per group.

| Activity | Payload or response size | Repetitions |
|---|---:|---:|
| HEAD | N/A | 5 |
| GET | 1,024 bytes | 5 |
| GET | 8,192 bytes | 5 |
| GET | 16,384 bytes | 5 |
| GET | 65,536 bytes | 5 |
| POST | 1,024 bytes | 5 |
| POST | 8,192 bytes | 5 |
| POST | 32,768 bytes | 5 |
| **Total** | | **40** |

The Session 04 experiment driver uses:

- Randomized execution order.
- Random seed: 42.
- Two-second delay between requests.
- Five repetitions for each activity group.

All 40 requests completed with HTTP status 200 in the recorded experiment.

The experiment manifest records the request method, URL, expected payload, execution timestamps, response status, and repetition index.

### 4.3 Ground-Truth Considerations

The datasets describe controlled HTTP activity.

The successful completion of an HTTP request does not establish that the request is malicious or benign in a broader security context.

The current datasets do not contain independently verified normal/attack labels suitable for supervised classification evaluation.

Therefore:

- No attack labels are inferred from anomaly predictions.
- No accuracy, precision, recall, or F1-score is reported.
- Isolation Forest outputs are treated as anomaly candidates.
- Controlled experimental activity is distinguished from confirmed security incidents.

## 5. Feature Engineering

Three numerical feature representations are evaluated.

### 5.1 Variant A: Directional Traffic Volume

Variant A contains four features:

1. `packets_to_server`
2. `packets_to_client`
3. `bytes_to_server`
4. `bytes_to_client`

This representation focuses on packet and byte volume in both traffic directions.

### 5.2 Variant B: Duration and Packet Characteristics

Variant B contains three features:

1. `duration_seconds_exact`
2. `total_packets`
3. `mean_packet_size`

The derived features are:

$$
P_{\text{total}} =
P_{\text{server}} + P_{\text{client}}
$$

$$
B_{\text{total}} =
B_{\text{server}} + B_{\text{client}}
$$

$$
MPS = \frac{B_{\text{total}}}{P_{\text{total}}}
$$

This representation focuses on connection duration, total packet volume, and average packet size.

### 5.3 Variant C: Directional Balance

Variant C contains four features:

1. `duration_seconds_exact`
2. `total_packets`
3. `packet_direction_balance`
4. `byte_direction_balance`

The directional balance features are calculated as:

$$
PDB =
\frac{P_{\text{server}} - P_{\text{client}}}
{P_{\text{total}}}
$$

$$
BDB =
\frac{B_{\text{server}} - B_{\text{client}}}
{B_{\text{total}}}
$$

Positive and negative values represent differences in traffic direction.

### 5.4 Feature Separation

The numerical feature matrices contain network-traffic features only.

The following fields remain separate metadata:

- Experiment identifier.
- FLOW identifier.
- HTTP method.
- URL.
- Expected payload size.
- Sequence index.
- Repeat index.
- Timestamps.
- Correlation status.

These fields support data traceability, validation, and grouping. They are not used as Isolation Forest input features.

## 6. Data Preprocessing and Model

### 6.1 Model

The experimental detector uses the Isolation Forest algorithm from Scikit-learn.

Isolation Forest is an unsupervised anomaly detection method that identifies observations that are relatively easy to isolate from the learned reference distribution.

The model is trained using numerical network-flow features.

### 6.2 Feature Preprocessing

The experimental pipelines apply logarithmic preprocessing to non-negative features.

For a non-negative feature \(x\), the transformation is:

$$
x' = \log(1+x)
$$

The transformations used in the current experiments are:

| Variant | Log-transformed features | Features retained on original scale |
|---|---|---|
| A | All four traffic volume features | None |
| B | Duration, total packets, mean packet size | None |
| C | Duration and total packets | Packet and byte directional balance |

The signed directional balance features in Variant C are retained on their original scale.

Preprocessing and model fitting are performed using the training data of the corresponding evaluation fold.

### 6.3 Prediction Interpretation

Isolation Forest predictions are interpreted as:

- Anomaly candidate: model prediction of `-1`.
- Reference-distribution-like: model prediction of `1`.

These are model-generated categories, not verified ground-truth labels.

The model's numerical anomaly scores are retained for additional analysis.

Feature variants are analyzed separately. Their anomaly score magnitudes should not be treated as directly interchangeable without considering their different feature spaces and preprocessing pipelines.

## 7. Cross-Session Evaluation

### 7.1 Objective

Cross-session evaluation investigates whether the model's behavior changes when the training and evaluation data originate from different controlled sessions.

Two directions are evaluated.

### 7.2 Direction 1: Session 03 to Session 04

- Training dataset: Session 03.
- Training samples: 10.
- Evaluation dataset: Session 04.
- Evaluation samples: 40.

The model is fitted using Session 03 and evaluated on Session 04.

### 7.3 Direction 2: Session 04 to Session 03

- Training dataset: Session 04.
- Training samples: 40.
- Evaluation dataset: Session 03.
- Evaluation samples: 10.

The model is fitted using Session 04 and evaluated on Session 03.

### 7.4 Interpretation

The two directions have unequal training and evaluation sample sizes.

Consequently, an observed difference between the directions cannot be attributed solely to distribution shift.

Potential explanations include:

- Different training sample sizes.
- Different activity representation.
- Different session characteristics.
- Feature-space differences.
- The limited number of Session 03 observations.

Cross-session candidate rates should therefore be interpreted descriptively rather than as a definitive measure of generalization performance.

## 8. Session 04 Repeat-Index Holdout

### 8.1 Objective

Repeat-index holdout evaluates prediction behavior on held-out repetitions of activity groups already represented in the training data.

Session 04 contains five repetitions of each of eight activity groups.

For each fold, one repetition from every activity group is held out.

### 8.2 Fold Construction

Five folds are constructed:

| Fold | Held-out repeat index | Training samples | Test samples |
|---|---:|---:|---:|
| 1 | 1 | 32 | 8 |
| 2 | 2 | 32 | 8 |
| 3 | 3 | 32 | 8 |
| 4 | 4 | 32 | 8 |
| 5 | 5 | 32 | 8 |

In each fold:

- Four repetitions from each activity group remain in the training set.
- One repetition from each activity group forms the test set.
- All eight activity groups are represented in the test set.

Every Session 04 observation is evaluated exactly once per feature variant.

### 8.3 Evaluation Scope

This protocol investigates the consistency of predictions across held-out repetitions of known activity groups.

It does not measure performance on entirely unseen HTTP activity classes.

The use of repeat-index holdout should not be described as leave-one-activity-out evaluation.

## 9. Prediction Consensus Analysis

### 9.1 Objective

Consensus analysis compares the predictions from feature variants A, B, and C for the same Session 04 observations.

There are 40 observations and three feature-variant predictions per observation, giving 120 prediction records.

### 9.2 Consensus Categories

Each observation is categorized as:

**Consistent outlier candidate**

All three feature variants predict the observation as an anomaly candidate.

**Variant-sensitive**

One or two feature variants predict the observation as an anomaly candidate.

**Consistent reference-distribution-like**

All three feature variants predict the observation as reference-distribution-like.

### 9.3 Interpretation

Consensus measures agreement among different feature representations.

The three variants use the same underlying experimental observations. They are not independent datasets or independent ground-truth assessments.

Agreement across variants therefore indicates representation-level consistency, not confirmation of an intrusion.

## 10. Feature Deviation Analysis

### 10.1 Objective

Feature deviation analysis examines how individual numerical features differ from their corresponding training-reference distributions.

The analysis is performed across:

- Feature variants.
- Activity groups.
- Prediction categories.
- Individual network-flow features.

### 10.2 Descriptive Measures

The analysis uses:

- Median raw feature value.
- Median signed reference deviation.
- Median absolute deviation.
- Maximum absolute deviation.
- Outside-fence count.
- Outside-fence rate.

Interquartile range-based fences are used as descriptive reference criteria.

These statistics provide a univariate view of feature deviations.

They do not establish causal feature importance or explain all multivariate model decisions.

## 11. Local Feature Perturbation Analysis

### 11.1 Objective

Local feature perturbation investigates the sensitivity of an individual observation's anomaly score to replacing one feature with its training-reference median.

The experiment is performed separately for variants A, B, and C.

### 11.2 Perturbation Procedure

For each evaluation observation:

1. Reconstruct the corresponding trained fold model.
2. Recompute the original anomaly score.
3. Verify the score against the saved experimental result.
4. Select one feature.
5. Replace that feature with its training-fold median.
6. Recompute the anomaly score.
7. Record the score difference.
8. Repeat for the remaining features.

For an observation \(x\) and feature \(j\), the modified observation is:

$$
x'_k =
\begin{cases}
\operatorname{median}(X_{train,j}), & k=j \\
x_k, & k \ne j
\end{cases}
$$

The score change is:

$$
\Delta S_j =
S(x) - S(x'_j)
$$

Where:

- \(S(x)\) is the original anomaly score.
- \(S(x'_j)\) is the anomaly score after feature replacement.
- The reference median is calculated using the corresponding training fold.

### 11.3 Interpretation

**Positive score change**

Replacing the feature with its training-reference median reduces the anomaly score.

**Negative score change**

Replacing the feature with its training-reference median increases the anomaly score.

**Zero score change**

The replacement does not change the anomaly score within the observed numerical precision.

### 11.4 Limitations

Local perturbation is a sensitivity analysis technique.

It is not:

- SHAP feature attribution.
- Causal inference.
- A global ranking of feature importance.
- Proof that an individual feature causes an anomaly.
- A guarantee that a modified feature combination represents realistic network traffic.

Replacing one feature independently may create combinations that were not observed in the actual network traffic.

## 12. Evaluation Integrity

The experimental pipeline incorporates checks intended to ensure that evaluation results correspond to the intended observations and models.

Important checks include:

- Expected sample counts.
- Unique experiment identifiers.
- Unique FLOW identifiers.
- Valid network feature values.
- Correct fold sizes.
- Consistency between manifests and feature matrices.
- Agreement between recomputed and previously stored anomaly scores.

For the Session 04 local perturbation analysis, the recomputed original scores matched all 120 saved prediction scores within the configured numerical tolerance.

Reproducibility checks are distinct from evidence of real-world detection effectiveness.

## 13. Published Experimental Results

Aggregated summaries are available in the public repository.

| Report | Location |
|---|---|
| Cross-session summary | `reports/cross_session/cross_session_summary.csv` |
| Repeat holdout summary | `reports/session04/session04_repeat_holdout_summary.csv` |
| Feature deviation summary | `reports/session04/session04_repeat_feature_deviation_summary.csv` |
| Feature perturbation summary | `reports/session04/session04_feature_perturbation_summary.csv` |

The detailed raw experiment manifests, flow-level records, and complete processed datasets remain local.

## 14. Reproducibility

The project uses separate modules for experiment generation, correlation, feature engineering, model evaluation, and post-hoc analysis.

The major experiment commands are:

### Session 03

```bash id="it71gi"
.venv/bin/python -m src.correlate_session03
.venv/bin/python -m src.build_session03_feature_variants
.venv/bin/python -m src.run_session03_experiments
```

### Session 04

```bash id="7fvhbk"
.venv/bin/python -m src.run_session04_experiments
.venv/bin/python -m src.correlate_session04
.venv/bin/python -m src.build_session04_feature_variants
```

### Repeat-Index Holdout

```bash id="ouu2fj"
.venv/bin/python -m src.run_session04_repeat_holdout
```

### Cross-Session Evaluation

```bash id="x68b1h"
.venv/bin/python -m src.run_cross_session_experiments
```

### Post-Hoc Analysis

```bash id="n5jlb4"
.venv/bin/python -m src.audit_session04_repeat_consensus
.venv/bin/python -m src.explain_session04_anomalies
.venv/bin/python -m src.perturb_session04_anomaly_features
```

These commands depend on the relevant local EVE captures, experiment manifests, processed correlation files, and feature matrices.

The exact model configuration and preprocessing implementation should be taken from the corresponding source modules when reproducing an experiment.

## 15. Methodological Limitations

The current experiments have several limitations:

1. The controlled HTTP datasets are not labeled attack datasets.
2. Session 03 contains only 10 observations.
3. Session 04 covers eight known activity groups with five repetitions each.
4. Cross-session directions use unequal training and evaluation sample sizes.
5. Repeat-index holdout evaluates repetitions of known activity groups.
6. Anomaly candidate rates depend on feature representation and training data.
7. Consensus agreement is not independent attack confirmation.
8. Feature deviation analysis is descriptive rather than causal.
9. Local feature perturbation may produce unrealistic feature combinations.
10. The experiments do not establish production intrusion detection performance.

These limitations should be considered when interpreting the reported results.

## 16. Conclusion

The HAA-Sec experimental methodology provides a structured process for studying unsupervised network anomaly detection under controlled conditions.

By combining multiple feature representations, cross-session evaluation, repeat-index holdout, consensus analysis, feature deviation analysis, and local feature perturbation, the project investigates several aspects of model behavior beyond a single anomaly candidate rate.

The resulting evidence supports a more transparent assessment of model sensitivity and experimental stability.

It does not establish that anomaly candidates are confirmed malicious activity or that the system has achieved a validated real-world intrusion detection rate.

---

**Project:** HAA-Sec — Hybrid AI-Assisted Security

**Repository:** https://github.com/hauhhuynhh-alt/HAA-Sec
