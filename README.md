# HAA-Sec
### Hybrid AI-Assisted Security — A Hybrid AI-Assisted Cybersecurity Research Prototype

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.14-blue?logo=python" alt="Python 3.14">
  <img src="https://img.shields.io/badge/Suricata-8.0.8-orange" alt="Suricata 8.0.8">
  <img src="https://img.shields.io/badge/ML-Isolation%20Forest-green" alt="Isolation Forest">
  <img src="https://img.shields.io/badge/Status-Research%20Prototype-yellow" alt="Research prototype">
  <a href="https://github.com/hauhhuynhh-alt/HAA-Sec/actions/workflows/python-tests.yml"><img src="https://github.com/hauhhuynhh-alt/HAA-Sec/actions/workflows/python-tests.yml/badge.svg?branch=main" alt="HAA-Sec Python CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License"></a>
</p>

HAA-Sec is a cybersecurity research project investigating a hybrid security architecture that combines network intrusion detection, machine-learning-based anomaly detection, and AI-assisted security analysis.

The current implementation processes Suricata network telemetry, correlates controlled HTTP experiments with network-flow events, engineers numerical network-flow features, and evaluates Isolation Forest through controlled experiments.

> **Research status:** HAA-Sec is an experimental research prototype. Its machine-learning outputs identify **anomaly candidates**; they do not independently confirm malicious activity or successful intrusion detection. LLM-assisted analysis and automated incident response are planned extensions, not completed capabilities.

---

## Table of Contents

- [1. Overview](#1-overview)
- [2. Research Objectives](#2-research-objectives)
- [3. System Architecture](#3-system-architecture)
- [4. Documentation](#4-documentation)
- [5. Repository Structure](#5-repository-structure)
- [6. Technology Stack](#6-technology-stack)
- [7. Experimental Design](#7-experimental-design)
- [8. Feature Engineering](#8-feature-engineering)
- [9. Evaluation Methodology](#9-evaluation-methodology)
- [10. Experimental Results](#10-experimental-results)
- [11. Installation](#11-installation)
- [12. Suricata Configuration](#12-suricata-configuration)
- [13. Running the Project](#13-running-the-project)
- [14. Testing and Continuous Integration](#14-testing-and-continuous-integration)
- [15. Data Management and Privacy](#15-data-management-and-privacy)
- [16. Research Limitations](#16-research-limitations)
- [17. Future Research Directions](#17-future-research-directions)
- [18. Authorized Use](#18-authorized-use)
- [19. Project Status](#19-project-status)

---

## 1. Overview

HAA-Sec (Hybrid AI-Assisted Security) explores how conventional network intrusion detection and machine learning-based anomaly detection can complement one another within a hybrid cybersecurity architecture.

Suricata is used to collect network telemetry. Python modules parse EVE JSON events, correlate controlled experiments with network flows, validate datasets, and construct numerical feature matrices. Isolation Forest is then used to identify observations that differ from a learned reference distribution.

The current empirical work examines model behavior through:

- Controlled HTTP experiments.
- Cross-session evaluation.
- Repeat-index holdout.
- Prediction consensus across feature variants.
- Feature deviation analysis.
- Local feature perturbation analysis.

The longer-term objective is to investigate AI-assisted security analysis, including possible integration of Large Language Models (LLMs).

## 2. Research Objectives

1. Collect and process network-flow events using Suricata.
2. Develop traceable datasets from Suricata EVE JSON telemetry and controlled experiment manifests.
3. Engineer multiple numerical representations of network-flow behavior.
4. Evaluate unsupervised anomaly detection using Isolation Forest.
5. Study the effect of feature representation on model predictions.
6. Examine prediction consistency across experimental sessions and repeated observations.
7. Investigate feature deviations and local model sensitivity.
8. Establish a foundation for future LLM-assisted security analysis.

## 3. System Architecture

The implemented experimental workflow is summarized below.

```mermaid
flowchart TD
    A["Controlled HTTP Traffic"] --> B["Suricata IDS"]
    B --> C["EVE JSON Events"]
    C --> D["Python Event Processing"]
    D --> E["Experiment-to-Flow Correlation"]
    E --> F["Data Quality and Integrity Auditing"]
    F --> G["Feature Engineering"]
    G --> H["Feature Variants A / B / C"]
    H --> I["Isolation Forest"]
    I --> J["Anomaly Candidate Analysis"]
    J --> K["Consensus and Stability Analysis"]
    J --> L["Feature Deviation Analysis"]
    J --> M["Local Perturbation Analysis"]
    K --> N["Aggregated Research Reports"]
    L --> N
    M --> N
```

| Component | Technology | Responsibility |
|---|---|---|
| Network monitoring | Suricata | Collect network telemetry and generate IDS events |
| Event processing | Python | Parse and process EVE JSON records |
| Flow correlation | Python / Pandas | Associate controlled experiments with network flows |
| Data auditing | Python | Validate data integrity and consistency |
| Feature engineering | NumPy / Pandas | Generate numerical network-flow features |
| Anomaly detection | Scikit-learn | Apply Isolation Forest |
| Experimental analysis | Python | Evaluate prediction behavior and feature sensitivity |

The diagram represents the implemented experimental pipeline. It does not imply that the future LLM-assisted analysis or automated response layers have been deployed.

## 4. Documentation

| Document | Description |
|---|---|
| [System Architecture](docs/SYSTEM_ARCHITECTURE.md) | Architecture, system components, data flow, and implementation status |
| [Data Pipeline](docs/DATA_PIPELINE.md) | Suricata event processing, flow correlation, data validation, and feature engineering |
| [Experimental Methodology](docs/EXPERIMENTAL_METHODOLOGY.md) | Dataset design, feature representations, Isolation Forest, and evaluation protocols |
| [Research Results](docs/RESEARCH_RESULTS.md) | Cross-session results, repeat holdout, consensus, feature deviation, and perturbation findings |

## 5. Repository Structure

```text
HAA-Sec/
├── .github/
│   └── workflows/
│       └── python-tests.yml       # GitHub Actions CI workflow
├── configs/                       # Configuration files
├── data/
│   ├── raw/                       # Local raw experimental data (not published)
│   └── processed/                 # Local processed datasets (not published)
├── docs/
│   ├── SYSTEM_ARCHITECTURE.md
│   ├── DATA_PIPELINE.md
│   ├── EXPERIMENTAL_METHODOLOGY.md
│   └── RESEARCH_RESULTS.md
├── logs/                          # Local logs (not published)
├── notebooks/                     # Experimental notebooks
├── reports/
│   ├── cross_session/
│   │   └── cross_session_summary.csv
│   └── session04/
│       ├── session04_feature_perturbation_summary.csv
│       ├── session04_repeat_feature_deviation_summary.csv
│       └── session04_repeat_holdout_summary.csv
├── scripts/                       # Supporting scripts
├── src/                           # Python source modules
├── tests/
│   └── test_event_processor.py
├── .gitignore
├── README.md
└── requirements.txt
```

Raw captures, local processed datasets, and sensitive logs are excluded from the public repository. Only selected aggregated experimental summaries are published under `reports/`.

## 6. Technology Stack

| Technology | Version / Role |
|---|---|
| Kali Linux | Research environment |
| Python | 3.14.10 in the current development environment |
| Suricata | 8.0.8 in the current experimental environment |
| NumPy | Numerical computing |
| Pandas | Data processing and analysis |
| Scikit-learn | Machine learning and Isolation Forest |
| Matplotlib | Data visualization |
| Scapy | Packet analysis and network experimentation |
| PyYAML | YAML configuration processing |
| Joblib | Model serialization |
| Pytest | Automated testing |
| Oracle VirtualBox | Virtualized research environment |

Exact Python dependency versions are listed in `requirements.txt`.

## 7. Experimental Design

The current empirical prototype uses two controlled HTTP experimental sessions. Requests are directed to HTTPBin endpoints in the research environment.

### 7.1 Session 03

Session 03 contains 10 successful controlled HTTP experiments:

| Activity | Samples |
|---|---:|
| HEAD | 3 |
| GET | 4 |
| POST | 3 |
| **Total** | **10** |

GET response sizes are 1,024, 8,192, 16,384, and 65,536 bytes. POST payload sizes are 1,024, 8,192, and 32,768 bytes. Session 03 provides an initial controlled dataset but has limited repetition within individual activity groups.

### 7.2 Session 04

Session 04 contains 40 successful controlled HTTP experiments, with five repetitions for each of eight activity groups.

| Activity | Payload / response size | Repetitions |
|---|---:|---:|
| HEAD | N/A | 5 |
| GET1K | 1,024 bytes | 5 |
| GET8K | 8,192 bytes | 5 |
| GET16K | 16,384 bytes | 5 |
| GET64K | 65,536 bytes | 5 |
| POST1K | 1,024 bytes | 5 |
| POST8K | 8,192 bytes | 5 |
| POST32K | 32,768 bytes | 5 |
| **Total** | | **40** |

The Session 04 experiment driver uses randomized execution order, random seed 42, and a two-second delay between requests. All 40 requests in the recorded experiment completed with HTTP status 200.

## 8. Feature Engineering

Three numerical feature representations are investigated.

### Variant A — Directional Traffic Volume

- `packets_to_server`
- `packets_to_client`
- `bytes_to_server`
- `bytes_to_client`

Feature count: **4**.

### Variant B — Duration and Packet Characteristics

- `duration_seconds_exact`
- `total_packets`
- `mean_packet_size`

Feature count: **3**.

### Variant C — Directional Balance

- `duration_seconds_exact`
- `total_packets`
- `packet_direction_balance`
- `byte_direction_balance`

Feature count: **4**.

### Derived Feature Formulas

Total packets:

\[
P_{total}=P_{server}+P_{client}
\]

Total bytes:

\[
B_{total}=B_{server}+B_{client}
\]

Mean packet size:

\[
MPS=\frac{B_{total}}{P_{total}}
\]

Packet direction balance:

\[
PDB=\frac{P_{server}-P_{client}}{P_{total}}
\]

Byte direction balance:

\[
BDB=\frac{B_{server}-B_{client}}{B_{total}}
\]

Experiment identifiers, FLOW identifiers, HTTP methods, payload sizes, and timestamps are retained as metadata for traceability and auditing. They are not used as model input features in the documented feature matrices.

## 9. Evaluation Methodology

### 9.1 Isolation Forest

Isolation Forest is used as an unsupervised anomaly detection algorithm. The experimental pipelines apply logarithmic preprocessing to non-negative features:

\[
x'=\log(1+x)
\]

For Variant C, signed directional balance features remain on their original scale. Preprocessing and model fitting are performed separately for the corresponding evaluation training sets or folds.

Model predictions are interpreted as:

- `-1`: anomaly candidate.
- `1`: reference-distribution-like observation.

These are model-generated categories, not independently verified ground-truth labels.

### 9.2 Cross-Session Evaluation

Two directions are evaluated:

- Session 03 training (10 samples) → Session 04 evaluation (40 samples).
- Session 04 training (40 samples) → Session 03 evaluation (10 samples).

Because the training and evaluation sample sizes differ between directions, the results are not a symmetric comparison of distribution shift alone.

### 9.3 Repeat-Index Holdout

Session 04 uses five folds. Each fold trains on 32 samples and tests on 8 samples, with one held-out repetition from each of the eight activity groups. Every Session 04 observation is evaluated exactly once per feature variant.

This protocol evaluates held-out repetitions of known activity groups, not entirely unseen activity classes.

### 9.4 Consensus, Deviation, and Perturbation

Predictions from variants A, B, and C are compared for the same observations. Consensus measures agreement across feature representations; it is not independent confirmation of malicious activity.

Feature deviation analysis uses descriptive statistics relative to training-reference distributions. Local feature perturbation replaces one feature at a time with its training-fold median and recomputes the anomaly score. Perturbation is a local sensitivity analysis, not SHAP attribution or causal inference.

## 10. Experimental Results

### 10.1 Initial Controlled-Data Evaluation

An initial experiment uses 23 earlier controlled TLS candidates as the reference training set and 10 Session 03 HTTP observations as the evaluation set.

| Variant | Anomaly candidates | Evaluation samples | Candidate rate |
|---|---:|---:|---:|
| A | 7 | 10 | 70% |
| B | 8 | 10 | 80% |
| C | 9 | 10 | 90% |

These results are exploratory. The 23 earlier observations are controlled TLS candidates, not independently verified benign or malicious samples.

### 10.2 Cross-Session Results

| Variant | Training → evaluation | Candidates | Candidate rate |
|---|---|---:|---:|
| A | Session 03 → Session 04 | 15/40 | 37.5% |
| B | Session 03 → Session 04 | 20/40 | 50.0% |
| C | Session 03 → Session 04 | 24/40 | 60.0% |
| A | Session 04 → Session 03 | 10/10 | 100.0% |
| B | Session 04 → Session 03 | 9/10 | 90.0% |
| C | Session 04 → Session 03 | 6/10 | 60.0% |

Source: [Cross-session summary](reports/cross_session/cross_session_summary.csv).

### 10.3 Session 04 Repeat-Index Holdout

| Variant | Anomaly candidates | Evaluation samples | Candidate rate |
|---|---:|---:|---:|
| A | 23 | 40 | 57.5% |
| B | 34 | 40 | 85.0% |
| C | 28 | 40 | 70.0% |

Variant B produces the highest anomaly candidate rate under this protocol. A higher candidate rate does not automatically mean better detection performance.

Source: [Repeat holdout summary](reports/session04/session04_repeat_holdout_summary.csv).

### 10.4 Prediction Consensus

| Consensus category | Observations | Percentage |
|---|---:|---:|
| Consistent outlier candidate (3/3) | 18 | 45% |
| Variant-sensitive (1/3 or 2/3) | 20 | 50% |
| Consistent reference-like (0/3) | 2 | 5% |
| **Total** | **40** | **100%** |

GET64K and POST32K show agreement across all three feature variants in the Session 04 repeat-index holdout experiment. Consensus is representation-level agreement, not attack confirmation.

Consensus details are generated by `src/audit_session04_repeat_consensus.py`.

### 10.5 Feature Deviation Analysis

The published feature deviation summary contains 112 grouped records.

| Variant | Prediction category | Feature records | Median absolute deviation | Outside 1.5-IQR fence |
|---|---|---:|---:|---:|
| A | Outlier candidates | 92 | 0.5912 | 7 |
| A | Reference-like | 68 | 0.3039 | 0 |
| B | Outlier candidates | 102 | 0.5370 | 0 |
| B | Reference-like | 18 | 0.2292 | 0 |
| C | Outlier candidates | 112 | 0.5299 | 3 |
| C | Reference-like | 48 | 0.2413 | 0 |

These are descriptive univariate statistics. They do not establish causal feature importance or fully explain multivariate model decisions.

Source: [Feature deviation summary](reports/session04/session04_repeat_feature_deviation_summary.csv).

### 10.6 Local Feature Perturbation

The perturbation experiment reconstructed the original fold models and matched all 120 previously saved anomaly scores within the configured numerical tolerance of \(10^{-8}\).

| Validation | Result |
|---|---:|
| Expected original scores | 120 |
| Recomputed scores matched | 120 |
| Integrity | PASS |

Replacing an individual feature can either reduce or increase an anomaly score depending on the activity and feature representation. This is local sensitivity analysis, not SHAP attribution or causal inference.

Source: [Feature perturbation summary](reports/session04/session04_feature_perturbation_summary.csv).

### 10.7 Interpretation

The experiments indicate that feature representation and training-set composition influence Isolation Forest outputs. Some activity groups show consistent predictions across variants, while others are feature-sensitive. Univariate deviation statistics alone do not explain all multivariate outputs.

All candidate rates describe model behavior under the specified controlled protocols. They are not accuracy, precision, recall, F1-score, or confirmed attack detection rates.

## 11. Installation

### Prerequisites

- Kali Linux or a compatible Linux environment.
- Python 3.14.
- Git.
- Suricata 8.0.8 for network telemetry experiments.

Clone the repository:

```bash
git clone https://github.com/hauhhuynhh-alt/HAA-Sec.git
cd HAA-Sec
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Check the Python version:

```bash
python --version
```

## 12. Suricata Configuration

Verify Suricata:

```bash
suricata --build-info
```

Validate the configuration:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

The current experimental environment uses the `eth0` interface with AF_PACKET capture. Start a foreground capture:

```bash
sudo suricata --af-packet=eth0 \
  -c /etc/suricata/suricata.yaml
```

Run controlled experiments in a separate terminal while capture is active. Interface names and Suricata configuration may differ between environments; adjust them for the authorized research environment.

## 13. Running the Project

Run Python modules from the repository root using module execution.

### 13.1 Initial Processing Pipeline

```bash
.venv/bin/python -m src.event_processor --help
.venv/bin/python -m src.event_processor
.venv/bin/python -m src.feature_builder
.venv/bin/python -m src.train_isolation_forest
```

The initial TCP candidate pipeline is a separate preliminary experiment from the controlled Session 03 and Session 04 evaluation workflow.

### 13.2 Controlled Experiments

Session 03:

```bash
.venv/bin/python -m src.run_session03_experiments
```

Session 04:

```bash
.venv/bin/python -m src.run_session04_experiments
```

These experiment drivers generate controlled HTTP activity and require network connectivity to the configured test service.

### 13.3 Session Processing

Session 03:

```bash
.venv/bin/python -m src.correlate_session03
.venv/bin/python -m src.build_session03_feature_variants
```

Session 04:

```bash
.venv/bin/python -m src.correlate_session04
.venv/bin/python -m src.build_session04_feature_variants
```

### 13.4 Model Evaluation and Post-Hoc Analysis

Repeat-index holdout:

```bash
.venv/bin/python -m src.run_session04_repeat_holdout
```

Cross-session evaluation:

```bash
.venv/bin/python -m src.run_cross_session_experiments
```

Consensus analysis:

```bash
.venv/bin/python -m src.audit_session04_repeat_consensus
```

Feature deviation analysis:

```bash
.venv/bin/python -m src.explain_session04_anomalies
```

Local feature perturbation:

```bash
.venv/bin/python -m src.perturb_session04_anomaly_features
```

**Important:** These commands depend on their corresponding local EVE captures, experiment manifests, correlation outputs, feature matrices, and intermediate evaluation results. The public repository does not contain the complete raw experimental datasets.

## 14. Testing and Continuous Integration

Run the available automated tests locally:

```bash
.venv/bin/python -m pytest -v
```

The current test suite contains nine tests for the event-processing module. The GitHub Actions workflow is defined in `.github/workflows/python-tests.yml` and is triggered by pushes to `main`, pull requests targeting `main`, or manual dispatch.

The workflow:

1. Checks out the repository.
2. Sets up Python 3.14.
3. Installs dependencies from `requirements.txt`.
4. Compiles Python modules under `src/` and `tests/`.
5. Runs Pytest.

The current workflow has completed successfully with all nine tests passing. CI validates compilation and the available unit tests; it does not run Suricata capture or the full data-dependent experimental pipeline.

## 15. Data Management and Privacy

The repository separates source code and selected aggregated reports from local experimental data.

The following should remain local unless specifically reviewed and anonymized:

- Raw Suricata EVE JSON logs.
- PCAP and PCAPNG captures.
- Detailed network-flow records.
- Raw experiment manifests.
- Detailed model prediction records.
- Local IP addresses and network configuration.
- Credentials, access tokens, and private configuration files.
- Local model artifacts and temporary processing outputs.

The `.gitignore` file excludes raw data, processed data, local logs, virtual environments, and sensitive key files. Only selected aggregated experimental summaries are published under `reports/`.

## 16. Research Limitations

1. Controlled HTTP experiments are not attack traffic.
2. Independently verified normal/attack ground-truth labels are not available for the reported controlled datasets.
3. Session 03 contains only 10 observations.
4. Session 04 contains 40 observations across eight known activity groups.
5. Cross-session evaluation uses unequal training and evaluation sample sizes.
6. Repeat-index holdout evaluates held-out repetitions of known activity groups, not entirely unseen activity classes.
7. Anomaly candidate rates are not accuracy, precision, recall, F1-score, or confirmed attack detection rates.
8. Consensus among feature variants is not independent attack confirmation.
9. Feature deviation analysis is descriptive rather than causal.
10. Local feature perturbation may create feature combinations not observed in actual traffic.
11. The controlled virtualized environment does not establish production network performance.
12. LLM-assisted alert analysis and automated incident response are not implemented in the current experimental pipeline.

## 17. Future Research Directions

Future work will investigate:

- Larger controlled datasets.
- Independently verified benign and malicious traffic.
- More diverse network protocols and activity types.
- Evaluation across different network environments.
- Additional unsupervised and semi-supervised detection methods.
- Temporal and sequential network behavior.
- More comprehensive model explainability.
- LLM-assisted security alert interpretation.
- Human-in-the-loop alert triage.
- Safe and controlled incident response evaluation.

The long-term objective is to investigate how signature-based detection, machine learning, and AI-assisted analysis can complement one another within a unified cybersecurity architecture.

## 18. Authorized Use

HAA-Sec is intended for cybersecurity research, education, and authorized laboratory experimentation.

Users must only capture, inspect, or test networks and systems that they own or are explicitly authorized to assess. Users are responsible for complying with applicable laws, security policies, and data-protection requirements.

## 19. Project Status

| Component | Status |
|---|---|
| Suricata telemetry collection | Implemented in research environment |
| EVE JSON event processing | Implemented |
| Controlled flow correlation | Implemented for experimental sessions |
| Data quality and integrity auditing | Implemented |
| Feature engineering | Implemented |
| Isolation Forest anomaly detection | Implemented |
| Cross-session evaluation | Implemented |
| Repeat-index holdout | Implemented |
| Prediction consensus analysis | Implemented |
| Feature deviation analysis | Implemented |
| Local feature perturbation | Implemented |
| LLM-assisted alert analysis | Planned |
| Automated incident response | Planned |

---

**Project:** HAA-Sec — Hybrid AI-Assisted Security  
**Repository:** https://github.com/hauhhuynhh-alt/HAA-Sec
