# HAA-Sec
### Hybrid AI-Assisted Security — A Hybrid AI-Assisted Cybersecurity Research Prototype

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.14-blue?logo=python" alt="Python">
  <img src="https://img.shields.io/badge/Suricata-8.0.8-orange" alt="Suricata">
  <img src="https://img.shields.io/badge/ML-Isolation%20Forest-green" alt="Machine Learning">
  <img src="https://img.shields.io/badge/Status-Research%20Prototype-yellow" alt="Research Prototype">
</p>

HAA-Sec is a cybersecurity research project investigating a hybrid security architecture that combines network intrusion detection, machine learning-based anomaly detection, and AI-assisted security analysis.

The current implementation focuses on processing Suricata network telemetry, engineering network-flow features, and evaluating Isolation Forest models through controlled HTTP experiments.

> **Research status:** HAA-Sec is an experimental research prototype. Its machine-learning outputs identify anomaly candidates; they do not independently confirm malicious activity or successful intrusion detection.

---

# Table of Contents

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
- [14. Testing](#14-testing)
- [15. Data Management and Privacy](#15-data-management-and-privacy)
- [16. Research Limitations](#16-research-limitations)
- [17. Future Research Directions](#17-future-research-directions)
- [18. Authorized Use](#18-authorized-use)
- [19. Project Status](#19-project-status)

---

## 1. Overview

HAA-Sec (Hybrid AI-Assisted Security) investigates the integration of traditional network intrusion detection and machine learning-based anomaly detection within a hybrid cybersecurity architecture.

The project uses Suricata to collect network telemetry and Python to process, correlate, and transform network-flow events into numerical feature representations.

Isolation Forest is then used to identify observations that differ from the learned reference distribution.

The research also investigates model behavior through cross-session evaluation, repeat-index holdout, prediction consensus, feature deviation, and local feature perturbation.

The long-term objective is to establish a foundation for AI-assisted security analysis, including future integration of Large Language Models (LLMs).

### Current Implementation

- Suricata network telemetry collection.
- EVE JSON event processing.
- Network-flow feature extraction.
- Controlled experiment-to-flow correlation.
- Dataset quality and integrity auditing.
- Multiple network-flow feature representations.
- Isolation Forest anomaly detection.
- Cross-session evaluation.
- Repeat-index holdout evaluation.
- Prediction consensus analysis.
- Feature deviation analysis.
- Local feature perturbation analysis.

## 2. Research Objectives

The main objectives of HAA-Sec are:

1. Investigate the integration of network intrusion detection and machine learning.
2. Collect and process network-flow events using Suricata.
3. Develop structured network-flow feature representations.
4. Evaluate unsupervised anomaly detection using Isolation Forest.
5. Study the influence of feature selection on anomaly detection behavior.
6. Investigate model consistency across experimental sessions and repeated observations.
7. Explore feature-level deviations and local model sensitivity.
8. Establish a foundation for future LLM-assisted security analysis.

## 3. System Architecture

The current experimental pipeline follows this workflow:

```mermaid
flowchart TD
    A["Controlled HTTP Traffic"] --> B["Suricata IDS"]
    B --> C["EVE JSON Events"]
    C --> D["Python Event Processing"]
    D --> E["Flow Correlation"]
    E --> F["Data Quality and Integrity Audit"]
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

### Main Components

| Component | Technology | Responsibility |
|---|---|---|
| Network Monitoring | Suricata | Collect network telemetry and generate IDS events |
| Event Processing | Python | Parse and process EVE JSON records |
| Flow Correlation | Python / Pandas | Associate controlled experiments with network flows |
| Data Auditing | Python | Validate data integrity and consistency |
| Feature Engineering | NumPy / Pandas | Generate numerical network-flow features |
| Anomaly Detection | Scikit-learn | Apply Isolation Forest |
| Experimental Analysis | Python | Evaluate prediction behavior and feature sensitivity |

The implemented experimental pipeline is operational within the controlled research environment.

LLM-assisted alert analysis and automated incident response remain future research directions.

## 4. Documentation

The repository provides technical and research documentation covering the architecture, data pipeline, experimental methodology, and research findings.

| Document | Description |
|---|---|
| [System Architecture](docs/SYSTEM_ARCHITECTURE.md) | Overall architecture, system components, data flow, and implementation status |
| [Data Pipeline](docs/DATA_PIPELINE.md) | Suricata event processing, flow correlation, data validation, and feature engineering |
| [Experimental Methodology](docs/EXPERIMENTAL_METHODOLOGY.md) | Dataset design, feature representations, Isolation Forest, and evaluation protocols |
| [Research Results](docs/RESEARCH_RESULTS.md) | Cross-session results, repeat holdout, consensus, feature deviation, and perturbation findings |

For a detailed understanding of the research implementation, readers are encouraged to consult these documents.

## 5. Repository Structure

```text
HAA-Sec/
│
├── configs/                         # Configuration files
│
├── data/
│   ├── raw/                         # Local raw experimental data
│   └── processed/                   # Local processed datasets
│
├── docs/
│   ├── SYSTEM_ARCHITECTURE.md
│   ├── DATA_PIPELINE.md
│   ├── EXPERIMENTAL_METHODOLOGY.md
│   └── RESEARCH_RESULTS.md
│
├── logs/                            # Local application logs
├── notebooks/                       # Experimental notebooks
│
├── reports/
│   ├── cross_session/
│   │   └── cross_session_summary.csv
│   │
│   └── session04/
│       ├── session04_feature_perturbation_summary.csv
│       ├── session04_repeat_feature_deviation_summary.csv
│       └── session04_repeat_holdout_summary.csv
│
├── scripts/                         # Supporting scripts
│
├── src/
│   ├── event_processor.py
│   ├── suricata_reader.py
│   ├── data_quality.py
│   ├── dataset_audit.py
│   ├── feature_builder.py
│   ├── train_isolation_forest.py
│   ├── correlate_session03.py
│   ├── correlate_session04.py
│   ├── build_session03_feature_variants.py
│   ├── build_session04_feature_variants.py
│   ├── run_controlled_33_variant_experiments.py
│   ├── run_session03_experiments.py
│   ├── run_session04_experiments.py
│   ├── run_session04_repeat_holdout.py
│   ├── run_cross_session_experiments.py
│   ├── audit_session04_repeat_consensus.py
│   ├── explain_session04_anomalies.py
│   └── perturb_session04_anomaly_features.py
│
├── tests/
│   └── test_event_processor.py
│
├── .gitignore
├── README.md
└── requirements.txt
```

**Note:** `data/raw/`, `data/processed/`, and local logs are excluded from the public repository. The repository publishes selected aggregated experimental summaries under `reports/`.

## 6. Technology Stack

| Technology | Version / Role |
|---|---|
| Kali Linux | Research environment |
| Python | 3.14.10 |
| Suricata | 8.0.8 |
| NumPy | Numerical computing |
| Pandas | Data processing and analysis |
| Scikit-learn | Machine learning |
| Matplotlib | Data visualization |
| Scapy | Packet analysis |
| PyYAML | YAML configuration processing |
| Joblib | Model serialization |
| Pytest | Automated testing |
| Oracle VirtualBox | Virtualized research environment |

Exact Python dependency versions are maintained in `requirements.txt`.

## 7. Experimental Design

The current empirical prototype uses two controlled HTTP experimental sessions.

### 7.1 Session 03

Session 03 contains 10 successful controlled HTTP experiments.

| Activity | Number of samples |
|---|---:|
| HEAD | 3 |
| GET | 4 |
| POST | 3 |
| **Total** | **10** |

GET response sizes:

- 1,024 bytes.
- 8,192 bytes.
- 16,384 bytes.
- 65,536 bytes.

POST payload sizes:

- 1,024 bytes.
- 8,192 bytes.
- 32,768 bytes.

Session 03 provides an initial controlled dataset but has limited repetition within individual activity groups.

### 7.2 Session 04

Session 04 contains 40 successful controlled HTTP experiments.

Eight activity groups are tested with five repetitions per group.

| Activity | Payload / Response Size | Repetitions |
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

The Session 04 experiment driver uses:

- Randomized execution order.
- Random seed: 42.
- Two-second delay between requests.
- Five repetitions per activity group.

All 40 recorded HTTP requests completed with status code 200.

## 8. Feature Engineering

Three numerical feature representations are investigated.

### Variant A — Directional Traffic Volume

| Feature | Description |
|---|---|
| `packets_to_server` | Packets transmitted to server |
| `packets_to_client` | Packets transmitted to client |
| `bytes_to_server` | Bytes transmitted to server |
| `bytes_to_client` | Bytes transmitted to client |

Feature count: **4**

### Variant B — Duration and Packet Characteristics

| Feature | Description |
|---|---|
| `duration_seconds_exact` | FLOW duration in seconds |
| `total_packets` | Total packets in both directions |
| `mean_packet_size` | Average bytes per packet |

Feature count: **3**

### Variant C — Directional Balance

| Feature | Description |
|---|---|
| `duration_seconds_exact` | FLOW duration in seconds |
| `total_packets` | Total packets in both directions |
| `packet_direction_balance` | Directional packet balance |
| `byte_direction_balance` | Directional byte balance |

Feature count: **4**

### Derived Feature Formulas

Total packets:

\[
P_{\text{total}}=P_{\text{server}}+P_{\text{client}}
\]

Total bytes:

\[
B_{\text{total}}=B_{\text{server}}+B_{\text{client}}
\]

Mean packet size:

\[
MPS=\frac{B_{\text{total}}}{P_{\text{total}}}
\]

Packet direction balance:

\[
PDB=\frac{P_{\text{server}}-P_{\text{client}}}{P_{\text{total}}}
\]

Byte direction balance:

\[
BDB=\frac{B_{\text{server}}-B_{\text{client}}}{B_{\text{total}}}
\]

Experiment identifiers, FLOW identifiers, HTTP methods, payload sizes, and timestamps are maintained as metadata and are not used as model input features.

## 9. Evaluation Methodology

### 9.1 Isolation Forest

Isolation Forest is used as an unsupervised anomaly detection algorithm.

The model identifies observations that differ from the learned reference distribution.

The experimental pipelines apply logarithmic preprocessing to non-negative features:

\[
x'=\log(1+x)
\]

For Variant C, signed directional balance features remain on their original scale.

### 9.2 Cross-Session Evaluation

Two directions are evaluated:

**Session 03 → Session 04**

- Training: 10 observations.
- Evaluation: 40 observations.

**Session 04 → Session 03**

- Training: 40 observations.
- Evaluation: 10 observations.

The directions have different sample sizes and must not be interpreted as a symmetric assessment of distribution shift alone.

### 9.3 Repeat-Index Holdout

Session 04 uses five folds.

Each fold contains:

- 32 training observations.
- 8 test observations.
- One held-out repetition from each of eight activity groups.

Each observation is evaluated exactly once per feature variant.

This protocol evaluates held-out repetitions of known activity groups, not entirely unseen activity classes.

### 9.4 Consensus Analysis

Predictions from variants A, B, and C are compared for the same observations.

The analysis identifies:

- Consistent outlier candidates (3/3).
- Variant-sensitive observations (1/3 or 2/3).
- Consistent reference-distribution-like observations (0/3).

Consensus measures agreement between feature representations. It is not independent confirmation of malicious activity.

### 9.5 Feature Deviation Analysis

Individual network-flow features are compared with training-reference distributions using descriptive statistics, including medians and interquartile-range-based deviations.

These statistics are descriptive and do not establish causal feature importance.

### 9.6 Local Feature Perturbation

One feature at a time is replaced with its corresponding training-fold median.

The model recomputes the anomaly score after each replacement.

This evaluates local model sensitivity. It is not SHAP attribution, causal inference, or proof that a feature causes an anomaly.

For additional methodological details, see [Experimental Methodology](docs/EXPERIMENTAL_METHODOLOGY.md).

## 10. Experimental Results

### 10.1 Initial Controlled-Data Evaluation

An initial experiment uses 23 earlier controlled TLS candidates as the reference training set and 10 Session 03 HTTP observations as the evaluation set.

| Variant | Anomaly Candidates | Evaluation Samples | Candidate Rate |
|---|---:|---:|---:|
| A | 7 | 10 | 70% |
| B | 8 | 10 | 80% |
| C | 9 | 10 | 90% |

These results are exploratory. The earlier 23 observations are controlled TLS candidates, not independently verified benign or malicious samples.

### 10.2 Cross-Session Results

| Variant | Training → Evaluation | Candidates | Candidate Rate |
|---|---|---:|---:|
| A | Session 03 → Session 04 | 15/40 | 37.5% |
| B | Session 03 → Session 04 | 20/40 | 50.0% |
| C | Session 03 → Session 04 | 24/40 | 60.0% |
| A | Session 04 → Session 03 | 10/10 | 100.0% |
| B | Session 04 → Session 03 | 9/10 | 90.0% |
| C | Session 04 → Session 03 | 6/10 | 60.0% |

Source: [Cross-session summary](reports/cross_session/cross_session_summary.csv)

### 10.3 Session 04 Repeat-Index Holdout

| Variant | Anomaly Candidates | Evaluation Samples | Candidate Rate |
|---|---:|---:|---:|
| A | 23 | 40 | 57.5% |
| B | 34 | 40 | 85.0% |
| C | 28 | 40 | 70.0% |

Variant B produces the highest anomaly candidate rate under this protocol.

A higher candidate rate does not automatically mean better detection performance.

Source: [Repeat holdout summary](reports/session04/session04_repeat_holdout_summary.csv)

### 10.4 Prediction Consensus

| Consensus Category | Observations | Percentage |
|---|---:|---:|
| Consistent outlier candidate (3/3) | 18 | 45% |
| Variant-sensitive (1/3 or 2/3) | 20 | 50% |
| Consistent reference-like (0/3) | 2 | 5% |
| **Total** | **40** | **100%** |

GET64K and POST32K show agreement across all three feature variants in the repeat-index holdout experiment.

Source: Consensus results generated by `src/audit_session04_repeat_consensus.py`.

### 10.5 Feature Deviation Analysis

The published feature deviation summary contains 112 grouped records.

The analysis shows that:

- Variant A has 7 candidate feature records outside the 1.5-IQR fence.
- Variant B has 0 candidate feature records outside the 1.5-IQR fence.
- Variant C has 3 candidate feature records outside the 1.5-IQR fence.

The results illustrate that individual univariate extremes do not explain all multivariate anomaly candidate predictions.

Source: [Feature deviation summary](reports/session04/session04_repeat_feature_deviation_summary.csv)

### 10.6 Feature Perturbation Analysis

The perturbation experiment reconstructed the original fold models and matched all 120 previously saved anomaly scores within the configured tolerance of \(10^{-8}\).

| Validation | Result |
|---|---:|
| Expected scores | 120 |
| Recomputed scores matched | 120 |
| Integrity | PASS |

The results show that replacing individual features can either reduce or increase anomaly scores depending on the activity and feature representation.

Source: [Feature perturbation summary](reports/session04/session04_feature_perturbation_summary.csv)

### 10.7 Scientific Interpretation

The experiments indicate that:

1. Feature representation influences Isolation Forest prediction behavior.
2. Training and evaluation data composition affect cross-session results.
3. Some controlled activities show consistent predictions across variants.
4. Other activities are highly feature-sensitive.
5. Univariate deviation statistics alone do not explain all multivariate model outputs.
6. Local feature replacement produces context-dependent score changes.

These observations describe model behavior under controlled conditions. They do not establish confirmed attack detection effectiveness.

## 11. Installation

### Prerequisites

- Kali Linux or a compatible Linux environment.
- Python 3.14.
- Suricata 8.0.8 for network telemetry experiments.
- Git.

Clone the repository:

```bash
git clone https://github.com/hauhhuynhh-alt/HAA-Sec.git
cd HAA-Sec
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Verify Python:

```bash
python --version
```

## 12. Suricata Configuration

Verify the Suricata installation:

```bash
suricata --build-info
```

Validate the configuration:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

The current experimental environment uses the `eth0` interface with AF_PACKET capture.

Start foreground capture:

```bash
sudo suricata --af-packet=eth0 \
  -c /etc/suricata/suricata.yaml
```

Run controlled experiments in a separate terminal while capture is active.

Network interface names and Suricata configurations may differ across environments. Adjust them for the authorized research environment.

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

### 13.3 Session 03 Processing

```bash
.venv/bin/python -m src.correlate_session03
.venv/bin/python -m src.build_session03_feature_variants
```

### 13.4 Session 04 Processing

```bash
.venv/bin/python -m src.correlate_session04
.venv/bin/python -m src.build_session04_feature_variants
```

### 13.5 Model Evaluation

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

Local feature perturbation analysis:

```bash
.venv/bin/python -m src.perturb_session04_anomaly_features
```

**Important:** These commands depend on their corresponding local EVE captures, experiment manifests, correlation outputs, feature matrices, and intermediate model results. The public repository does not contain the complete raw experimental datasets.

## 14. Testing

Run the available automated tests:

```bash
.venv/bin/python -m pytest -q
```

The project also includes data integrity audits and experiment-specific validation scripts.

## 15. Data Management and Privacy

The repository separates source code and selected aggregated reports from local experimental data.

The following files should remain local unless appropriately reviewed and anonymized:

- Raw Suricata EVE JSON logs.
- PCAP and PCAPNG captures.
- Detailed network-flow records.
- Raw experiment manifests.
- Detailed model prediction records.
- Local IP addresses and network configuration.
- Private credentials, access tokens, and configuration files.
- Local model artifacts and temporary processing outputs.

The `.gitignore` file excludes raw data, processed data, local logs, virtual environments, and sensitive key files.

Only selected aggregated experimental summaries are currently published under `reports/`.

## 16. Research Limitations

The current prototype has several limitations:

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
11. The current controlled virtualized environment does not establish production network performance.
12. LLM-assisted alert analysis and automated incident response are not implemented in the current experimental pipeline.

These limitations must be considered when interpreting the reported findings.

## 17. Future Research Directions

Future research will investigate:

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

The longer-term objective is to investigate how signature-based detection, machine learning, and AI-assisted analysis can complement each other within a unified cybersecurity architecture.

## 18. Authorized Use

HAA-Sec is intended for cybersecurity research, education, and authorized laboratory experimentation.

Users must only capture, inspect, or test networks and systems that they own or are explicitly authorized to assess.

Users are responsible for complying with applicable laws, security policies, and data-protection requirements.

## 19. Project Status

HAA-Sec is under active research and development.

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