# HAA-Sec System Architecture

## 1. Overview

HAA-Sec (Hybrid AI-Assisted Security) is a cybersecurity research prototype designed to investigate the integration of network intrusion detection, machine learning-based anomaly detection, and AI-assisted security analysis.

The current implementation focuses on collecting network telemetry through Suricata, processing network-flow events with Python, engineering network-flow features, and evaluating Isolation Forest models.

The architecture separates data collection, data processing, feature engineering, anomaly detection, and experimental analysis into distinct stages.

**Implementation status:** The Suricata–Python–Isolation Forest experimental pipeline has been implemented. LLM-assisted security analysis and automated incident response remain future research directions.

## 2. Architectural Design

The current research pipeline consists of the following stages:

1. Network traffic generation or authorized network observation.
2. Network telemetry collection using Suricata.
3. Event storage in Suricata EVE JSON format.
4. Event parsing and network-flow processing.
5. Experiment-to-flow correlation and data integrity auditing.
6. Network-flow feature engineering.
7. Isolation Forest anomaly candidate detection.
8. Experimental evaluation and result reporting.

## 3. High-Level Architecture

```mermaid
flowchart TD
    A["Controlled HTTP Traffic<br/>or Authorized Network Traffic"]
    B["Suricata IDS Sensor"]
    C["EVE JSON Telemetry"]
    D["Python Event Processing"]
    E["Flow Correlation"]
    F["Data Quality and Integrity Auditing"]
    G["Feature Engineering"]
    H["Feature Variants A / B / C"]
    I["Isolation Forest"]
    J["Anomaly Candidate Results"]
    K["Experimental Analysis"]
    L["Aggregated Research Reports"]

    A --> B
    B --> C
    C --> D
    D --> E
    E --> F
    F --> G
    G --> H
    H --> I
    I --> J
    J --> K
    K --> L
```

The diagram represents the implemented experimental workflow. It does not imply that every component of the proposed future hybrid architecture has already been deployed.

## 4. Component Architecture

### 4.1 Network Monitoring Layer

**Technology:** Suricata 8.0.8

Suricata is used to observe network traffic and generate structured network events.

The experimental configuration uses:

- Kali Linux as the research environment.
- The `eth0` network interface in the current virtual machine setup.
- AF_PACKET for packet capture.
- EVE JSON as the event output format.

Relevant output:

```text
/var/log/suricata/eve.json
```

Suricata provides the network telemetry used by subsequent processing stages.

### 4.2 Event Processing Layer

**Main module:** `src/event_processor.py`

This layer reads and processes Suricata events, particularly network-flow records.

Its responsibilities include:

- Reading EVE JSON events.
- Extracting relevant flow information.
- Processing network-flow metadata.
- Producing structured data for subsequent analysis.

Supporting modules include:

- `src/suricata_reader.py`
- `src/data_quality.py`
- `src/dataset_audit.py`

### 4.3 Correlation and Data Quality Layer

This layer establishes traceability between controlled experiments and the network flows observed by Suricata.

Main modules:

- `src/correlate_session03.py`
- `src/correlate_session04.py`
- `src/audit_session03_correlation.py`
- `src/audit_session04_correlation.py`
- `src/audit_flow_identity.py`

Correlation uses experiment metadata and network telemetry to associate each controlled HTTP experiment with its corresponding flow.

Data integrity checks include:

- Experiment-to-flow matching.
- Unique flow identity verification.
- Timestamp consistency.
- HTTP request success verification.
- Network feature completeness.
- Detection of missing or invalid values.

Flow identifiers and experiment metadata are retained for traceability. They are not used as model input features.

### 4.4 Feature Engineering Layer

This layer converts correlated network-flow information into numerical feature matrices.

Main modules:

- `src/feature_builder.py`
- `src/build_feature_variants.py`
- `src/build_session03_feature_variants.py`
- `src/build_session04_feature_variants.py`
- `src/combine_controlled_feature_variants.py`

Three feature representations are investigated:

**Variant A — Directional traffic volume**

- `bytes_to_server`
- `bytes_to_client`
- `packets_to_server`
- `packets_to_client`

**Variant B — Duration and packet characteristics**

- `duration_seconds_exact`
- `mean_packet_size`
- `total_packets`

**Variant C — Directional balance and traffic characteristics**

- `duration_seconds_exact`
- `total_packets`
- `byte_direction_balance`
- `packet_direction_balance`

Each feature representation is evaluated separately to investigate the effect of feature selection on anomaly detection behavior.

### 4.5 Anomaly Detection Layer

**Algorithm:** Isolation Forest

Main module:

`src/train_isolation_forest.py`

Additional experimental modules:

- `src/run_controlled_33_variant_experiments.py`
- `src/run_session04_repeat_holdout.py`
- `src/run_cross_session_experiments.py`

Isolation Forest is used as an unsupervised anomaly detection method.

The model identifies observations that differ from the learned reference distribution.

Its output is interpreted as an anomaly candidate rather than a confirmed intrusion.

### 4.6 Experimental Analysis Layer

This layer evaluates model behavior and investigates the characteristics of anomaly candidates.

Main modules:

| Module | Responsibility |
|---|---|
| `run_session03_experiments.py` | Session 03 controlled experiments |
| `run_session04_experiments.py` | Session 04 controlled experiments |
| `run_controlled_33_variant_experiments.py` | Initial combined controlled-data evaluation |
| `run_session04_repeat_holdout.py` | Five-fold repeat-index holdout |
| `run_cross_session_experiments.py` | Cross-session evaluation |
| `audit_session04_repeat_consensus.py` | Prediction consensus analysis |
| `explain_session04_anomalies.py` | Feature deviation analysis |
| `perturb_session04_anomaly_features.py` | Local feature perturbation analysis |

The analysis distinguishes model behavior from verified malicious activity.

## 5. Data Flow and Storage

The current local data organization is:

```text
data/
├── raw/
│   ├── Suricata EVE JSON files
│   └── Controlled experiment manifests
│
└── processed/
    ├── Correlated flow datasets
    ├── Feature matrices
    ├── Model evaluation outputs
    └── Cross-session analysis outputs
```

Aggregated research summaries approved for publication are stored separately:

```text
reports/
├── cross_session/
│   └── cross_session_summary.csv
│
└── session04/
    ├── session04_feature_perturbation_summary.csv
    ├── session04_repeat_feature_deviation_summary.csv
    └── session04_repeat_holdout_summary.csv
```

Raw network captures, detailed flow records, and potentially sensitive metadata are not included in the public repository.

## 6. Experimental Evaluation Architecture

The current implementation uses two controlled experimental sessions.

### Session 03

- 10 controlled HTTP experiments.
- 3 HEAD requests.
- 4 GET requests.
- 3 POST requests.

### Session 04

- 40 controlled HTTP experiments.
- 8 activity groups.
- 5 repetitions per activity group.

Evaluation methods include:

- Cross-session evaluation in both directions.
- Five-fold repeat-index holdout.
- Consensus across feature variants.
- Feature deviation analysis.
- Local feature perturbation analysis.

These experiments investigate the behavior and stability of anomaly candidates under controlled conditions.

They do not establish real-world attack detection performance because independently verified normal/attack labels are not available for these datasets.

## 7. Security and Privacy Considerations

The research environment is designed for authorized testing and controlled traffic observation.

The following information should remain local unless appropriately reviewed and anonymized:

- Raw packet captures.
- Suricata EVE JSON files.
- Detailed network-flow records.
- Local IP addresses.
- Experiment identifiers that could expose sensitive metadata.
- Credentials, access tokens, and private configuration files.

The repository uses `.gitignore` to exclude raw data, processed datasets, local logs, virtual environments, and sensitive key files.

## 8. Planned Architecture Extensions

The longer-term HAA-Sec research direction includes additional components.

### 8.1 LLM-Assisted Security Analysis

A future LLM component may support:

- Alert explanation.
- Contextual security analysis.
- Summarization of network events.
- Analyst assistance during alert triage.

This component has not yet been integrated into the current experimental pipeline.

### 8.2 Human-in-the-Loop Response

A future response layer may allow security analysts to review, approve, or reject proposed response actions.

Automated blocking or response should not be assumed to exist in the current implementation.

### 8.3 Integrated Hybrid Defense

Future work will investigate how signature-based detection, statistical anomaly detection, machine learning, and LLM-assisted analysis can be combined in a unified security workflow.

## 9. Current Implementation Status

| Component | Status |
|---|---|
| Suricata telemetry collection | Implemented in the experimental environment |
| EVE JSON event processing | Implemented |
| Flow correlation | Implemented for controlled sessions |
| Data quality and integrity auditing | Implemented |
| Feature engineering | Implemented |
| Isolation Forest anomaly detection | Implemented |
| Cross-session evaluation | Implemented |
| Repeat-index holdout | Implemented |
| Consensus analysis | Implemented |
| Feature deviation analysis | Implemented |
| Local feature perturbation | Implemented |
| LLM-assisted alert analysis | Planned |
| Automated incident response | Planned |

---

**Project:** HAA-Sec — Hybrid AI-Assisted Security

**Repository:** https://github.com/hauhhuynhh-alt/HAA-Sec
