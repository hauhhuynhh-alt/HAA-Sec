# HAA-Sec Data Pipeline

## 1. Overview

This document describes the data processing pipeline implemented in HAA-Sec, from Suricata EVE JSON collection to network-flow feature matrix generation.

The pipeline is designed to maintain traceability between controlled network experiments and their corresponding Suricata network-flow events while keeping experiment metadata separate from machine-learning input features.

The documented workflow focuses on Session 04, which contains 40 controlled HTTP experiments.

The main processing stages are:

1. Suricata event collection.
2. EVE JSON parsing.
3. Network-flow feature extraction.
4. Experiment-to-flow correlation.
5. Data quality and integrity validation.
6. Feature engineering.
7. Feature matrix generation.
8. Metadata and result storage.

## 2. Pipeline Architecture

```mermaid
flowchart TD
    A["Controlled HTTP Experiments"]
    B["Experiment Manifest"]
    C["Suricata Network Monitoring"]
    D["EVE JSON Events"]
    E["EVE JSON Parsing"]
    F["TLS Event Selection"]
    G["Exact flow_id Correlation"]
    H["Flow Interval Validation"]
    I["Correlation Dataset"]
    J["Data Integrity Validation"]
    K["Feature Engineering"]
    L["Feature Variant A"]
    M["Feature Variant B"]
    N["Feature Variant C"]
    O["Feature Matrices"]
    P["Experiment Metadata Manifest"]
    Q["Audit Reports"]

    A --> B
    A --> C
    C --> D
    D --> E
    B --> G
    E --> F
    F --> G
    G --> H
    H --> I
    I --> J
    J --> K
    K --> L
    K --> M
    K --> N
    L --> O
    M --> O
    N --> O
    K --> P
    O --> Q
```

The experiment manifest and Suricata telemetry serve different purposes:

- The manifest records the controlled HTTP experiment and its execution metadata.
- Suricata EVE JSON records network events observed by the monitoring component.
- Correlation associates the two sources using TLS timing and the Suricata `flow_id`.

## 3. Suricata Event Collection

### 3.1 Event Source

Suricata produces structured events in EVE JSON format.

The default event file used by the current environment is:

```text
/var/log/suricata/eve.json
```

The experimental configuration uses Suricata 8.0.8 and the AF_PACKET capture method on the `eth0` interface.

### 3.2 EVE JSON Event Reader

**Module:** `src/suricata_reader.py`

The event reader processes the EVE JSON file line by line.

Its responsibilities include:

- Reading individual JSON event records.
- Counting events by event type.
- Detecting invalid JSON lines.
- Extracting alert metadata.
- Reporting the total number of processed events.

The reader maintains an event counter and an invalid-line counter.

Alert information collected by the reader includes:

- Timestamp.
- Source and destination IP addresses.
- Protocol.
- Alert signature.
- Severity.

These alert fields are used for local inspection. They are not part of the Session 04 numerical feature matrix.

## 4. Network-Flow Event Processing

**Module:** `src/event_processor.py`

### 4.1 Input and Output

Default input:

```text
/var/log/suricata/eve.json
```

Default output:

```text
data/processed/flow_features.csv
```

The processor reads EVE JSON records line by line and selects events whose:

```python
event_type == "flow"
```

Invalid JSON records and invalid FLOW events are counted separately.

Only FLOW events that pass the required numerical validation are exported.

### 4.2 Extracted Network Information

The event processor extracts the following categories of information:

| Category | Fields |
|---|---|
| Event metadata | Timestamp, protocol, application protocol, IP version |
| Port information | Source port, destination port |
| Connection duration | Duration in seconds |
| Directional traffic | Packets and bytes to server/client |
| Traffic totals | Total packets and total bytes |
| Traffic rates | Packets per second and bytes per second |
| Flow state | Flow state, flow reason, alert status, transaction count |
| TCP information | TCP state and TCP flags |

The FLOW feature output does not include source and destination IP address columns.

### 4.3 Duration Calculation

The processor first attempts to calculate duration using the FLOW start and end timestamps:

$$
D = t_{\text{end}} - t_{\text{start}}
$$

If a valid non-negative interval is unavailable, it attempts to use Suricata's `flow.age` value.

Invalid or unavailable duration values are represented as missing values.

### 4.4 Traffic Aggregation

The total number of packets is calculated as:

$$
P_{\text{total}} =
P_{\text{server}} + P_{\text{client}}
$$

The total number of bytes is:

$$
B_{\text{total}} =
B_{\text{server}} + B_{\text{client}}
$$

Where:

- \(P_{\text{server}}\): Packets to server.
- \(P_{\text{client}}\): Packets to client.
- \(B_{\text{server}}\): Bytes to server.
- \(B_{\text{client}}\): Bytes to client.

### 4.5 Traffic Rates

When the calculated duration is greater than zero:

$$
PPS = \frac{P_{\text{total}}}{D}
$$

$$
BPS = \frac{B_{\text{total}}}{D}
$$

If duration is zero or unavailable, the corresponding rate features are left missing.

### 4.6 TCP Flag Extraction

The processor decodes the hexadecimal TCP flags value using the corresponding TCP bit masks.

The extracted flags include:

- SYN
- ACK
- FIN
- RST
- PSH
- URG

A flag is represented as 1 when its bit is set and 0 otherwise.

If the TCP flag field is unavailable or invalid, the decoded values are represented as missing.

## 5. Controlled Experiment Manifest

The controlled HTTP experiment manifest provides metadata for tracing individual requests.

For Session 04, the manifest contains 40 successful experiments.

Relevant metadata includes:

| Field | Description |
|---|---|
| `experiment_id` | Unique experiment identifier |
| `sequence_index` | Position in the execution sequence |
| `repeat_index` | Repetition index |
| `http_method` | HTTP request method |
| `url` | Requested endpoint |
| `expected_payload_bytes` | Expected POST payload size |
| `started_at_utc` | Experiment start timestamp |
| `finished_at_utc` | Experiment completion timestamp |
| `elapsed_seconds` | Application-level elapsed time |
| `http_status` | HTTP response status |
| `uploaded_bytes` | Application-level uploaded bytes |
| `downloaded_bytes` | Application-level downloaded bytes |
| `success` | Experiment success indicator |

The manifest is retained separately from numerical network-flow features.

## 6. Experiment-to-Flow Correlation

**Module:** `src/correlate_session04.py`

### 6.1 Correlation Inputs

The Session 04 correlation process uses:

1. The controlled experiment manifest.
2. Suricata EVE JSON events.

The script reads the expected experiment and EVE files from the configured paths in its source code.

The current implementation uses session-specific input filenames. These paths must be reviewed when processing a different capture session.

### 6.2 Timestamp Normalization

Timestamps are parsed as ISO 8601 values.

Timezone information is required, and parsed timestamps are normalized to UTC.

### 6.3 TLS Event Selection

TLS events are selected using:

```text
event_type = tls
SNI = httpbin.org
```

The TLS event timestamp must fall within the experiment interval, allowing a one-second tolerance on both sides.

For an experiment with start time \(t_s\) and finish time \(t_f\), a TLS event is considered a candidate when:

$$
t_s - 1s \leq t_{\text{TLS}} \leq t_f + 1s
$$

The TLS timestamp is used to identify the corresponding HTTP experiment.

### 6.4 Exact FLOW Identification

After selecting a TLS event, the correlation process retrieves its Suricata `flow_id`.

The exact identifier is then used to locate the corresponding FLOW event.

The correlation process also verifies that:

- The TLS event has a valid `flow_id`.
- The FLOW event exists.
- A FLOW identifier has not already been assigned to another experiment.
- The FLOW event contains valid start and end timestamps.

The FLOW event is not selected solely by its top-level event timestamp.

This is important because Suricata may emit FLOW events after the underlying connection has ended.

### 6.5 FLOW Interval Validation

The FLOW interval is compared with the HTTP experiment interval.

A one-second tolerance is applied to the request interval.

The FLOW is considered temporally overlapping when:

$$
t_{\text{flow,start}} \leq t_{\text{request,end}} + 1s
$$

and

$$
t_{\text{flow,end}} \geq t_{\text{request,start}} - 1s
$$

A successful correlation receives:

```text
matched_unique
```

Other possible statuses include:

- `unmatched`
- `ambiguous`
- `flow_event_missing`
- `duplicate_flow_assignment`
- `flow_interval_missing`
- `invalid_flow_interval`
- `flow_time_outside_request`

These statuses are retained for auditing rather than silently treating every candidate as a valid match.

### 6.6 Correlation Outputs

The Session 04 correlation process generates:

```text
data/processed/session04_experiment_flow_correlation.csv
data/processed/session04_correlation_report.txt
```

The correlation CSV contains experiment metadata, selected TLS information, FLOW identity, flow interval information, directional packet and byte counters, and correlation status.

## 7. Data Integrity Validation

The correlation and feature engineering stages perform multiple validation checks.

### 7.1 Experiment Integrity

Session 04 is expected to contain:

- Exactly 40 experiments.
- 40 unique experiment identifiers.
- Successful HTTP requests.
- 40 uniquely assigned FLOW identifiers.

### 7.2 Correlation Integrity

The feature builder checks that:

- Every experiment is uniquely matched.
- `experiment_id` is not missing or duplicated.
- `flow_id` is not missing or duplicated.
- Each sample has exactly one candidate FLOW.
- The candidate FLOW identifier matches the selected FLOW identifier.
- The SNI is `httpbin.org`.

### 7.3 HTTP Validation

The expected HTTP method distribution is:

| Method | Expected samples |
|---|---:|
| GET | 20 |
| POST | 15 |
| HEAD | 5 |
| **Total** | **40** |

Additional checks include:

**HEAD**

Expected uploaded and downloaded application payload bytes must both equal zero.

**GET**

- Uploaded body bytes must equal zero.
- The expected response size is extracted from the `/bytes/{size}` URL.
- Downloaded bytes must match the expected URL size.

**POST**

- `expected_payload_bytes` must be present.
- Uploaded bytes must match the expected payload size.

All HTTP responses must have status 200.

### 7.4 Network Feature Validation

The following features are converted to numeric values and checked:

- Exact duration.
- Packets to server.
- Packets to client.
- Bytes to server.
- Bytes to client.

The validation requires:

- No missing or infinite values.
- No negative network values.
- Positive total packet count.
- Positive total byte count.

## 8. Feature Engineering

**Module:** `src/build_session04_feature_variants.py`

Feature engineering begins only after correlation and HTTP validation checks are completed.

### 8.1 Derived Features

The feature builder calculates four derived features.

**Total packets**

$$
P_{\text{total}} =
P_{\text{server}} + P_{\text{client}}
$$

**Total bytes**

$$
B_{\text{total}} =
B_{\text{server}} + B_{\text{client}}
$$

**Mean packet size**

$$
MPS = \frac{B_{\text{total}}}{P_{\text{total}}}
$$

**Packet direction balance**

$$
PDB =
\frac{P_{\text{server}}-P_{\text{client}}}
{P_{\text{total}}}
$$

**Byte direction balance**

$$
BDB =
\frac{B_{\text{server}}-B_{\text{client}}}
{B_{\text{total}}}
$$

These directional balance features describe the relative difference between traffic transmitted to the server and traffic transmitted to the client.

### 8.2 Feature Variant A

Variant A represents directional traffic volume.

| Feature | Description |
|---|---|
| `packets_to_server` | Packets transmitted to server |
| `packets_to_client` | Packets transmitted to client |
| `bytes_to_server` | Bytes transmitted to server |
| `bytes_to_client` | Bytes transmitted to client |

Feature count: **4**

### 8.3 Feature Variant B

Variant B represents connection duration and packet characteristics.

| Feature | Description |
|---|---|
| `duration_seconds_exact` | FLOW duration in seconds |
| `total_packets` | Total packets in both directions |
| `mean_packet_size` | Average bytes per packet |

Feature count: **3**

### 8.4 Feature Variant C

Variant C represents duration, traffic volume, and directional balance.

| Feature | Description |
|---|---|
| `duration_seconds_exact` | FLOW duration in seconds |
| `total_packets` | Total packets in both directions |
| `packet_direction_balance` | Directional packet balance |
| `byte_direction_balance` | Directional byte balance |

Feature count: **4**

### 8.5 Feature Matrix Validation

Each feature variant is checked for:

- Missing values.
- Infinite values.
- Constant features.
- Correct sample count.
- Correct column selection.

Pearson and Spearman correlations are also calculated to inspect relationships between features.

Feature rows are retained even when duplicate numerical vectors exist.

This preserves all controlled experimental repetitions and avoids silently removing observations.

## 9. Metadata Separation

A dedicated manifest is generated independently of the feature matrices.

The Session 04 manifest contains:

- `row_index`
- `flow_id`
- `session_id`
- `source_file`
- `review_group`
- `experiment_id`
- `sequence_index`
- `repeat_index`
- HTTP request metadata
- HTTP response metadata
- TLS metadata
- FLOW timestamps
- Correlation metadata

The manifest allows each numerical feature row to be traced back to its controlled experiment and corresponding network-flow event.

The following information is not included as model input features:

- `experiment_id`
- `flow_id`
- HTTP method
- URL
- Payload size
- Sequence index
- Repeat index
- Timestamp metadata

These fields are used for traceability, grouping, correlation, and experimental auditing.

## 10. Generated Feature Matrices

The Session 04 feature builder produces:

```text
data/processed/
├── session04_feature_matrix_variant_A.csv
├── session04_feature_matrix_variant_B.csv
├── session04_feature_matrix_variant_C.csv
├── session04_controlled_baseline_manifest.csv
└── session04_feature_variants_audit.txt
```

Expected dimensions:

| Output | Rows | Features |
|---|---:|---:|
| Variant A | 40 | 4 |
| Variant B | 40 | 3 |
| Variant C | 40 | 4 |
| Manifest | 40 | Metadata fields |

No Isolation Forest model is trained during this feature matrix generation stage.

Model training and evaluation are performed by separate experimental modules.

## 11. Reproducibility and Data Integrity

The pipeline retains experiment identifiers and FLOW identifiers to support traceability.

For Session 04, the correlation audit verifies unique experiment-to-flow matching and temporal overlap.

The feature builder independently verifies the consistency of:

- Experiment identifiers.
- FLOW identifiers.
- Manifest row order.
- Feature matrix row order.

The processed datasets and detailed correlation records remain local.

Only selected aggregated research summaries are published under the repository's `reports/` directory.

## 12. Data Privacy

Network-flow telemetry can contain identifying or operational information.

The following files should not be published without review:

- Raw EVE JSON logs.
- Packet captures.
- Detailed flow correlation CSV files.
- Raw experiment manifests.
- Detailed model prediction records.
- Files containing IP addresses, timestamps, URLs, or local network metadata.

HAA-Sec uses `.gitignore` to exclude local raw and processed data.

The public repository contains source code and selected aggregated results rather than complete raw network captures.

## 13. Current Implementation Scope

The pipeline documented here covers the implemented data collection, processing, correlation, validation, and feature engineering stages.

The following components are implemented:

- Suricata EVE JSON reading.
- FLOW event processing.
- Directional traffic feature extraction.
- Controlled experiment correlation.
- Session 04 integrity auditing.
- Feature engineering for variants A, B, and C.
- Separate experiment metadata manifest generation.

Isolation Forest training, cross-session evaluation, repeat-index holdout, consensus, feature deviation analysis, and perturbation analysis are performed by separate modules documented in the project README and experimental methodology documentation.

---

**Project:** HAA-Sec — Hybrid AI-Assisted Security

**Repository:** https://github.com/hauhhuynhh-alt/HAA-Sec
