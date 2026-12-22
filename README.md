# SIEM Log Generator

A lightweight Python script that creates **synthetic security-event records** for practising log ingestion, SIEM searches, dashboards and detection logic.

The generated data is intended for lab use. It is not collected from real endpoints, does not represent live attacker activity, and should never be presented as evidence of a real incident.

## Features

- Generates sample authentication, Windows/Sysmon, execution, network, endpoint, cloud and email-security events.
- Writes a general JSON export and a CSV export.
- Writes additional Wazuh-oriented and Microsoft Sentinel-oriented JSON exports for field-mapping practice.
- Includes event metadata such as timestamps, host/user fields, severity labels and selected MITRE ATT&CK technique IDs.
- Uses Python's standard library; no third-party package is required to run the current generator.

## Current sample data

The committed JSON sample currently contains:

| Measure | Value |
|---|---:|
| Generated records | 1,980 |
| Distinct event types | 33 |
| Distinct MITRE ATT&CK IDs present | 23 |

The existing output filenames contain the legacy string `3000` (for example, `praharsh_siem_logs_3000.json`). That string is part of the filename; it does **not** describe the current record count.

## Quick start

**Requirements:** Python 3.8 or later.

```bash
git clone https://github.com/praharshkumar23/SIEM-Log-Generator.git
cd SIEM-Log-Generator

python generate_logs.py
```

The script creates the `output/` directory when needed and writes four files:

| Output | Use |
|---|---|
| `output/praharsh_siem_logs_3000.json` | General JSON records |
| `output/praharsh_siem_logs_3000.csv` | CSV import and spreadsheet review |
| `output/praharsh_siem_logs_wazuh.json` | Wazuh-oriented event structure for lab mapping |
| `output/praharsh_siem_logs_sentinel.json` | Sentinel-oriented fields for lab mapping |

The script writes JSON and CSV in the same run. The separate `convert_to_csv.py` file is a simple conversion utility for the JSON export.

## Using the data in a SIEM

Choose the format that best fits your lab, then verify parsing before building detections.

| Platform | Suggested starting point |
|---|---|
| Splunk | Import the CSV or general JSON into a dedicated test index; inspect field extraction before writing SPL |
| Elastic Stack | Ingest the general JSON and check timestamp and field mappings in Kibana |
| Wazuh | Review the Wazuh-oriented JSON and validate the expected decoder/rule path in a test environment |
| Microsoft Sentinel | Use the Sentinel-oriented fields as a mapping reference; configure a supported Azure Monitor Logs ingestion path for your workspace before querying with KQL |

These exports are **SIEM-oriented sample formats**, not a guarantee of direct, native ingestion into every platform. Follow the current vendor documentation for the ingestion method and schema supported by your deployment. Do not use the Log Analytics query API as an ingestion endpoint.

For detailed examples and platform-specific notes, see the [Usage Guide](USAGE.md). For investigation exercises, see [Attack Scenarios](docs/ATTACK_SCENARIOS.md) and the [Splunk Dashboard Guide](docs/SPLUNK_DASHBOARD_GUIDE.md).

## Data and detection caveats

- Events are synthetic and generated using randomized values and timestamps.
- A technique label is metadata for learning and search practice; it does not prove that a real attack occurred.
- Severity values and event descriptions are illustrative. Tune alert logic against both suspicious and benign examples.
- The generated records are not guaranteed to match the complete native schema of Windows Event Logs, Sysmon, Wazuh or Microsoft Sentinel.
- Validate timestamps, field mappings, event counts and detection logic in your own test index before using the data in a demonstration.

## Repository structure

```text
.
├── generate_logs.py
├── convert_to_csv.py
├── requirements.txt
├── USAGE.md
├── docs/
│   ├── ATTACK_SCENARIOS.md
│   ├── SPLUNK_DASHBOARD_GUIDE.md
│   └── ENTERPRISE_SOC_DASHBOARDS.md
└── output/
    ├── praharsh_siem_logs_3000.json
    ├── praharsh_siem_logs_3000.csv
    ├── praharsh_siem_logs_wazuh.json
    └── praharsh_siem_logs_sentinel.json
```

## Maintainer

Maintained by [Praharsh Kumar](https://github.com/praharshkumar23) as a personal SOC learning utility.
