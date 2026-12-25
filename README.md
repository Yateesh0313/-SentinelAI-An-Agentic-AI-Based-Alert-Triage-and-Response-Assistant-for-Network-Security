# 🛡️ SentinelAI

**An Agentic AI-Based Alert Triage & Response Assistant for Network Security**

[![CI – Test Suite](https://github.com/Yateesh0313/-SentinelAI-An-Agentic-AI-Based-Alert-Triage-and-Response-Assistant-for-Network-Security/actions/workflows/ci.yml/badge.svg)](https://github.com/Yateesh0313/-SentinelAI-An-Agentic-AI-Based-Alert-Triage-and-Response-Assistant-for-Network-Security/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Next.js 16](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs)](https://nextjs.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![LangGraph](https://img.shields.io/badge/Agentic%20AI-LangGraph%20%2B%20Groq-FF6F00?logo=langchain&logoColor=white)](https://langchain-ai.github.io/langgraph/)
[![Pytest](https://img.shields.io/badge/Tests-115%20Passed-success?logo=pytest&logoColor=white)](tests/)

> SentinelAI autonomously triages network intrusion alerts using an agentic AI pipeline—detecting anomalies across benchmark datasets, live Wi-Fi/Hotspot packet streams, Suricata 7.0 IDS, a TCP honeypot, and external webhook ingestion; enriching every event with GeoIP/local-subnet context, AbuseIPDB reputation, YARA signatures, and MITRE ATT&CK mappings; then presenting risk-scored alerts with plain-English explanations to SOC analysts for human-in-the-loop approval.

**Basaveshwar Engineering College (Autonomous), Bagalkote**  
**Department of Computer Science & Engineering | Final Year B.E. Major Project | VTU 2027**  
📄 **Academic Documentation**: [Project Synopsis (Markdown)](docs/SentinelAI_Project_Synopsis_Updated.md) • [Project Synopsis (PDF)](docs/SentinelAI_Project_Synopsis_Updated.pdf) • [Team Contributions Matrix](TEAM_CONTRIBUTIONS.md)

---

## 📋 Problem Statement

Modern Security Operations Centers (SOCs) face an unsustainable influx of alerts:

- **11,000 alerts/day** hit the average SOC; analysts can only investigate a fraction (Devo, 2022 *SOC Performance Report*).
- **45% to 80% of daily alerts are false positives** (Ponemon Institute, *The Cost of Malware Containment*).
- **SOC analyst burnout exceeds 65%**, directly caused by alert fatigue (SANS 2023 *SOC Survey*).
- **Mean Time to Detect (MTTD)** a breach is **204 days** and Mean Time to Contain (MTTC) is **73 days** (IBM, *Cost of a Data Breach Report*).

Manual triage is the bottleneck. SentinelAI automates the initial 90% of investigation—detection, feature mapping, threat intelligence enrichment, LLM reasoning (with deterministic heuristic fallback), and risk scoring—surfacing decision-ready incidents to human analysts to approve, reject, investigate, or mark false positive with full auditability.

---

## 🔄 Complete End-to-End System Workflow

The diagram below illustrates how events flow through all six ingestion paths, normalization, dual/multi-model ML detection, GeoIP & threat intelligence enrichment, LangGraph agentic reasoning with automatic fallback, risk scoring, and human-in-the-loop governance:

```mermaid
flowchart TD
    %% INGESTION
    subgraph S1["1. Multi-Channel Ingestion Layer"]
        A1["Replay Engine<br/>(NSL-KDD KDDTest+)"]
        A2["Multi-Schema CSV Upload<br/>(NSL-KDD / CICIDS2017 / UNSW-NB15)"]
        A3["Live Scapy Sniffer<br/>(Wi-Fi / Hotspot / Ethernet)"]
        A4["Suricata 7.0 IDS<br/>(Live IPv4 & PCAP Replay)"]
        A5["TCP Honeypot Listener<br/>(0.0.0.0:8899 Decoy)"]
        A6["External Threat Ingest API<br/>(POST /alerts/ingest)"]
    end

    %% ADAPTER & NORMALIZATION
    subgraph S2["2. Validation & Feature Extraction"]
        B1["Dataset Adapter & Schemas<br/>(Case-Insensitive Mapping)"]
        B2["LiveConnectionTracker<br/>(Bidirectional 5-Tuple & 6s Flush)"]
        B3["Display Metadata Frame<br/>(Real/Simulated IPs, Ports)"]
        B4["Clean Feature Matrix<br/>(41 Features / Identifiers Dropped)"]
    end

    %% ML INFERENCE
    subgraph S3["3. ML & Signature Detection Engine"]
        C1{"Ingestion Path?"}
        C2["NSL-KDD / CIC / Live Pipeline<br/>(Scaler + OHE → 122 dims)"]
        C3["XGBoost / Random Forest<br/>(classical_baseline / classical_rf)"]
        C4["UNSW-NB15 Shared Pipeline<br/>(41 features)"]
        C5["UNSW XGBoost Model<br/>(unsw_nb15_xgb.joblib)"]
        C6["Suricata / Honeypot<br/>(Always Flagged → Skip ML)"]
    end

    %% ENRICHMENT
    subgraph S4["4. Threat Intel & Enrichment (Normal + Anomaly)"]
        D1["YARA Signatures Engine<br/>(rules.yar)"]
        D2["GeoIP + Local-Subnet & AbuseIPDB<br/>(Single + Batch /batch Pre-Warm)"]
        D3["MITRE ATT&CK Mapper<br/>(Technique IDs & Tactics)"]
    end

    %% AGENTIC AI
    subgraph S5["5. Agentic AI Pipeline (LangGraph + Fallback)"]
        E1["Triage Node<br/>(Plain-English Explanation)"]
        E2["Severity Node<br/>(Low / Medium / High / Critical)"]
        E3["Response Node<br/>(Recommended SOC Action)"]
        E4["Heuristic Triage Fallback<br/>(Auto on Groq 429 / Offline)"]
    end

    %% RISK & STORAGE
    subgraph S6["6. Risk Engine & Persistence"]
        F1["5-Signal Risk Formula<br/>(Weighted 0–100 Score)"]
        F2["MongoDB Event Store<br/>(Atomic State Transitions)"]
        F3["FastAPI WebSocket Server<br/>(/ws Real-Time Stream)"]
    end

    %% DASHBOARD & HITL
    subgraph S7["7. SOC Analyst Operations (HITL)"]
        G1["Interactive Dashboard<br/>(Next.js 16 + Charts + Threat Map)"]
        G2["One-Click Actions<br/>(Approve / Investigate / Reject / FP)"]
        G3["Double-Approval Guard<br/>(Audit Trail & 409 Conflict Guard)"]
    end

    A1 --> B1
    A2 --> B1
    A3 -->|"Npcap Raw Packets"| B2
    A4 -->|"eve.json Alerts"| C6
    A5 -->|"Decoy Payload Probe"| C6
    A6 -->|"Preset / Raw Event"| B4

    B1 --> B3
    B1 --> B4
    B2 --> B3
    B2 --> B4

    B4 --> C1
    C1 -->|"NSL / CIC / Live / API"| C2 --> C3
    C1 -->|"UNSW-NB15"| C4 --> C5

    C3 -->|"Anomaly or Normal"| D1
    C5 -->|"Anomaly or Normal"| D1
    C6 --> D1

    D1 --> D2 --> D3
    D3 -->|"Flagged Threat"| E1 --> E2 --> E3 --> F1
    E1 -.->|"LLM Unavailable / 429"| E4 --> F1
    D3 -.->|"Normal Event (GeoIP Stream)"| F3
    F1 --> F2 --> F3 --> G1
    B3 -.->|"Preserve Real IP"| G1
    G1 --> G2 --> G3 -->|"Atomic Update"| F2

    classDef ing fill:#1e293b,stroke:#3b82f6,color:#fff;
    classDef adp fill:#0f172a,stroke:#06b6d4,color:#fff;
    classDef ml fill:#1e1b4b,stroke:#6366f1,color:#fff;
    classDef ti fill:#2e1065,stroke:#a855f7,color:#fff;
    classDef ai fill:#3b0764,stroke:#ec4899,color:#fff;
    classDef rsk fill:#14532d,stroke:#22c55e,color:#fff;
    classDef soc fill:#7f1d1d,stroke:#ef4444,color:#fff;

    class A1,A2,A3,A4,A5,A6 ing;
    class B1,B2,B3,B4 adp;
    class C1,C2,C3,C4,C5,C6 ml;
    class D1,D2,D3 ti;
    class E1,E2,E3,E4 ai;
    class F1,F2,F3 rsk;
    class G1,G2,G3 soc;
```

---

## ⚙️ Detailed Flow of Each Stage

### 1. Six Parallel Ingestion Pipelines
1. **Multi-Schema Dataset Upload (`/dataset/upload`)**: Supports **NSL-KDD** (41 columns), **CICIDS2017** (80+ flow headers), **UNSW-NB15 Full-File Layout** (49 columns preserving `srcip`, `dstip`, `sport`, `dsport`, `attack_cat`), and **UNSW-NB15 Training-Set Layout** (45 columns). Pre-warms GeoIP in batches via `ip-api.com/batch` for both flagged anomalies and normal traffic.
2. **Live Packet Sniffer (`/live/start` via Scapy + Npcap)**: Captures live IPv4 TCP/UDP/ICMP flows across Wi-Fi, Ethernet, or Windows Mobile Hotspot (`Microsoft Wi-Fi Direct Virtual Adapter`). `LiveConnectionTracker` aggregates bidirectional 5-tuples, skips orphan mid-stream `RST`/`FIN+ACK` teardowns from pre-existing sockets, separates `REJ` (`rerror_rate`) from `S0` (`serror_rate`), flushes half-open `S0`/ICMP/UDP flows after 6s (idle timeout 15s), and runs XGBoost + YARA in real time.
3. **Suricata 7.0 IDS (`/suricata/start`)**: Automatically resolves Windows friendly adapter names (e.g., `Wi-Fi`) to their IPv4 addresses—or accepts an explicit IPv4 bind address (`10.175.70.180`, `192.168.137.1`)—to load 47 Emerging Threats rule files (47,887 signatures) and tail `eve.json`.
4. **TCP Honeypot (`0.0.0.0:8899` via `/honeypot/start`)**: `HoneypotListener` ([ml/honeypot/listener.py](ml/honeypot/listener.py)) defaults safely to `127.0.0.1` standalone, while `POST /honeypot/start` passes `host="0.0.0.0"` by default (overridable via `?host=127.0.0.1`) so external LAN/Hotspot/phone devices can be caught directly when probing decoy port `8899`, logging payloads (`honeypot_events.json` / MongoDB) and skipping ML directly to triage.
5. **External Threat & Device Ingestion (`POST /alerts/ingest` + `GET /network/host-info`)**: Discovers host LAN/Hotspot IPs and accepts custom remote source IPs and attack presets (`port_scan`, `syn_flood`, `brute_force`, `exfiltration`, `privilege_escalation`, `c2_beacon`) from external scripts, SIEMs, or the dashboard's **External Attack / Simulate** modal.
6. **Benchmark Replay (`/replay/start`)**: Streams `KDDTest+` flows over WebSocket with GeoIP enrichment on both anomalous and normal rows.

### 2. Multi-Model ML & Signature Detection Engine
| Model / Engine | Artifact | Scope & Saved Benchmark Metrics |
|---|---|---|
| **XGBoost (Baseline)** | `ml/results/classical_baseline_model.joblib` | NSL-KDD / CICIDS2017 / Live Sniffer (122 OHE+scaled features) — Accuracy **79.64%**, Precision **96.90%**, Recall **66.35%**, F1 **78.77%** (CV Mean **99.91%**) |
| **Random Forest** | `ml/results/classical_rf_model.joblib` | Alternate NSL-KDD / Upload classifier — Accuracy **76.69%**, Precision **96.79%**, Recall **61.07%**, F1 **74.89%** (CV Mean **99.84%**) |
| **UNSW-NB15 XGBoost** | `ml/results/unsw_nb15_xgb.joblib` | Dual-layout UNSW-NB15 pipeline (41 shared features without `rate`) — Accuracy **97.50%**, Precision **98.36%**, Recall **97.08%**, F1 **97.71%** |
| **Quantum VQC (R&D)** | `ml/results/quantum_metrics.json` | 4-qubit PennyLane VQC experimental benchmark — Accuracy **62.14%**, Precision **95.19%**, Recall **35.28%**, F1 **51.48%** |
| **YARA Signatures** | `ml/signatures/rules.yar` | Scans serialized NSL-KDD fields (`SYN_Flood_Pattern`, `Multi_Host_Reconnaissance`, `SSH_Brute_Force`, `Telnet_Root_Access`, `Large_Outbound_Transfer`, `ICMP_Unusual_Bytes`, `FTP_Failed_Connection`, `HTTP_Privilege_Escalation`) |

### 3. GeoIP, Local-Subnet & Threat Intelligence
- **Universal Enrichment (Normal & Anomaly):** `_enrich_event_safe` and `enrich_ips_batch` populate `source_ip` and `ip_enrichment` for both flagged threats and benign `normal` traffic.
- **Public & Local-Subnet Classification (`enrichment.py`):** Public IPs query `ip-api.com` (with `/batch` support for CSV uploads) and optional AbuseIPDB reputation; RFC 1918 private, Hotspot (`192.168.137.x`), link-local, and loopback IPs resolve locally as `local-subnet` (`Local / Private Network`) without external errors.
- **MITRE ATT&CK Mapper:** Deterministically tags ATT&CK techniques (e.g., `T1046` Network Service Discovery, `T1498` Network DoS, `T1110` Brute Force, `T1041` Exfiltration Over C2 Channel, `T1068` Exploitation for Privilege Escalation, `T1059` Command & Scripting Interpreter).

### 4. LangGraph Multi-Agent Pipeline & Automatic Heuristic Fallback
Built on **LangGraph** and Groq LLMs:
1. **Triage Node**: Writes plain-English **What happened** explanations free of raw column jargon.
2. **Severity Node**: Assigns calibrated severity (`Low`, `Medium`, `High`, `Critical`) and **Why it matters** justification.
3. **Response Node**: Recommends one SOC action (`block_ip`, `isolate_host`, `flag_for_review`, `no_action`).
4. **Automatic Fallback (`run_pipeline` → `heuristic_triage`)**: If Groq returns an error (such as HTTP `429` daily RPD limit) or an incomplete/offline state, `run_pipeline()` automatically falls back to `heuristic_triage()`—including dedicated `honeypot_meta`, `suricata_meta`, and `live_capture` rules—so alerts never show `UNKNOWN` or `"Skipped due to upstream error."`.

### 5. 5-Signal Deterministic Risk Scoring
Calculates a composite score between `0` and `100` in [backend/risk_scoring.py](backend/risk_scoring.py):

$$\text{Risk Score} = \text{round}\Big(100 \times \big(0.30 \cdot S_{\text{ML}} + 0.25 \cdot S_{\text{Reputation}} + 0.20 \cdot S_{\text{Signature}} + 0.15 \cdot S_{\text{ATT\&CK}} + 0.10 \cdot S_{\text{Source}}\big)\Big)$$

| Signal Key (`risk_signals`) | Weight | Definition in `risk_scoring.py` |
|---|---|---|
| `ml_confidence` ($S_{\text{ML}}$) | **0.30** | XGBoost anomaly confidence (`0.0–1.0`; `1 - confidence` for `normal`, capped at `1.0` for `anomaly`, `honeypot`, `suricata_alert`) |
| `reputation` ($S_{\text{Reputation}}$) | **0.25** | Normalised AbuseIPDB `abuse_confidence_score / 100` (`0.0` for simulated/unknown IPs) |
| `signature` ($S_{\text{Signature}}$) | **0.20** | Max YARA rule severity matched (`critical=1.0`, `high=0.75`, `medium=0.50`, `low=0.25`, `0.0` if none) |
| `attack` ($S_{\text{ATT\&CK}}$) | **0.15** | Max MITRE ATT&CK technique danger tier (`0.25–1.0`; unmapped default `0.50`, `0.0` if none) |
| `source` ($S_{\text{Source}}$) | **0.10** | Detection provenance (`honeypot=1.0`, `suricata=0.80`, `live_capture=0.60`, `replay=0.50`, default `0.40`) |

- **`0–24`**: `LOW` Risk (likely benign or noise)
- **`25–49`**: `MEDIUM` Risk (worth monitoring; analyst should review)
- **`50–74`**: `HIGH` Risk (probable threat; recommend response action)
- **`75–100`**: `CRITICAL` Risk (confirmed or near-certain attack; immediate action)

### 6. Upgraded Interactive Dashboard & Governance (HITL)
- **Landing Showcase:** Interactive 4-scenario **SOC Triage Simulator**, benchmark comparison charts, light/dark theme switcher (with pre-paint FOUC prevention), and navigation back via `SentinelLogo`.
- **Threat Analytics & Visuals:** Recharts dashboards (`SeverityDonutChart`, `SourceBarChart`, `EventTimelineChart`, `RiskComparisonRadar`, `MitreAttackChart`, `TopAttackersPanel`) plus live **Global Threat Map**.
- **Live Feed Controls:** Filter pills (`All`, `Flagged`, `Pending`, `Critical / High`), instant search box, expandable **Show technical details** (`EnrichmentPanel`, `HoneypotProbePanel`, `SuricataAlertPanel`, `LiveTrafficMetaPanel`, raw features), and **External Attack / Simulate** modal.
- **Double-Approval Guard:** MongoDB atomic updates prevent duplicate approvals/rejections, returning HTTP `409 Conflict` on races.

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Frontend** | Next.js 16, React 19, TypeScript, Tailwind CSS v4, Recharts, Three.js / React Three Fiber, Framer Motion | Landing showcase, SOC dashboard, analytics charts, 3D threat visuals, light/dark themes |
| **Backend** | FastAPI, Uvicorn, WebSockets, Pydantic, `httpx` | Async REST API, real-time `/ws` event stream, GeoIP batch/single enrichment |
| **Agentic AI** | LangGraph, `langchain-groq`, deterministic `heuristic_triage` | Multi-node reasoning pipeline with resilient fallback |
| **Detection Models** | XGBoost, scikit-learn, joblib, PennyLane (R&D) | `classical_baseline_model`, `classical_rf_model`, `unsw_nb15_xgb`, Quantum VQC metrics |
| **Live Capture & IDS** | Scapy (Npcap on Windows), Suricata 7.0, YARA | Wi-Fi/Hotspot packet sniffing, `eve.json` IDS ingestion, decoy honeypot, `rules.yar` |
| **Database** | MongoDB 7, Motor (async driver) | Event persistence, atomic HITL resolution states, user accounts |
| **Auth & Security** | JWT (`python-jose` HS256), `bcrypt`, RBAC | Role-based endpoints (`viewer < analyst < admin`) and WS token validation |

---

## 🚀 Quick Start Guide

### 1. Prerequisites
- **Python 3.10+** (verified on Python 3.13)
- **Node.js 18+ LTS**
- **MongoDB 7+** (local service on `mongodb://localhost:27017` or Docker)
- *(Windows Live Capture / Suricata)* **Npcap** service running (and optional **Suricata 7.0** with `SURICATA_BIN` / `SURICATA_CONFIG`)

### 2. Clone the Repository
```bash
git clone https://github.com/Yateesh0313/-SentinelAI-An-Agentic-AI-Based-Alert-Triage-and-Response-Assistant-for-Network-Security.git
cd -SentinelAI-An-Agentic-AI-Based-Alert-Triage-and-Response-Assistant-for-Network-Security
```

### 3. Start Database
```bash
docker compose up -d
# Or start your local MongoDB service on mongodb://localhost:27017
```

### 4. Backend Setup
```bash
cd backend
pip install -r requirements.txt
```

Create `backend/.env`:
```env
JWT_SECRET=your-super-secret-jwt-key-minimum-64-characters-long
RESEARCH_MODE=true
MONGO_URI=mongodb://localhost:27017
MONGO_DB_NAME=sentinelai
ABUSEIPDB_API_KEY=your_abuseipdb_key_optional
```
*(Set `RESEARCH_MODE=true` to enable Live Honeypot, Replay, and Suricata endpoints; use `--host 0.0.0.0` so remote LAN/Hotspot devices can reach the sensor.)*

Start the FastAPI server from the repository root:
```bash
python -m uvicorn main:app --app-dir backend --port 8000 --host 0.0.0.0
```
API runs at **http://127.0.0.1:8000** (Swagger docs at `/docs`).

### 5. Agents Setup (Agentic Pipeline)
```bash
cd agents
pip install -r requirements.txt
```

Create `agents/.env`:
```env
GROQ_API_KEY=your_groq_api_key_here
GROQ_MODEL=qwen/qwen3.6-27b
```
*(If `GROQ_API_KEY` is omitted or rate-limited at runtime, `run_pipeline()` automatically uses `heuristic_triage()`.)*

### 6. Frontend Setup
```bash
cd frontend
npm install
npx next dev -H 0.0.0.0 -p 3000
```
Open **http://localhost:3000** (landing page) or **http://localhost:3000/dashboard** in your browser. *(On Windows behind custom corporate proxies, build production bundles with `npx next build --webpack`.)*

### 7. Instant Demo Seeding
```bash
python scripts/seed_demo.py
```

---

## 🌐 Multi-Device Testing (Wi-Fi / Mobile Hotspot, Live Sniffer & Suricata)

1. **Firewall on Host Windows PC (one-time elevated PowerShell) for cross-device tests:**
   ```powershell
   New-NetFirewallRule -DisplayName "SentinelAI Hotspot Lab" -Direction Inbound -Protocol TCP -LocalPort 8000,8899 -Action Allow -Profile Any
   New-NetFirewallRule -DisplayName "SentinelAI Hotspot ICMP" -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Allow -Profile Any
   ```
2. **Live Sniffer on Hotspot / Wi-Fi:**
   - Enable Windows **Mobile Hotspot** (creates `Local Area Connection* ...`, typically `192.168.137.1`) or use your **Wi-Fi** adapter.
   - Click **↻** next to **Adapter:** in **Live Network Traffic Capture**, select the active Hotspot/Wi-Fi interface, click **Start Sniffing**, and optionally select the **Flagged** filter pill to hide benign background flows.
3. **Suricata 7.0 by IPv4 Address (Windows):**
   - Select your active adapter IP (`Wi-Fi` or Hotspot IP) or type the IPv4 address directly into `#suricata-ip-input` and click **🛡️ Start Suricata** (wait ~5–6s for rule compilation).
   - *LAN Note:* Default Emerging Threats rules use `EXTERNAL_NET: "!$HOME_NET"`; payloads matching `any any -> any any` (such as `SID 2100498` via `curl http://<HOST_IP>:8899/?cmd=uid=0(root)`) fire across LAN/Hotspot without modifying `suricata.yaml`.
4. **Push Simulated / Remote Alerts from Another PC (`POST /alerts/ingest`):**
   - Click **`🎯 External Attack / Simulate`** in the dashboard for detected LAN/Hotspot IPs and copy-ready `curl` / `nmap` / PowerShell commands, or authenticate via `/auth/login` and POST to `/alerts/ingest`.

---

## 🔐 Role-Based Access Control (RBAC)

| Role | Permissions |
|---|---|
| **Viewer** | Read-only access to dashboard statistics, pending/history listings, host info, MITRE ATT&CK coverage, and public config. |
| **Analyst** | All Viewer privileges + Dataset Upload, Replay, Live Capture, Suricata, Honeypot, External Alert Ingest, Approve/Reject/Investigate/FP actions. |
| **Admin** | All Analyst privileges + CSV Security Audit Log listing and export. |

Create accounts with `scripts/create_user.py <username> <password> <viewer|analyst|admin>` (`/auth/register` always creates `viewer` accounts).

---

## 📡 REST & WebSocket API Reference

| Method | Endpoint | Min Role | Description |
|---|---|---|---|
| `POST` | `/auth/login` | Public | Authenticates user; returns JWT Bearer token |
| `POST` | `/auth/register` | Public | Registers a new `viewer` account |
| `GET` | `/health` | Public | System health and status check |
| `GET` | `/config/mode` | Public | Current `RESEARCH_MODE` status |
| `POST` | `/detect` | **Authenticated** | Single-event ML + YARA inference |
| `POST` | `/triage` | **Analyst** | Full detection, agent triage, GeoIP, risk score, and persistence |
| `POST` | `/alerts/ingest` | **Analyst** | External device/IP threat submission (custom IP + attack preset or raw features) |
| `GET` | `/network/host-info` | **Authenticated** | Lists active LAN/Hotspot IPv4 addresses and listening ports (`8000`, `8899`) |
| `POST` | `/dataset/upload` | **Analyst** | Uploads & processes NSL-KDD, CICIDS2017, or UNSW-NB15 CSV with batch GeoIP |
| `GET` | `/dataset/sample/{template}` | Public | Downloads reference templates (`nsl`, `cic`, `unsw`, `unsw_full`) |
| `POST` | `/live/start` · `/live/stop` | **Analyst** | Starts/stops Scapy live packet sniffer on selected adapter |
| `GET` | `/live/interfaces` · `/live/status` | **Authenticated** | Lists Wi-Fi/Hotspot/Ethernet adapters and sniffer counters |
| `POST` | `/suricata/start` · `/suricata/stop` | **Analyst** | Starts/stops Suricata IDS (`RESEARCH_MODE`, resolves Windows adapter names to IPv4) |
| `GET` | `/interfaces` · `/suricata/status` | **Authenticated** | Lists capture interfaces and Suricata `evt/min` telemetry |
| `POST` | `/honeypot/start` · `/honeypot/stop` | **Analyst** | Starts/stops decoy TCP honeypot (`RESEARCH_MODE`; `/honeypot/start` defaults to `host="0.0.0.0"`, `port=8899`; accepts `?host=127.0.0.1`) |
| `GET` | `/events/pending` · `/events/history` · `/events/filter` | **Authenticated** | Lists pending, resolved, or filtered events |
| `POST` | `/events/{id}/approve` · `reject` · `investigate` · `false_positive` | **Analyst** | Updates analyst decision atomically with double-approval guard |
| `GET` | `/logs/csv/list` · `/logs/export/csv/{source}` · `/logs/download-csv` | **Admin** | Lists, generates, and downloads Suricata/Honeypot CSV audit exports |
| `WS` | `/ws?token=<JWT>` | **Authenticated** | Real-time WebSocket live alert & status stream |

---

## 🧪 Automated Test Suite

Run the full suite:
```bash
python -m pytest tests -q
```

**115 automated tests passed** across 14 test suites covering:
- Dual UNSW-NB15 schema detection, NSL-KDD / CICIDS2017 column mapping, and batch GeoIP enrichment on normal + anomalous upload rows (`test_dataset_upload.py`, `test_preprocessing.py`, `test_convert_arff_to_csv.py`).
- Multi-role JWT authentication and RBAC enforcement (`test_auth_rbac.py`) plus atomic MongoDB double-approval guards (`test_approval_guard.py`).
- External threat ingestion, attack presets, `LiveConnectionTracker` bidirectional / orphan-teardown / `REJ` handling, and `local-subnet` GeoIP (`test_external_ingest.py`).
- Suricata PCAP replay, Windows IPv4 target resolution, honeypot & Groq `429` heuristic fallback (`test_suricata.py`, `test_suricata_triage.py`, `test_integration.py`, `test_interface_detect.py`).
- YARA signature rules & false-positive checks (`test_matchers.py`), 5-signal risk scoring (`test_risk_scoring.py`), CSV exports (`test_csv_export.py`), and Next.js production build smoke checks (`test_frontend_smoke.py`).

---

## 👥 Team & Academic Context

**Basaveshwar Engineering College (Autonomous), Bagalkote**  
**Department of Computer Science & Engineering | Final Year B.E. Major Project | VTU 2027**

| Team Member | USN | Core Domain & Focus |
|---|---|---|
| **Yateesh Vijaykumar Mattur** | `2BA23CS125` | **Agentic AI & LLM Orchestration** (LangGraph, Groq, MITRE ATT&CK heuristics) |
| **Somashekhar Kadrolli** | `2BA23CS101` | **ML & Quantum Detection** (XGBoost, UNSW-NB15 models, PennyLane VQC R&D) |
| **Praveen Nashi** | `2BA23CS071` | **Backend & Security Integrations** (FastAPI, RBAC, Risk Engine, YARA, MongoDB) |
| **Dilip Holkar** | `2BA24CS402` | **Frontend UI/UX & Deployment** (Next.js 16, Tailwind CSS, WebSocket feed) |

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).  
Copyright © 2026 SentinelAI Team.
