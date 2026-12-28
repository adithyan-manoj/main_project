# FedThreat: Comprehensive Codebase Audit, Tech Stack & Remaining Implementation Roadmap

> **Audit Scope:** Full static inspection of all source code (`server/`, `client/`, `Notebooks/`, `scripts/`), model artifacts (`Models/`, `client/models/`, `server/models/`), data stores (`Data/`, `client/data/`, `server/data/`), and all project documentation (`README.md`, `FedThreat_*.md`, `gemini-code-1791563810858.md`).
> **Code Integrity:** **Zero source code files modified.** Every claim below is verified directly against the current files on disk.

---

## Table of Contents

1. [Executive Summary & Reality Check](#1-executive-summary--reality-check)
2. [Repository Layout & Module Map](#2-repository-layout--module-map)
3. [Detailed Technology Stack](#3-detailed-technology-stack)
4. [What Is Implemented Right Now (Verified in Code)](#4-what-is-implemented-right-now-verified-in-code)
   - [4.1. Stage 1: Multi-Sensor Ingress Triage (5x XGBoost + IngressMonitor)](#41-stage-1-multi-sensor-ingress-triage-5x-xgboost--ingressmonitor)
   - [4.2. Stage 2: Cross-Source Temporal Event Correlator](#42-stage-2-cross-source-temporal-event-correlator)
   - [4.3. Stage 3: SecureBERT + PEFT LoRA & Flower Edge Client](#43-stage-3-securebert--peft-lora--flower-edge-client)
   - [4.4. Stage 4: Private Local RAG & Ollama Advisory Engine](#44-stage-4-private-local-rag--ollama-advisory-engine)
   - [4.5. Edge Persistence (SQLite ThreatStore) & FastAPI Orchestrator](#45-edge-persistence-sqlite-threatstore--fastapi-orchestrator)
   - [4.6. Central Cloud Aggregator Server (`server/`)](#46-central-cloud-aggregator-server-server)
   - [4.7. React 19 Operations Dashboard (`client/frontend/`)](#47-react-19-operations-dashboard-clientfrontend)
   - [4.8. Offline ML Pipelines, Scripts & Test Suites](#48-offline-ml-pipelines-scripts--test-suites)
5. [Code-vs-Docs Gaps, Stubs & Bugs Found During Audit](#5-code-vs-docs-gaps-stubs--bugs-found-during-audit)
6. [What Still Needs to Be Implemented (From Project Plans)](#6-what-still-needs-to-be-implemented-from-project-plans)
   - [6.1. Core Research & Federated ML Deliverables](#61-core-research--federated-ml-deliverables)
   - [6.2. Backend Integration & Bug Fixes](#62-backend-integration--bug-fixes)
   - [6.3. Frontend Dashboard Wiring & Cleanup](#63-frontend-dashboard-wiring--cleanup)
   - [6.4. Phase 4: Multi-Client Benchmarking & Demo Readiness](#64-phase-4-multi-client-benchmarking--demo-readiness)
7. [Recommended Continuation Order](#7-recommended-continuation-order)

---

## 1. Executive Summary & Reality Check

FedThreat is a **privacy-preserving, hybrid Cloud–Edge federated cyber threat intelligence system**. Telemetry is ingested and triaged locally at the edge (`client/`), correlated across 5 security modalities into natural-language attack narratives, classified with a fine-tuned **SecureBERT + PEFT LoRA** transformer, grounded in a local **MITRE ATT&CK ChromaDB** vector store + **Ollama Llama-3.1** advisory generator, and visualized in a **React 19** dashboard. A decoupled **Flower gRPC** server (`server/`) tracks clients and aggregates LoRA weights into SQLite (`server_history.db`).

### Ground-Truth Maturity Summary

| Layer | Current Status | Reality Check from Code Inspection |
| :--- | :--- | :--- |
| **Stage 1: 5x XGBoost Triage** | **Implemented** | All 5 models, 4 scalers, and 5 feature JSONs are loaded in [`sensor_manager.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/sensor_manager.py). Includes rule-based heuristic overrides alongside XGBoost predictions. |
| **Stage 2: Temporal Correlator** | **Implemented** | [`correlator.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/correlator.py) implements a 300s entity-indexed sliding window, kill-chain tagging, severity escalation, and narrative synthesis. |
| **Stage 3: SecureBERT + LoRA** | **Trained & Inference Ready; FL Training Stubbed** | Offline real-CTI pipeline ([`03a`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03a_extract_real_cti_dataset.py)–[`03f`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03f_evaluate_test_set.py)) trained and exported 6-class weights (`r=8, alpha=16`). Local inference works in [`client.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/client.py), **but `FedThreatClient.fit()` is currently a stub** (no local training loop yet). |
| **Stage 4: Private RAG + Llama-3.1** | **Implemented** | [`rag_engine.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/rag_engine.py) queries ChromaDB (`mitre_enterprise` + `client_org_profile`) and calls local Ollama (`llama3.1:8b`), with automatic offline heuristic fallback. |
| **Edge API & SQLite Store** | **Implemented (with minor stubs/bugs)** | [`main.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/main.py) exposes 19 REST routes backed by [`threat_store.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/threat_store.py) (`client_sentinel.db`). However, `/api/federation_status` has a SQL column-name bug (`level` vs `log_level`) and hardcoded round/DP values, and `/api/remediation/push_weights` is a mock response. |
| **Central Flower Server** | **Partially Implemented** | [`server.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/server.py) + [`server_registry.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/server_registry.py) + [`flora_strategy.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/flora_strategy.py) work over gRPC for homogeneous **FedAvg** weight averaging. **True heterogeneous-rank FLoRA stacking, Threat-Aware Client Selection ($T_k$), Differential Privacy (DP), Secure Aggregation, and server REST endpoints are NOT implemented yet.** |
| **React Operations Dashboard** | **Implemented (7/8 views live; `/cloud` static)** | Light SaaS UI (`CommandCenter`, `IncidentHub`, `TelemetryMatrix`, `FederatedMesh`, `HostHealth`, `Sandbox`, `Profile`) polls FastAPI. `CloudDashboard` (`/cloud`) is still a static mockup, and `/api/active_campaigns` / `/api/correlator_timeline` / WebSockets are not wired into the UI. |

---

## 2. Repository Layout & Module Map

```text
Main Project/
├── server/                                # Standalone Central Cloud Aggregator
│   ├── server.py                          # Flower gRPC server entrypoint (:8080)
│   ├── flora_strategy.py                  # Custom Flower Strategy (currently sample-weighted FedAvg)
│   ├── server_registry.py                 # Thread-safe SQLite WAL registry (clients, rounds, contributions, logs)
│   ├── config.py                          # Env-configurable host/port, rounds, min clients, paths
│   ├── test_server.py                     # Unit tests for ServerRegistry & FLoRAStrategy
│   ├── requirements_server.txt            # Minimal server Python dependencies
│   ├── models/global_lora_base/           # Exported 6-class SecureBERT LoRA weights + tokenizer
│   └── data/                              # server_history.db (+ WAL/SHM files)
│
├── client/                                # Standalone Edge Sentinel Node
│   ├── edge/                              # Python backend engines & FastAPI orchestrator
│   │   ├── main.py                        # FastAPI app (:8000) with 19 endpoints
│   │   ├── sensor_manager.py              # Stage 1: 5x XGBoost classifiers + StandardScalers + heuristics
│   │   ├── correlator.py                  # Stage 2: TemporalCorrelator (300s window + narrative synthesizer)
│   │   ├── client.py                      # Stage 3: FedThreatClient (Flower NumPyClient) + local SecureBERT inference
│   │   ├── rag_engine.py                  # Stage 4: Dual-tier ChromaDB + Ollama llama3.1:8b + node profiler
│   │   ├── threat_store.py                # Embedded SQLite WAL database (client_sentinel.db)
│   │   ├── ingress_monitor.py             # Live psutil net_io_counters packet-rate & drop-rate tracker
│   │   ├── schemas.py                     # Pydantic schemas for all 5 sensor modalities
│   │   ├── test_correlator.py             # 5-stage kill-chain integration test
│   │   ├── test_engines.py                # Correlator + RAG integration test
│   │   └── test_federation.py             # Flower client-server round-trip test
│   ├── frontend/                          # React 19 + Vite 8 + Tailwind CSS 4 SOC Dashboard
│   ├── models/
│   │   ├── xgboost/                       # 5 XGBoost JSON models, 4 .pkl scalers, 5 feature JSON schemas
│   │   ├── securebert_lora/               # Deployed 6-class PEFT LoRA adapter (r=8, alpha=16) + tokenizer
│   │   └── checkpoint_temp/               # Best training checkpoint from 03e_train_lora_mps.py
│   ├── data/
│   │   ├── client_sentinel.db             # Active edge SQLite database
│   │   ├── MITRE_ATTACK/                  # enterprise-attack.json & persistent chroma_db/
│   │   ├── real_cti_dataset.{csv,json}    # Curated 2,364 real CTI samples (6 classes)
│   │   ├── train_cti.csv / val_cti.csv / test_cti.csv  # 80/10/10 stratified splits
│   │   ├── cti_narratives_dataset.{csv,json}           # Deprecated synthetic dataset
│   │   └── threat_history.json            # Legacy JSON log (migrated into client_sentinel.db)
│   └── requirements_client.txt            # Client Python dependencies
│
├── Notebooks/                             # Offline ML pipelines & Colab scripts
│   ├── 01_colab_xgboost_training.py       # Model 1 (Network - CSE-CIC-IDS2018)
│   ├── 01b_train_auth_xgboost.{py,ipynb}  # Model 2 (Auth/IAM - CSV or synthetic generator)
│   ├── 01d_train_web_xgboost.{py,ipynb}   # Model 4 (Web/HTTP - CSV or synthetic generator)
│   ├── 01e_train_cloud_xgboost.py         # Model 5 (CloudTrail - CSV/JSON or synthetic fallback)
│   ├── 02_build_mitre_rag.py              # Builds ChromaDB 'mitre_enterprise' from STIX JSON
│   ├── 03_colab_securebert_baseline.py    # Earlier Colab baseline script
│   ├── 03a_generate_cti_dataset.py        # Legacy synthetic generator (superseded)
│   ├── 03a_extract_real_cti_dataset.py    # Step 1: Curates 100% real CTI dataset from 4 sources
│   ├── 03b_preprocess_and_tokenize.py     # Step 2: SecureBERT BPE tokenization verification
│   ├── 03c_train_val_test_split.py        # Step 3: Stratified 80/10/10 split
│   ├── 03d_init_lora_model.py             # Step 4: LoRA initialization & MPS check
│   ├── 03e_train_lora_mps.py              # Step 5: Apple Silicon MPS LoRA training loop
│   ├── 03f_evaluate_test_set.py           # Step 6: Holdout test evaluation & weight deployment
│   └── 04_colab_flower_server.py          # Standalone Colab + pyngrok Flower prototype
│
├── scripts/
│   ├── simulate_attack_campaign.py        # CLI adversary simulator (7 campaigns + auto-rotate)
│   └── download_cloud_dataset.py          # AWS CloudTrail (flaws.cloud) Kaggle downloader
│
├── Models/ & Data/                        # Root model/data copies + 792 MB dec12_18features.csv + empty IDS2018/
├── FedThreat_Trained_Models_Weights.zip   # Portable pre-trained weights archive
├── requirements.txt                       # Workspace-wide Python dependencies
└── *.md                                   # Architecture, Sprint Plan, UI Spec, Phase 2/3 & Eval reports
```

---

## 3. Detailed Technology Stack

### Backend, API & Persistence
- **Language:** Python 3.9+
- **Web Framework & ASGI Server:** `fastapi>=0.109.2`, `uvicorn>=0.27.1`, `pydantic>=2.6.1`
- **System & Network Telemetry:** `psutil>=5.9.0` (CPU, virtual memory, disk usage, load average, boot uptime, and `net_io_counters()` packet rate sampling), `socket`, `platform`
- **Databases:** Python `sqlite3` in **WAL (Write-Ahead Logging)** mode (`client_sentinel.db` on edge, `server_history.db` on server)
- **HTTP & Config Utilities:** `requests>=2.31.0`, `python-dotenv>=1.0.1`

### Machine Learning, NLP & Federated Learning
- **Stage 1 Tabular Triage:** `xgboost>=2.0.3` (`XGBClassifier`), `scikit-learn>=1.4.0` (`StandardScaler`, `train_test_split`, `classification_report`, `confusion_matrix`), `joblib>=1.3.0`, `pandas>=2.2.0`, `numpy>=1.26.4`
- **Stage 3 Foundation Transformer & PEFT:**
  - `torch>=2.0.0` (Apple Silicon `mps` acceleration in [`03d`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03d_init_lora_model.py)–[`03f`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03f_evaluate_test_set.py); CPU fallback in runtime [`client.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/client.py))
  - `transformers>=4.38.0` — Base model: `ehsanaghaei/SecureBERT` (RoBERTa architecture, 50,265-token cybersecurity vocabulary, 6-class `AutoModelForSequenceClassification`)
  - `peft>=0.10.0` — LoRA (`TaskType.SEQ_CLS`, `r=8`, `lora_alpha=16` in active `client/` & `server/` adapters; `lora_alpha=32` in root `Models/SecureBERT/adapter_config.json`, `lora_dropout=0.05`, `target_modules=["query", "value"]`, `modules_to_save=["classifier", "score"]`, `merge_and_unload()`)
  - `datasets>=2.18.0`, `pyarrow>=15.0.0` (HuggingFace dataset loading during CTI curation)
- **Federated Learning & Tunneling:**
  - `flwr>=1.7.0` (Flower gRPC server on `:8080`, `fl.client.NumPyClient`, custom `FLoRAStrategy` extending `fl.server.strategy.Strategy`)
  - `pyngrok>=7.0.0` (in `server/requirements_server.txt` and `Notebooks/04_colab_flower_server.py` for Colab TCP tunneling)

### Private RAG & Generative Reasoning
- **Vector Store:** `chromadb>=0.4.22` (`PersistentClient`)
- **Embedding Model:** `sentence-transformers>=2.3.1` (`all-MiniLM-L6-v2`)
- **Knowledge Corpus:** Official MITRE ATT&CK Enterprise STIX 2.1 JSON (`enterprise-attack.json`)
- **Local LLM Engine:** **Ollama** HTTP API (`http://localhost:11434/api/generate`) serving `llama3.1:8b` in constrained JSON mode (`"format": "json"`), with built-in deterministic fallback when offline

### Frontend Web Dashboard (`client/frontend/`)
- **Core UI:** `react` `^19.2.8`, `react-dom` `^19.2.8`, `react-router-dom` `^7.18.4`
- **Build & Tooling:** `vite` `^8.3.0`, `@vitejs/plugin-react` `^6.1.1`, `oxlint` `^1.81.0`
- **Styling:** `tailwindcss` `^4.3.3`, `@tailwindcss/vite` `^4.3.3`, `autoprefixer` `^10.6.1`, `postcss` `^8.5.29`, `clsx` `^2.1.1`, `tailwind-merge` `^3.7.0`
- **Charts, Icons & Motion:** `recharts` `^3.10.1`, `lucide-react` `^1.54.0`, `framer-motion` `^14.1.0`
- **Dev Proxy:** Vite proxies `/api/*` to `http://127.0.0.1:8000` (with direct `http://127.0.0.1:8000` fallback in `src/api/client.js`)

> **Architecture Evolution Note:** Earlier planning docs ([`FedThreat_Execution_Plan.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_Execution_Plan.md), [`FedThreat_Final_Architecture_Blueprint.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_Final_Architecture_Blueprint.md), [`gemini-code-1791563810858.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/gemini-code-1791563810858.md)) originally proposed **Flutter** for the dashboard and **Colab-hosted Llama-3 + RAG**. The implemented codebase replaced Flutter with **React 19 + Vite 8 + Tailwind 4** and moved RAG + Llama-3.1 to run **privately on the local edge node**.

---

## 4. What Is Implemented Right Now (Verified in Code)

### 4.1. Stage 1: Multi-Sensor Ingress Triage (5x XGBoost + IngressMonitor)
- **Files:** [`client/edge/sensor_manager.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/sensor_manager.py), [`client/edge/schemas.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/schemas.py), [`client/edge/ingress_monitor.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/ingress_monitor.py), `client/models/xgboost/`
- **Implemented Sensor Models:**

| Modality | Model File | Scaler | Schema File (Feature Count) | Heuristic Safeguard in `SensorManager` |
| :--- | :--- | :--- | :--- | :--- |
| **1. Network** | `xgboost_baseline.json` (360 KB) | *None* | `top_15_features.json` (15 flow features) | Flags if `Flow_Duration > 10000` or `Tot_Fwd_Pkts > 2000` |
| **2. Auth / IAM** | `xgboost_auth.json` (300 KB) | `xgboost_auth_scaler.pkl` | `top_auth_features.json` (7 features) | Flags if `failed_attempts_5m >= 5` or `login_velocity_per_min >= 10` |
| **3. Endpoint** | `xgboost_endpoint.json` (317 KB) | `xgboost_endpoint_scaler.pkl` | `top_endpoint_features.json` (7 features) | Flags LOLBins (`powershell`, `cmd`, `rundll32`, etc.) + `parent_child_anomaly` |
| **4. Web / API** | `xgboost_web.json` (280 KB) | `xgboost_web_scaler.pkl` | `top_web_features.json` (8 transport features in JSON; `evaluate_web` uses `scaler.feature_names_in_` — 7 app features) | Flags SQL tokens, XSS tokens, or `special_char_count >= 5` |
| **5. Cloud** | `xgboost_cloud.json` (123 KB) | `xgboost_cloud_scaler.pkl` | `top_cloud_features.json` (6 features) | Flags privilege escalation APIs, external recon, access denied, or `is_known_bad_ioc` |

- **`IngressMonitor` (`ingress_monitor.py`):** Thread-safe singleton sampling `psutil.net_io_counters()` for live ambient packet rate, adding decaying surge packets (`simulated_surge_pkts`) during volumetric attacks, and tracking benign drop rates (`get_triage_drop_rate()`, bounded `[98.0%, 99.9%]` over an initial baseline of `18,450` triaged / `18,305` benign).

### 4.2. Stage 2: Cross-Source Temporal Event Correlator
- **File:** [`client/edge/correlator.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/correlator.py)
- **Implemented Logic (`TemporalCorrelator`, alias `EventCorrelator`):**
  - Maintains `entity_buffers` indexed by `ip:<ip>`, `host:<host>`, `user:<user>` (falling back to `cluster:default_edge`).
  - Prunes events older than `window_seconds=300` (5-minute rolling window).
  - Translates each sensor payload into domain-specific prose via `_phrase_event()`.
  - Builds chronological multi-modal attack narratives (`synthesize_narrative()`) with kill-chain progression tags (`Initial Web Exploit -> IAM Credential Stuffing -> Host Payload Execution -> Cloud Privilege Escalation -> Volumetric C2 / Exfiltration`).
  - Escalates severity: `MEDIUM` (1 event/sensor), `HIGH` ($\ge 2$ sensors or $\ge 2$ events), `CRITICAL` ($\ge 3$ sensors or $\ge 4$ events), setting `is_campaign=True`.
  - Stores up to 100 recent correlated incidents in `self.correlated_incidents`.

### 4.3. Stage 3: SecureBERT + PEFT LoRA & Flower Edge Client
- **Training Pipeline (`Notebooks/03a`–`03f`):**
  - [`03a_extract_real_cti_dataset.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03a_extract_real_cti_dataset.py) extracts balanced real CTI sentences from 4 sources: MITRE ATT&CK STIX 2.1 (`enterprise-attack.json`), MITRE TRAM (`skyylord/mitre-attack-ttp-labeled-instructions`), `HoangCuongNguyen/CTI-to-MITRE-dataset`, and `sarahwei/cyber_MITRE_tactic_CTI_dataset_v16`.
  - [`03c_train_val_test_split.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03c_train_val_test_split.py) splits `real_cti_dataset.csv` (2,364 samples) 80/10/10 into `train_cti.csv`, `val_cti.csv`, and `test_cti.csv` across 6 classes:
    - `0`: Benign / Defensive Operations
    - `1`: `T1498: Denial of Service & Impact`
    - `2`: `T1110: Brute Force & Credential Access`
    - `3`: `T1059: Command and Scripting Interpreter`
    - `4`: `T1190: Exploit Public-Facing Application`
    - `5`: `T1098: Account Manipulation & Priv Escalation`
  - [`03e_train_lora_mps.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03e_train_lora_mps.py) & [`03f_evaluate_test_set.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/03f_evaluate_test_set.py) fine-tuned LoRA on Apple Silicon `mps` and deployed weights (`adapter_model.safetensors`, 3.4 MB) to `client/models/securebert_lora/` and `server/models/global_lora_base/`.
- **Runtime Client ([`client/edge/client.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/client.py)):**
  - `classify_threat_narrative()` caches `_LOCAL_SECUREBERT_MODEL` and `_LOCAL_SECUREBERT_TOKENIZER` and runs 6-class softmax sequence classification.
  - `FedThreatClient(fl.client.NumPyClient)` extracts/loads trainable LoRA tensors (`get_parameters`, `set_parameters`), connects via `fl.client.start_numpy_client()`, and executes `self.model.merge_and_unload()` in `dynamic_merge_and_infer()`.

### 4.4. Stage 4: Private Local RAG & Ollama Advisory Engine
- **Files:** [`client/edge/rag_engine.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/rag_engine.py), [`Notebooks/02_build_mitre_rag.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/Notebooks/02_build_mitre_rag.py)
- **Implemented Logic (`RAGEngine`):**
  - Connects to persistent ChromaDB (`client/data/MITRE_ATTACK/chroma_db`) with `all-MiniLM-L6-v2`.
  - Loads global `mitre_enterprise` collection and `client_org_profile` (auto-seeded with 1 node identity doc + 142 baseline incidents if empty).
  - `retrieve_mitre_context()` fetches top-3 semantic matches; `generate_advisory()` prompts Ollama (`llama3.1:8b`, `format="json"`) and falls back to structured MITRE-tailored JSON if Ollama is offline.
  - `generate_health_report()` produces a 2-sentence status report via Ollama with offline fallback.
  - `record_local_incident()` & `get_org_threat_distribution()` embed new detections into `client_org_profile` and compute category distributions.

### 4.5. Edge Persistence (SQLite ThreatStore) & FastAPI Orchestrator
- **`ThreatStore` ([`client/edge/threat_store.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/threat_store.py)):**
  - Embedded SQLite WAL database (`client/data/client_sentinel.db`) with 6 tables: `meta_state`, `categories`, `hourly_timeline`, `incidents`, `active_campaigns`, and `blocked_ips`.
  - Automatically migrates legacy `threat_history.json` or seeds 6 categories (`dos`, `port_scan`, `brute_force`, `zero_day`, `web_attack`, `cloud_iam`), 12 two-hour timeline buckets, `total_blocked=142`, and default blocked IP `198.51.100.89`.
  - Provides `record_incident()`, `get_active_campaigns()`, `get_distribution()`, `get_temporal_volume(time_range)` (`1H`, `24H`, `7D`/`1W`), `get_recent_events()`, `block_ip()`, `quarantine_host()`, `resolve_incident()`, and `get_latest_incident()`.
- **FastAPI Orchestrator ([`client/edge/main.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/main.py)):**
  - Exposes **19 endpoints**:
    - Pipeline & Telemetry: `POST /api/telemetry`, `GET /api/telemetry_events`, `GET /api/threat_distribution`, `GET /api/temporal_volume`, `GET /api/active_campaigns`, `GET /api/correlator_timeline`, `GET /api/incidents/latest`
    - System & Sensors: `GET /api/system_status`, `GET /api/health_report`, `GET /api/client_node_info`, `GET /api/sensor_health`, `GET /api/hardware_diagnostics`
    - Federation & Remediation: `GET /api/federation_status`, `POST /api/remediation/resolve_incident`, `POST /api/remediation/block_ip`, `POST /api/remediation/quarantine`, `POST /api/remediation/push_weights`, `GET /api/remediation/export_report`, `GET /api/remediation/status`
  - Uses `_check_flower_socket(server_addr)` before calling `trigger_federated_round()` so missing Flower servers don't hang requests for 60s.

### 4.6. Central Cloud Aggregator Server (`server/`)
- **[`server/config.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/config.py):** Configurable `SERVER_ADDRESS` (`0.0.0.0:8080`), `NUM_ROUNDS` (`3`), `MIN_FIT_CLIENTS` (`1`), `MIN_AVAILABLE_CLIENTS` (`1`), `DB_PATH` (`server/data/server_history.db`).
- **[`server/server_registry.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/server_registry.py):** Thread-safe SQLite WAL registry with `clients`, `rounds`, `contributions`, and `server_logs` tables.
- **[`server/flora_strategy.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/flora_strategy.py):** `FLoRAStrategy` logs client registrations, round configuration, parameter L2 norms (`weight_norm_delta`), sample-weighted averaging of client `ndarrays`, and round completions to `ServerRegistry`.
- **[`server/server.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/server.py):** Starts `fl.server.start_server()` with `FLoRAStrategy`.

### 4.7. React 19 Operations Dashboard (`client/frontend/`)
- **Active Shell ([`App.jsx`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/frontend/src/App.jsx) + [`ClientDashboard.jsx`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/frontend/src/pages/ClientDashboard.jsx)):**
  - Persistent dark slim sidebar (`SlimSidebar.jsx`), top host header (`layout/DashboardHeader.jsx`), floating intrusion alert banner (`GlobalThreatAlert.jsx`), and slide-down Sentinel Config panel (quarantine toggle + firewall IP blocklist).
  - **7 active workspace views** inside `/`:
    1. `CommandCenter.jsx`: Active threats & ingress rate KPIs, Recharts 24H/1H/7D bar chart (`TemporalVolume`), 4 quick-navigation module cards, and live telemetry table with IP copy/block actions.
    2. `IncidentHub.jsx`: Latest incident banner, Stage 2 correlation narrative, 6-class MITRE matrix, interactive SOC immediate-actions checklist, long-term hardening list, and remediation buttons (`Resolve`, `Block Source IP`, `Quarantine`, `Export Dossier` JSON download, `Push Weights`).
    3. `TelemetryMatrix.jsx`: 5 live sensor cards (clickable modality filters), searchable telemetry table, and slide-out Raw JSON Payload Inspector drawer.
    4. `FederatedMesh.jsx`: gRPC connection status, round progress, trainable parameter count, DP display card, manual weight sync button, and synchronization audit table.
    5. `HostHealth.jsx`: CPU, Unified Memory, GPU/MPS VRAM, Uptime cards, 4-stage pipeline latency profiler, and disk footprint breakdown.
    6. `Sandbox.jsx`: Zero-Day toggle switch, 4 trigger buttons (DDoS, SSH Brute Force, Web SQLi, Normal traffic), `.json`/`.csv` file uploader, and 4-stage pipeline execution summary.
    7. `Profile.jsx`: Operator profile, hardware node identity, privacy isolation summary, and firewall/quarantine policy editor.
  - Route `/cloud` mounts `CloudDashboard.jsx`.
  - *(Legacy V1 `EdgeDashboard.jsx` and 8 unmounted widgets in `src/components/` remain in the repo unused by `App.jsx`.)*

### 4.8. Offline ML Pipelines, Scripts & Test Suites
- **Tests:** [`server/test_server.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/test_server.py) (4 unit tests), [`client/edge/test_correlator.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/test_correlator.py) (5-stage APT correlation test), [`client/edge/test_engines.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/test_engines.py) (Correlator + RAG test), [`client/edge/test_federation.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/test_federation.py) (end-to-end Flower round-trip test).
- **Demo & Dataset Scripts:** [`scripts/simulate_attack_campaign.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/scripts/simulate_attack_campaign.py) (7 scenarios including 5-stage APT kill-chain + auto-rotate mode) and [`scripts/download_cloud_dataset.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/scripts/download_cloud_dataset.py).

---

## 5. Code-vs-Docs Gaps, Stubs & Bugs Found During Audit

These are concrete discrepancies discovered by reading the source code alongside the project `.md` documents:

1. **`FedThreatClient.fit()` is a no-op stub (`client/edge/client.py:59-64`):**
   - `fit()` logs `"Training local LoRA adapter on zero-day event..."` and immediately returns unchanged `get_parameters()` (`# Simulated training loop goes here`). No local gradient descent occurs during FL rounds yet.
2. **Server aggregation is homogeneous FedAvg, not heterogeneous-rank FLoRA (`server/flora_strategy.py:117-126`):**
   - `aggregate_fit()` allocates `np.zeros_like(w)` from `client_weights[0][0]` and performs standard weighted averaging. Heterogeneous client ranks (e.g., $r=4, 8, 16$ as described in Paper 4 / FLoRA) would cause shape mismatches.
   - Additionally, `configure_evaluate()`, `aggregate_evaluate()`, and `evaluate()` return empty/None, so `global_loss` in `server_history.db` is always `0.0`.
3. **SQL column bug in `/api/federation_status` (`client/edge/main.py:508`):**
   - `main.py` queries `SELECT timestamp, level, event_type, message FROM server_logs`, whereas `server/server_registry.py:79` defines the column as **`log_level`**. The query raises an `OperationalError`, is swallowed by `except Exception: pass`, and always falls back to 3 hardcoded `audit_logs`.
4. **Hardcoded Federation & Remediation stubs (`client/edge/main.py`):**
   - `/api/federation_status` hardcodes `current_round: 4`, `total_rounds: 10`, `checkpoint: "Checkpoint v3.2-MPS"`, `dp_epsilon: 0.5`, `dp_delta: "10⁻⁵"` instead of reading `rounds`/`clients` from `server_history.db` or a server API.
   - `POST /api/remediation/push_weights` returns a static success JSON without invoking `trigger_federated_round()`.
   - `block_ip` and `quarantine` only update `client_sentinel.db` (no OS-level `pfctl`/`iptables` rules).
5. **Differential Privacy (DP) & Secure Aggregation are UI/API constants only:**
   - Neither `client/edge/client.py` nor `server/flora_strategy.py` implements gradient clipping, Gaussian/Laplace DP noise, $(\epsilon, \delta)$ privacy accounting, Secure Aggregation, or mTLS certificates on Flower gRPC.
6. **Threat-Aware Client Selection ($T_k$) is not yet implemented:**
   - `FLoRAStrategy.configure_fit()` calls `client_manager.sample(...)` (standard sampling). The proposed `T_k = w_n N_k + w_r R_k + w_q Q_k + w_u U_k` selection policy from [`FedThreat_Project_Knowledge_Transfer.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_Project_Knowledge_Transfer.md) and Phase 3 Task 3 is not wired into `server_registry.py` or `flora_strategy.py`.
7. **MITRE 6-Class Mismatch in `IncidentHub.jsx` (`client/frontend/src/pages/IncidentHub.jsx:65-72`):**
   - `IncidentHub.jsx` renders `[T1190, T1059, T1078, T1068, T1070, T1498]`, whereas the trained SecureBERT model (`client/edge/client.py:10-17` & `Notebooks/03e_train_lora_mps.py:81-88`) outputs `[Benign, T1498, T1110, T1059, T1190, T1098]`. Because `T1110` and `T1098` are missing from the UI grid, Auth (`T1110`) and Cloud (`T1098`) detections won't highlight in the matrix.
8. **`CloudDashboard.jsx` (`/cloud`) is 100% static:**
   - Contains hardcoded metrics (`Connected Nodes: 1`, `Global Loss: 0.6421`, hardcoded `10:00:45.015` table rows) and dark-theme CSS classes inside the light shell, with zero backend API calls (`server/` has no HTTP/REST server yet).
9. **Unused Backend Endpoints & Hardcoded UI/Diagnostic Fields:**
   - `/api/active_campaigns` and `/api/correlator_timeline` exist in `main.py`, but `client/frontend/src/api/client.js` never fetches them.
   - `/api/system_status` hardcodes `thermal_status: "Normal • 48°C"` and `vram_usage: 3.1`; `/api/hardware_diagnostics` hardcodes `latency_stages` benchmark strings; `CommandCenter.jsx` hardcodes `Score: 98/100`, `858 Chunks`, `Client Platform: macOS (arm64)`, and `totalNeutralized + 1600`.
   - `/api/threat_distribution` reads ChromaDB (`client_org_profile`, 5 categories, maps cloud to `zero_day`), whereas `ThreatStore.get_distribution()` reads SQLite `categories` (6 categories including `cloud_iam`) and is never called by any endpoint.
10. **Colab Script & Dataset/Model Housekeeping:**
    - `Notebooks/04_colab_flower_server.py` still uses an older prototype strategy (`results[0][1].parameters`) instead of `server/flora_strategy.py` and contains a hardcoded `NGROK_AUTHTOKEN`.
    - `Models/SecureBERT/adapter_config.json` has `lora_alpha=32` (PEFT 0.21.1) while active `client/models/securebert_lora` and `server/models/global_lora_base` have `lora_alpha=16` (PEFT 0.17.1).
    - `Notebooks/` lacks `01c_train_endpoint_xgboost.py` for the serialized `xgboost_endpoint.json` model.
    - `client/edge/client.py` executes `trigger_federated_round()` synchronously inside `async def process_telemetry` (blocks FastAPI event loop while FL runs) and uses `merge_and_unload()` which mutates `self.model` in place.

---

## 6. What Still Needs to Be Implemented (From Project Plans)

Synthesizing [`FedThreat_Execution_Plan.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_Execution_Plan.md), [`FedThreat_Project_Knowledge_Transfer.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_Project_Knowledge_Transfer.md), [`FedThreat_Phase3_Model_Training_System_Status_and_Teammate_Handbook.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_Phase3_Model_Training_System_Status_and_Teammate_Handbook.md), [`FedThreat_Dashboard_UI_Specification.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_Dashboard_UI_Specification.md), and [`FedThreat_System_Testing_and_Evaluation_Report.md`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/FedThreat_System_Testing_and_Evaluation_Report.md):

### 6.1. Core Research & Federated ML Deliverables
1. **Real On-Device LoRA Training in `FedThreatClient.fit()`:**
   - Replace the stub in [`client/edge/client.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/client.py) with an actual PyTorch (`mps`/`cuda`/`cpu`) fine-tuning loop over buffered local anomalies/narratives, returning real training loss and sample counts.
   - Fix `dynamic_merge_and_infer()` so `merge_and_unload()` either operates on a copy or cleanly reloads/re-attaches adapters for subsequent FL rounds.
2. **True Heterogeneous-Rank FLoRA Aggregation (or Formal Rank Standardization):**
   - Implement FLoRA vertical $A$ / horizontal $B$ matrix stacking in [`server/flora_strategy.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/server/flora_strategy.py) if heterogeneous ranks ($r=4, 8, 16$) are to be demonstrated, **or** lock homogeneous $r=8$ FedAvg/FedIT and align documentation/strategy names.
   - Implement `configure_evaluate()` / `aggregate_evaluate()` so real `global_loss` is measured and logged to `server_history.db`.
3. **Threat-Aware Dynamic Client Selection ($T_k$):**
   - Extend `server_registry.py` with per-client threat telemetry/profiles (novelty $N_k$, rarity $R_k$, quality $Q_k$, utility $U_k$ or class counts—without leaking raw logs).
   - Update `FLoRAStrategy.configure_fit()` to prioritize high-threat-value clients with an exploration/fairness constraint (Phase 3 Task 3 & Knowledge Transfer §6).
4. **Privacy Layer (Differential Privacy &/or Secure Aggregation) + Transport Security:**
   - Decide scope (from Knowledge Transfer §19): implement L2 norm clipping + Gaussian/Laplace noise + privacy budget tracking ($\epsilon, \delta$ accountant) in `client.py`, and/or Secure Aggregation / TLS certificates for Flower gRPC so privacy claims match implementation.
5. **Empirical Baselines & Ablation Experiments:**
   - Run Non-IID multi-client splits comparing: Random selection vs. CSFedAvg-inspired vs. Threat-Aware selection; FedAvg vs. FedProx/FedAdam/FLoRA; and No-DP vs. DP ablations. Record per-class recall (especially rare/missing classes), macro-F1, FPR, and communication overhead.

### 6.2. Backend Integration & Bug Fixes
1. **Fix `server_logs` column query** in [`client/edge/main.py`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/edge/main.py#L508) (`log_level` instead of `level`), and read real `rounds` / `clients` metrics for `/api/federation_status`.
2. **Add a lightweight REST/HTTP Status API in `server/`** (e.g., FastAPI on `:8081` alongside Flower `:8080`) so remote edge nodes and `/cloud` can query `server_registry.py` over the network (especially when `server/` runs on Google Colab) instead of reading a local `server_history.db` file path.
3. **Make `POST /api/remediation/push_weights` execute a real FL round** (or background FL sync task) instead of returning a mock dict, and offload `trigger_federated_round()` in `/api/telemetry` to a background worker/threadpool so FastAPI never blocks.
4. **Unify Threat Distribution & Live Metrics:**
   - Align `ThreatStore` (6 categories) and `RAGEngine` (`client_org_profile`) so `/api/threat_distribution` has one consistent source of truth.
   - Replace hardcoded `latency_stages` in `/api/hardware_diagnostics` with rolling measured latencies from `/api/telemetry`.
5. **Synchronize `Notebooks/04_colab_flower_server.py`:**
   - Import/use `FLoRAStrategy` + `ServerRegistry` instead of the `results[0][1].parameters` prototype, and move `NGROK_AUTHTOKEN` to an environment variable.
6. **Add WebSocket Streaming (Phase 3 Task 4):**
   - Add a WebSocket endpoint (e.g., `/ws/telemetry`) in `client/edge/main.py` to stream live detections and Stage 2 kill-chain updates in real time without 3–4s polling lag.

### 6.3. Frontend Dashboard Wiring & Cleanup
1. **Fix MITRE Matrix in [`IncidentHub.jsx`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/frontend/src/pages/IncidentHub.jsx):**
   - Update the 6-class matrix to match SecureBERT's actual trained classes (`Benign`, `T1498`, `T1110`, `T1059`, `T1190`, `T1098`).
2. **Wire Stage 2 Campaign & Timeline Views (Phase 3 Task 4):**
   - Add `fetchActiveCampaigns()` (`/api/active_campaigns`) and `fetchCorrelatorTimeline()` (`/api/correlator_timeline`) to [`client/frontend/src/api/client.js`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/frontend/src/api/client.js) and render an interactive multi-stage kill-chain timeline in `IncidentHub` / `CommandCenter`.
3. **Wire [`CloudDashboard.jsx`](file:///Users/adithyanmanoj/Codes_and_all/Main%20Project/client/frontend/src/pages/CloudDashboard.jsx) (`/cloud`) to Live Server Data:**
   - Replace static JSX and dark-theme CSS classes with live polling/fetching from the `server/` REST API (connected nodes, round history, `global_loss`, contributions, and audit logs).
4. **Replace Remaining Hardcoded UI Values & Expand `Sandbox.jsx`:**
   - Bind `CommandCenter.jsx` (`Score`, `ChromaDB chunks`, `Platform`, `Total Ingress Evaluated`) and `FederatedMesh.jsx` (`current_round`, `dp_epsilon`) to live API fields.
   - Add `Endpoint (Sysmon)` and `Cloud (CloudTrail)` and `5-Stage APT Campaign` buttons to `Sandbox.jsx`, and support multi-row CSV/JSON replay.
   - Clean up unused V1 `EdgeDashboard.jsx` and legacy components in `client/frontend/src/components/`.

### 6.4. Phase 4: Multi-Client Benchmarking & Demo Readiness
1. **Multi-Machine / Multi-Client Physical Federation:**
   - Run 2–3 distinct Edge Sentinel nodes (e.g., MacBook + Windows/Linux laptops or multi-process Non-IID clients) connecting to the central Flower server (`0.0.0.0:8080` or Colab + `pyngrok` TCP tunnel) over 3–5+ federated rounds.
2. **Holdout Zero-Day Replay Benchmark:**
   - Execute the planned `replay_zeroday.py` / `simulate_attack_campaign.py` flow across separate nodes (e.g., Client A observes novel attack -> trains LoRA -> server aggregates & broadcasts -> Client B detects novel attack post-fusion).
3. **End-to-End Resource, Communication & Latency Benchmarking:**
   - Measure per-round payload sizes, training time, convergence curves, and end-to-end latency with live Ollama + Flower active.

---

## 7. Recommended Continuation Order

1. **Quick Wins / Stabilization (1–2 days):** Fix `log_level` SQL bug in `main.py`, align the 6 MITRE classes in `IncidentHub.jsx`, wire `/api/active_campaigns` & `/api/correlator_timeline` into the frontend, and remove `NGROK_AUTHTOKEN` from `04_colab_flower_server.py`.
2. **Core FL Completion (3–4 days):** Implement real PyTorch/MPS training in `FedThreatClient.fit()`, fix `merge_and_unload()` round re-use, implement evaluation callbacks (`global_loss`), and decide + implement FLoRA stacking vs. homogeneous LoRA FedAvg.
3. **Research Contribution & Privacy (3–5 days):** Implement Threat-Aware Client Selection ($T_k$) in `server_registry.py` + `flora_strategy.py` and DP noise/clipping/accounting in `client.py`, then run Non-IID ablation benchmarks against random/CSFedAvg baselines.
4. **Cloud UI & Live Multi-Machine Demo (2–3 days):** Add a `server/` status API for `CloudDashboard.jsx`, wire `push_weights` + WebSocket streaming, and rehearse the 2+ laptop hybrid Cloud–Edge demo.
