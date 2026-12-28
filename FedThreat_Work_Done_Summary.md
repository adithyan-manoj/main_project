# FedThreat: Complete Work Done Summary, Outputs & Value Guide

> **Last Updated:** 24 December 2026  
> **Machine / Environment:** ASUS TUF Gaming F15 • Windows 11 Home • NVIDIA GeForce RTX 3050 Laptop GPU (`4096 MiB` VRAM, driver `617.14`)  
> **Purpose of this file:** An exact, honest record of everything set up, fixed, implemented, tested, and verified so far — plus plain-English explanations of every output number from the live **TA-CSFedAvg++** client selection run.

---

## 1. Environment & Versions Verified

| Component | Verified Value / Status |
| :--- | :--- |
| **Python Virtual Environment** | `venv\Scripts\python.exe` (Python `3.11.9`) |
| **PyTorch + CUDA** | `2.6.0+cu124` • `CUDA: True` • `NVIDIA GeForce RTX 3050 Laptop GPU` |
| **Federated Learning** | `flwr 1.32.1` |
| **ML / NLP / Vector DB** | `xgboost 3.2.0` • `transformers 5.27.1` • `peft 0.22.0` • `chromadb 1.5.9` |
| **Frontend Runtime** | Node `v24.18.1` • npm `12.0.2` |
| **Local LLM** | Ollama installed & responding live (`llama3.1:8b` generated real JSON advisories for host `HOPE`) |
| **GPU Mode** | RTX 3050 (`Standard` mode in Armoury Crate / Windows High Performance for `venv\Scripts\python.exe` and `ollama.exe`) |

---

## 2. Models, Weights & Datasets Placed / Generated

### A. Trained Weights Copied Into Runtime Folders
| Source (`weights\Models\`) | Copied To | Exact Verified Details |
| :--- | :--- | :--- |
| `XGBoost\*` | `client\models\xgboost\` | 5 XGBoost models (`xgboost_baseline.json`, `xgboost_auth.json`, `xgboost_endpoint.json`, `xgboost_web.json`, `xgboost_cloud.json`), 4 `*_scaler.pkl` files, 5 `top_*_features.json` files |
| `SecureBERT\*` | `client\models\securebert_lora\` & `server\models\global_lora_base\` | `adapter_model.safetensors` (`3,555,504` bytes, `52` tensors, `out_proj.weight` shape **`[2, 768]`** = 2-class binary baseline, `lora_alpha=32`, `peft_version=0.21.1`) + matching `adapter_config.json` |

### B. Local Vector Database (Stage 4 RAG)
- Built `Data\MITRE_ATTACK\chroma_db` using `Notebooks\02_build_mitre_rag.py` (with `enterprise-attack.json` and `all-MiniLM-L6-v2` embeddings).

### C. Authentic 6-Class CTI Dataset (Phase 4)
Extracted via `Notebooks\03a_extract_real_cti_dataset.py` (integrated **MITRE ATT&CK STIX 2.1**, **MITRE TRAM**, and **Sarahwei CTI**; `HoangCuongNguyen` printed a local cache `[Errno 22]` warning and was skipped) and split 80:10:10 via `Notebooks\03c_train_val_test_split.py`:

| Class ID | Class Label | Unique Real Found | Selected (Balanced) | Train (80%) | Val (10%) | Test (10%) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `0` | Benign / Defensive Operations | 1,270 | 316 | 253 | 31 | 32 |
| `1` | T1498: Denial of Service & Impact | 316 | 316 | 253 | 32 | 31 |
| `2` | T1110: Brute Force & Credential Access | 995 | 316 | 253 | 31 | 32 |
| `3` | T1059: Command and Scripting Interpreter | 2,594 | 316 | 252 | 32 | 32 |
| `4` | T1190: Exploit Public-Facing Application | 585 | 316 | 252 | 32 | 32 |
| `5` | T1098: Account Manipulation & Priv Escalation | 1,390 | 316 | 253 | 32 | 31 |
| **Total** | **All 6 Classes** | — | **1,896** | **1,516** | **190** | **190** |

Files created:
- `client\data\real_cti_dataset.csv` & `.json`
- `client\data\train_cti.csv`, `val_cti.csv`, `test_cti.csv`

---

## 3. All Bugs Fixed

| File | Bug Found | Fix Applied |
| :--- | :--- | :--- |
| `server/server_registry.py` | Duplicate `_get_connection()` method remained below the `@contextmanager` version, so SQLite handles never closed on Windows and `test_registry.db` kept stale rows (`2 != 0`). | Removed the duplicate old method so every DB call cleanly commits/rolls back and closes. |
| `server/test_server.py` | Leftover `-wal`/`-shm` SQLite files caused cross-test pollution on Windows. | Added `_cleanup_db()` in `setUp()` and `tearDown()`. |
| `client/edge/client.py` | Hardcoded `num_labels=6` crashed when loading the actual **2-class** `[2, 768]` `adapter_model.safetensors`. | Auto-detects `num_labels` from `adapter_model.safetensors` (`2` now, automatically `6` when a 6-class adapter is added). |
| `client/edge/client.py` | `transformers 5.27.1` tried to fetch `kernels-community/activation` online when switching `.eval()` → `.train()`, crashing offline. | Passed `use_kernels=False` (with fallback for older versions) and set `base_model.use_kernels = False`. |
| `client/edge/main.py` | Silent SQL bug queried non-existent column `level` instead of `log_level` in `server_logs`, causing fake fallback audit logs. | Fixed to `log_level`, wired real `rounds` + `client_selection_history`, and passed `correlator.correlated_incidents` into `trigger_federated_round()`. |
| `scripts/start_server_dashboard.ps1` | Re-running triggered Vite's `vite:command-lock` error on port `5174` (duplicate PID). | Added port-in-use checks (`8090`, `5174`) and a `-Restart` flag. |
| `scripts/benchmark_selection.py` | Output stayed buffered when run in background/redirected logs. | Added `flush=True` to live round print lines. |

---

## 4. Everything Implemented (Phases 1–6)

### Modified Existing Files
- **`server/config.py`** — Added `SELECTION_MODE` (`"ta_csfedavg_pp"`), `CLIENTS_PER_ROUND` (`3`), `NUM_ANCHORS` (`1`), `TA_WEIGHTS` (`0.25, 0.30, 0.25, 0.20`), `UCB_BETA` (`0.15`), `REPEAT_PENALTY_GAMMA` (`0.10`), `ANCHOR_MIN_QUALITY` (`0.30`), `TARGET_SAMPLE_COUNT` (`50`), `SELECTION_SEED` (`42`), `MITRE_CLASS_NAMES`.
- **`server/server_registry.py`** — Added `client_selection_history` table (+ round/client indexes) and methods: `record_selection_scores()`, `get_selection_history()`, `get_latest_selection_round()`, `get_client_selection_stats()`, `get_aggregated_class_counts()`.
- **`server/flora_strategy.py`** — Connected `ClientSelector`, Flower `get_properties()` probing, LoRA cosine alignment & L2 divergence, `NaN`/`Inf` update dropping, real weighted `global_loss`, and **live `selector_config.json` hot-reload** on every round.
- **`server/server.py`** — Passes and logs `SELECTION_MODE`, `CLIENTS_PER_ROUND`, `NUM_ANCHORS`.
- **`client/edge/client.py`** — Added `select_device()` (`cuda` → `mps` → `cpu`), `get_properties()`, real local `AdamW` LoRA training loop in `fit()` (`batch_size=4`, 4 GB VRAM safe), and real softmax `dynamic_merge_and_infer()`.
- **`client/edge/main.py`** — Wired end-to-end correlator incidents, real SQLite `log_level`/rounds/selection readout, and CUDA checkpoint badge label.

### New Files Created
- **Implementation Plan:** `FedThreat_TA_CSFedAvg_Implementation_Plan.md`
- **TA-CSFedAvg++ Engine:** `server/client_selector.py` (`random`, `csfedavg`, `threat_only`, `ta_csfedavg_pp`)
- **Edge Metrics & Privacy Guard:** `client/edge/threat_metrics.py` (`assert_privacy_safe()` blocks IPs, hostnames, usernames, text, non-scalars)
- **NEW Separate White Server Dashboard:**
  - Backend API (`:8090`, 11 routes): `server/dashboard_api.py`
  - React + Vite + Tailwind + Recharts UI (`:5174`, **white theme**, 5 pages): `server/dashboard/`
    - `OverviewPage.jsx`, `SelectionPage.jsx`, `RarityPage.jsx`, `BenchmarkPage.jsx`, `LogsPage.jsx`, `RoleBadge.jsx`
- **Tests:** `server/test_client_selector.py`, `server/test_flora_strategy.py`, `client/edge/test_threat_metrics.py`
- **Helper Scripts:**
  - `scripts/run_checks.ps1` (runs all 7 checks + optional `-WithFederation`)
  - `scripts/start_all.ps1` (launches core stack + optional `-WithServerDashboard` and `-ForceCpu`)
  - `scripts/start_server_dashboard.ps1` (starts `:8090` + `:5174` with port check & `-Restart`)
  - `scripts/verify_client_selection.py` (5-org × 5-round TA-CSFedAvg++ verifier; `--write-to-dashboard` populates live UI)
  - `scripts/audit_selection_math.py` (independent formula & privacy auditor on `server_history.db`)
  - `scripts/benchmark_selection.py` (4-way GPU benchmark script — ready for manual run)

---

## 5. Exact Test & Verification Outputs

| Test / Check | Exact Result | What It Proves |
| :--- | :--- | :--- |
| `server/test_server.py` | **`Ran 4 tests in 0.093s — OK`** | SQLite schema, client registration, contribution/round recording, strategy init & clean Windows teardown all work. |
| `server/test_client_selector.py` | **`Ran 10 tests in 0.047s — OK`** | Entropy novelty, rarity, campaign quality, cosine alignment, zero-norm/NaN safety, Round-1 cold start, Hunter+Anchor split, UCB, repeat penalty, all 4 modes, SQLite streak persistence all pass. |
| `server/test_flora_strategy.py` | **`Ran 3 tests in 0.265s — OK`** | Multi-round `configure_fit` → `aggregate_fit`, SQLite logging, `NaN` update drop, and legacy client fallback all pass. |
| `client/edge/test_threat_metrics.py` | **`Ran 5 tests in 5.930s — OK`** | Privacy guard blocks leaks; real RTX 3050 CUDA run reported `N=0.850, Q=0.705, loss=0.694, n=2`, trained LoRA weights (`delta_norm > 0`), and ran softmax `merge_and_unload()`. |
| `client/edge/test_correlator.py` | **PASS** (harmless sklearn `InconsistentVersionWarning`: 1.4.0/1.6.1 → 1.9.1) | All 5 XGBoost sensors loaded and correlated the 5-stage campaign: Web `99.0%` (`MEDIUM`) → Auth `100.0%` (`HIGH`) → Endpoint `98.0%` (`CRITICAL`) → Cloud `100.0%` (`CRITICAL`) → Network `98.0%` (`CRITICAL`). |
| `client/edge/test_engines.py` | **PASS** | ChromaDB retrieved 3 MITRE chunks for `T1498`; Ollama returned live tailored JSON mitigation advisory for host `HOPE`. |
| `client.edge.main` import check | **`IMPORT OK! Routes: 23`** | FastAPI Edge API loads all 5 sensors and both ChromaDB collections; live dashboard polling returned **`200 OK`**. |
| `server/dashboard_api.py` check | **11 routes verified** | All Server Dashboard endpoints load and serve JSON cleanly on `:8090`. |
| `server/dashboard` `npm run build` | **`✓ built in 1.48s`** (0 errors) | White Server Coordinator Dashboard compiles cleanly for production. |
| `scripts/audit_selection_math.py` | **`PRIVACY CHECK: PASS (0 leaks)` • `MATH AUDIT: PASS (0 mismatches)`** | Every single score, UCB bonus, penalty, Hunter cutoff, and Anchor divergence rule in live `server_history.db` is mathematically exact. |

---

## 6. What Every Value & Column Means (Plain-English Guide)

| Column / Symbol | Range | Simple Meaning |
| :--- | :---: | :--- |
| **`N_k` (Novelty)** | `0.00 – 1.00` | *How confused is SecureBERT?* Higher = more uncertain (entropy) + higher Stage-1 anomaly ratio. |
| **`R_k` (Rarity)** | `0.00 – 1.00` | *How rare are this client's attack classes globally?* Uses inverse sqrt of global class counts (`class_counts`). |
| **`Q_k` (Quality)** | `0.00 – 1.00` | *How trustworthy is this client's data?* `0.5 × campaign_rate + 0.3 × min(1, n/50) + 0.2 × sensor_conf`. Filters out noisy single-packet false alarms (`Q_min = 0.30`). |
| **`U_k` (Utility)** | `0.00 – 1.00` | *Will this update help the global model?* Combines normalized `local_loss` and LoRA cosine alignment (`0.5 × norm_loss + 0.5 × alignment`). |
| **`T_k` (Threat Score)** | `0.00 – 1.00` | Weighted score: `0.25·N_k + 0.30·R_k + 0.25·Q_k + 0.20·U_k`. |
| **`+UCB` (Exploration)** | `≥ 0` | Bonus `0.15 × sqrt(ln(round + 1) / (times_selected + 1))`. Gives ignored clients a boost so no org is forgotten forever. |
| **`−Pen` (Repeat Penalty)** | `≥ 0` | Penalty `0.10 × consecutive_streak`. Stops the same client from monopolizing every round. |
| **`S_k` (Final Score)** | scalar | `T_k + UCB − Penalty`. Used to rank **Threat Hunters**. |
| **`div` (LoRA Divergence)** | `≥ 0` | L2 distance `||ΔW_k − ΔW_global||`. Lower = steadier / closer to global model (**ideal Stability Anchor**). Huge = wild / noisy update! |
| **`Role`** | tag | `cold_start` (Round 1 gathering profiles) • **`hunter`** (top `K−1` by `S_k`) • **`anchor`** (1 steady client with `Q_k ≥ 0.30` and lowest `div`) • `skipped` (not picked). |

---

## 7. Exact Example Run We Executed & Audited

**Command used:**
```powershell
.\venv\Scripts\python.exe scripts\verify_client_selection.py --write-to-dashboard --clear-first
.\venv\Scripts\python.exe scripts\audit_selection_math.py
```
**Config:** `mode = ta_csfedavg_pp`, `K = 3` (`2 Hunters + 1 Anchor`), `wN=0.25, wR=0.30, wQ=0.25, wU=0.20`, `β=0.15`, `γ=0.10`, `Q_min=0.30`.  
*(Note: This is a **simulated 5-organization Flower strategy run** executing the real `FLoRAStrategy`, `ClientSelector`, and `ServerRegistry` code and saving directly into `server/data/server_history.db`.)*

### Client Profiles (Zero Raw Logs)
- `org-a-common`: Benign/DoS/Brute Force (`{"0":42,"1":21,"2":12}`), steady quality (`Q=0.78`).
- `org-b-rare-cloud`: Holds **ONLY** rare **`T1098` Cloud IAM** (`{"0":14,"5":36}`), high novelty (`N=0.91`), high quality (`Q=0.92`).
- `org-c-noisy-fp`: Small noisy client (`n=5`, `{"0":2,"1":3}`), **low quality (`Q=0.14`)**, destructive opposite LoRA delta (`[-1.8, 1.4, -0.9, 0.6]`).
- `org-d-rare-web`: Holds **ONLY** rare **`T1190` Web Exploit** (`{"0":15,"4":30}`), high novelty (`N=0.84`), high quality (`Q=0.89`).
- `org-e-steady-anchor`: Common traffic (`{"0":48,"1":18,"2":10,"3":9}`), high quality (`Q=0.88`), very steady LoRA (`[0.99, 0.03, 0.02, 0.01]`).

### Round-by-Round Actual Output (Verified 25/25 PASS)

#### Round 1 — Cold Start (`Global Loss: 0.7961`)
*No prior history exists, so TA-CSFedAvg++ picks the top 3 quality/sample orgs to gather initial profiles:*
| Client | Role | `N_k` | `R_k` | `Q_k` | `U_k` | `T_k` | `+UCB` | `−Pen` | `S_k` | `div` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `org-b-rare-cloud` | `cold_start` | 0.91 | 0.45 | 0.92 | 1.00 | 0.794 | +0.125 | −0.000 | **0.919** | 0.0000 |
| `org-d-rare-web` | `cold_start` | 0.84 | 0.47 | 0.89 | 0.83 | 0.741 | +0.125 | −0.000 | **0.866** | 0.0000 |
| `org-e-steady-anchor` | `cold_start` | 0.24 | 0.45 | 0.88 | 0.00 | 0.414 | +0.125 | −0.000 | **0.539** | 0.0000 |
| `org-c-noisy-fp` | `skipped` | 0.58 | 0.40 | 0.14 | 0.54 | 0.410 | +0.125 | −0.000 | 0.535 | 0.0000 |
| `org-a-common` | `skipped` | 0.28 | 0.40 | 0.78 | 0.09 | 0.402 | +0.125 | −0.000 | 0.527 | 0.0000 |

#### Round 2 — First TA-CSFedAvg++ Round (`Global Loss: 0.6299`)
*Both rare-threat orgs win **Hunter** slots; `org-e-steady-anchor` has the lowest divergence (`0.3861`) and wins **Anchor**; noisy `org-c` is skipped (`Q_k = 0.14 < 0.30`):*
| Client | Role | `T_k` | `+UCB` | `−Pen` | `S_k` | `div` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `org-b-rare-cloud` | **`hunter`** | 0.787 | +0.111 | −0.100 | **0.798** | 0.5307 |
| `org-d-rare-web` | **`hunter`** | 0.749 | +0.111 | −0.100 | **0.760** | 0.5864 |
| `org-e-steady-anchor` | **`anchor`** | 0.511 | +0.111 | −0.100 | 0.522 | **0.3861** |
| `org-c-noisy-fp` | `skipped` | 0.410 | +0.157 | −0.000 | 0.567 | 0.0000 |
| `org-a-common` | `skipped` | 0.402 | +0.157 | −0.000 | 0.559 | 0.0000 |

#### Round 3 — Continued Rare Learning + Stability (`Global Loss: 0.4984`)
*Same winning trio (`org-b`, `org-d` Hunters; `org-e` Anchor `div=0.4045`). Repeat penalty grows to `−0.200`, while skipped clients' UCB grows to `+0.177`:*
| Client | Role | `T_k` | `+UCB` | `−Pen` | `S_k` | `div` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `org-b-rare-cloud` | **`hunter`** | 0.745 | +0.102 | −0.200 | **0.647** | 0.5560 |
| `org-d-rare-web` | **`hunter`** | 0.706 | +0.102 | −0.200 | **0.608** | 0.6143 |
| `org-e-steady-anchor` | **`anchor`** | 0.475 | +0.102 | −0.200 | 0.377 | **0.4045** |
| `org-c-noisy-fp` | `skipped` | 0.410 | +0.177 | −0.000 | 0.586 | 0.0000 |
| `org-a-common` | `skipped` | 0.402 | +0.177 | −0.000 | 0.579 | 0.0000 |

#### Round 4 — UCB Exploration & Fairness Check (`Global Loss: 0.1941`)
*After 3 straight rounds (`−0.300` penalty on `org-b` and `org-d`), **UCB exploration (`+0.190`)** checks on the two unseen clients (`org-c` and `org-a`) while keeping `org-e` as Anchor:*
| Client | Role | `T_k` | `+UCB` | `−Pen` | `S_k` | `div` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `org-c-noisy-fp` | **`hunter`** *(explored once)* | 0.410 | +0.190 | −0.000 | **0.600** | 0.0000 |
| `org-a-common` | **`hunter`** *(explored once)* | 0.402 | +0.190 | −0.000 | **0.593** | 0.0000 |
| `org-e-steady-anchor` | **`anchor`** | 0.475 | +0.095 | −0.300 | 0.270 | **0.4229** |
| `org-b-rare-cloud` | `skipped` *(cooling down)* | 0.745 | +0.095 | −0.300 | 0.540 | 0.5812 |
| `org-d-rare-web` | `skipped` *(cooling down)* | 0.706 | +0.095 | −0.300 | 0.501 | 0.6423 |

#### Round 5 — Self-Correction & Anchor Rotation (`Global Loss: 0.3363`)
*Having probed `org-c` and `org-a` in Round 4, the server now knows their real LoRA divergence! It **immediately rejects noisy `org-c` (`div=3.7561`, `Q_k=0.14`)**, brings rare-threat Hunters `org-b` and `org-d` back with reset streaks, and **rotates `org-a-common` in as the new Anchor** (lowest divergence `0.1378` vs `0.2292` and `3.7561`):*
| Client | Role | `T_k` | `+UCB` | `−Pen` | `S_k` | `div` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `org-b-rare-cloud` | **`hunter`** | 0.728 | +0.100 | −0.000 | **0.828** | 0.7133 |
| `org-d-rare-web` | **`hunter`** | 0.666 | +0.100 | −0.000 | **0.766** | 0.8774 |
| `org-a-common` | **`anchor`** *(rotated!)* | 0.488 | +0.142 | −0.100 | 0.530 | **0.1378** |
| `org-c-noisy-fp` | `skipped` *(rejected!)* | 0.399 | +0.142 | −0.100 | 0.441 | **3.7561** |
| `org-e-steady-anchor` | `skipped` *(cooling down)* | 0.510 | +0.090 | −0.400 | 0.200 | 0.2292 |

### Calculator Hand-Check (Round 5 — `org-b-rare-cloud`)
- `T_k = 0.25(0.91) + 0.30(0.45) + 0.25(0.92) + 0.20(0.67) = 0.2275 + 0.135 + 0.230 + 0.134 = 0.7265 ≈ 0.728` *(small rounding from unrounded `U_k`)*
- `UCB = 0.15 × sqrt(ln(6) / (3 + 1)) = 0.15 × sqrt(1.7918 / 4) = 0.100`
- `Penalty = 0.10 × 0 = 0.000` (was skipped in Round 4)
- `S_k = 0.728 + 0.100 − 0.000 = 0.828` ✅

---

## 8. Port Map & Quick Commands

| Service | Port | URL / Command |
| :--- | :---: | :--- |
| Flower FL Server (gRPC) | `8080` | `scripts\start_all.ps1 -WithServerDashboard` |
| Client Edge FastAPI | `8000` | `http://127.0.0.1:8000/docs` |
| Existing Client Dashboard | `5173` | `http://localhost:5173` |
| Server Dashboard API | `8090` | `http://127.0.0.1:8090/docs` |
| **NEW White Server Dashboard** | `5174` | `http://localhost:5174` (`scripts\start_server_dashboard.ps1 -Restart`) |
| Ollama LLM (optional) | `11434` | `ollama serve` |

```powershell
# Re-run all 7 checks
powershell -ExecutionPolicy Bypass -File scripts\run_checks.ps1

# Re-audit live selection math & privacy
.\venv\Scripts\python.exe scripts\audit_selection_math.py

# Refresh dashboard with 5-org x 5-round TA-CSFedAvg++ execution
.\venv\Scripts\python.exe scripts\verify_client_selection.py --write-to-dashboard --clear-first
```

---

## 9. Honest Status of Remaining Optional Work

- **4-Way GPU Benchmark (`scripts/benchmark_selection.py`):** Script is built & syntax-verified (`flush=True` added). An initial 12-round × 10-client FP32 run ran smoothly at **99% RTX 3050 utilization / `1,154 MiB` of `4,096 MiB` VRAM**, then was stopped early to avoid a long runtime. Run a shorter benchmark manually anytime you want real `results/selection_benchmark.csv` + `results/selection_comparison.png` to populate the **4-Way Benchmark** tab:
  ```powershell
  .\venv\Scripts\python.exe scripts\benchmark_selection.py --rounds 5 --clients 6 --k 3 --offline
  ```
- **6-Class SecureBERT LoRA Weights:** The currently supplied `adapter_model.safetensors` is a **2-class** binary baseline (`[2, 768]`). All 6-class CTI dataset splits (`train_cti.csv`, `val_cti.csv`, `test_cti.csv`) are now generated and ready whenever a 6-class adapter is trained and dropped into `client\models\securebert_lora\` and `server\models\global_lora_base\` (`client.py` auto-detects `num_labels=6` with zero code changes).
- **Simulation vs. Multi-Laptop:** The 5-org × 5-round run currently in `server_history.db` executes the real `FLoRAStrategy`, `ClientSelector`, and `ServerRegistry` code with simulated org inputs — multi-physical-laptop gRPC deployment can be run by pointing separate laptops' `FEDTHREAT_SERVER_ADDRESS` at the coordinator IP on port `8080`.
