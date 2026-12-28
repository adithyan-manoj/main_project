# FedThreat: TA-CSFedAvg++ Implementation, Testing & Server Dashboard Plan

> **Goal:** Upgrade FedThreat's central Flower server from simple equal/weighted client averaging to **TA-CSFedAvg++ (Option 3)** — picking the best **Threat Hunters** + **1 Stability Anchor** every round — while keeping your existing client system working, proving it with proper tests, and visualizing everything in a **brand-new separate Server Dashboard** (separate from the existing Client Dashboard).

---

## 1. The Big Picture (How Everything Connects)

Think of your project as **3 separate parts** running on your laptop (or across separate laptops later):

```text
+=======================================================================+
|  EXISTING CLIENT (Organization Edge Node)  —  Ports 8000 & 5173       |
|  -------------------------------------------------------------------  |
|  [Stage 1] 5x XGBoost Sensors   (client/edge/sensor_manager.py)       |
|                 |                                                     |
|  [Stage 2] TemporalCorrelator   (client/edge/correlator.py)           |
|                 |  (gives: is_campaign, severity, unique_sensors)     |
|  [Stage 3] SecureBERT + LoRA    (client/edge/client.py)               |
|                 |  (NEW: threat_metrics.py builds 4 numbers +         |
|                 |   6-class counts — ZERO raw logs leave!)            |
|  [Stage 4] ChromaDB + Ollama    (client/edge/rag_engine.py)           |
|  [UI]      Existing Client Dashboard (client/frontend/ :5173)         |
+=======================================================================+
                                   |
        gRPC :8080 (ONLY LoRA ΔW weights + 4 scores + class counts)
                                   v
+=======================================================================+
|  CENTRAL SERVER (Upgraded with TA-CSFedAvg++)  —  Port 8080           |
|  -------------------------------------------------------------------  |
|  server/server.py            <- Flower gRPC server (:8080)            |
|  server/flora_strategy.py    <- Calls selector + aggregates LoRA ΔW   |
|  server/client_selector.py   <- [NEW] TA-CSFedAvg++ scoring brain     |
|  server/config.py            <- All tunable weights & mode flags      |
|  server/server_registry.py   <- Saves rounds, clients & scores        |
|  server/data/server_history.db  (SQLite — single source of truth)     |
+=======================================================================+
                                   |
                        Reads SQLite (read-only)
                                   v
+=======================================================================+
|  [NEW] SEPARATE SERVER DASHBOARD (Admin / Evaluator View)             |
|  Ports 8090 (API) & 5174 (UI) — Completely separate from Client UI!   |
|  -------------------------------------------------------------------  |
|  server/dashboard_api.py     <- [NEW] FastAPI server (:8090)          |
|  server/dashboard/           <- [NEW] React + Vite UI (:5174)         |
|                                                                       |
|  Shows: Global FL Progress | Live TA-CSFedAvg++ Leaderboard |         |
|  Hunters vs Anchor | Class Rarity Heatmap | Benchmark Charts | Logs   |
+=======================================================================+
```

### Quick Port Map (Zero Conflicts)

| Service | Folder / File | Port | Status |
| :--- | :--- | :--- | :--- |
| Flower FL Server (gRPC) | `server/server.py` | `8080` | Existing (upgraded) |
| Client Edge API (FastAPI) | `client/edge/main.py` | `8000` | Existing |
| **Client** Dashboard (React) | `client/frontend/` | `5173` | Existing (untouched) |
| **Server** Dashboard API (FastAPI) | `server/dashboard_api.py` | `8090` | **NEW** |
| **Server** Dashboard UI (React) | `server/dashboard/` | `5174` | **NEW** |
| Ollama Local LLM | `ollama serve` | `11434` | Existing (optional) |

---

## 2. Where Every Signal Connects to Your Existing Code

Zero raw packets, IPs, or log text ever leave the client. Each edge client sends only a tiny privacy-safe summary:

| Signal | What It Asks | Existing File It Comes From | Exact Data Sent |
| :--- | :--- | :--- | :--- |
| **Novelty ($N_k$)** | *"Is SecureBERT confused by what I'm seeing?"* | `client/edge/client.py` + `sensor_manager.py` | 1 number (`0.0–1.0`): prediction entropy + anomaly ratio |
| **Rarity ($R_k$)** | *"Do I have a rare attack others rarely see?"* | `client/edge/threat_store.py` (or local dataset) | Tiny dict of class counts, e.g. `{"0": 40, "1": 12, "5": 6}` |
| **Quality ($Q_k$)** | *"Is this a real campaign or random noise?"* | `client/edge/correlator.py` | 1 number (`0.0–1.0`): built from `is_campaign`, `unique_sensors`, `event_count` |
| **Utility ($U_k$)** | *"Will this update actually help the global model?"* | `client/edge/client.py` + `server/flora_strategy.py` | `local_loss` (float) + LoRA cosine alignment vs global $\Delta W$ |

### How the Server Picks Clients Each Round ($K = 3$ Example)

```text
1. Threat Score:     T_k = 0.25*N_k + 0.30*R_k + 0.25*Q_k + 0.20*U_k
2. Final Score:      S_k = T_k + Exploration_Bonus(UCB) - Repeat_Penalty
3. Selection:
     - Slots 1..K-1  -> THREAT HUNTERS (highest S_k)
     - Last slot (1) -> STABILITY ANCHOR (good Q_k + lowest LoRA divergence)
     - Round 1       -> Cold start (samples across clients to build history)
```

*(Note: All 4 weights and hyperparameters live in `server/config.py` so you can switch between `random`, `csfedavg`, `threat_only`, and `ta_csfedavg_pp` with one variable!)*

---

## 3. Existing vs. New Files (Simple Change Map)

### Files We MODIFY (Small, Targeted Changes)

| Existing File | What Changes |
| :--- | :--- |
| `server/config.py` | Add `SELECTION_MODE`, `CLIENTS_PER_ROUND`, `TA_WEIGHTS`, `UCB_BETA`, `REPEAT_PENALTY`, `NUM_ANCHORS`. |
| `server/server_registry.py` | Add **1 new table** (`client_selection_history`) + `record_selection_scores()` and `get_selection_history()`. Keep all existing tables untouched. |
| `server/flora_strategy.py` | In `configure_fit()`, ask `client_selector.py` who to pick (Hunters + Anchor). In `aggregate_fit()`, compute LoRA divergence + cosine alignment and save round metrics to SQLite. |
| `client/edge/client.py` | Add `get_properties()` to report the 4 privacy-safe scalars + class counts before uploading weights. Replace the simulated `fit()` stub with a real 1–2 epoch local LoRA training loop (auto-uses CUDA on RTX 3050, falls back to CPU). |

### Files We CREATE (Brand New)

| New File | Simple Purpose |
| :--- | :--- |
| `client/edge/threat_metrics.py` | Calculates $N_k$ (entropy), $Q_k$ (from `TemporalCorrelator`), `local_loss`, and `class_counts` on the client. |
| `server/client_selector.py` | The TA-CSFedAvg++ brain (plus `random`, `csfedavg`, and `threat_only` modes for comparison). |
| `server/test_client_selector.py` | Fast unit tests checking every math rule (no GPU needed). |
| `scripts/benchmark_selection.py` | Runs the 4-way experiment on your RTX 3050 and exports CSV + comparison graphs. |
| `server/dashboard_api.py` | Separate FastAPI backend (`:8090`) serving SQLite metrics & benchmark results to the new Server Dashboard. |
| `server/dashboard/` | Separate React + Vite Server Dashboard UI (`:5174`). |
| `scripts/start_server_dashboard.ps1` | One-click PowerShell launcher for the new Server Dashboard. |

---

## 4. Step-by-Step Implementation Order

Build it in **6 short, easy steps** so you can test after every single step:

### Step 1 — Build the Selector Brain (`server/client_selector.py`)
- Implement the 4 modes: `random`, `csfedavg`, `threat_only`, `ta_csfedavg_pp`.
- Add config knobs in `server/config.py`.
- Add `client_selection_history` table in `server/server_registry.py`.
- **Check:** Run `server/test_client_selector.py` — passes in < 1 second.

### Step 2 — Connect Edge Clients (`client/edge/threat_metrics.py` + `client/edge/client.py`)
- Build `threat_metrics.py` to compute entropy ($N_k$), campaign quality ($Q_k$), `local_loss`, and `class_counts`.
- Wire `get_properties()` and real local LoRA training into `client/edge/client.py` (using `batch_size=4` on your RTX 3050 4 GB VRAM).
- **Check:** Run a single client round locally and verify the metrics print cleanly (no raw text sent!).

### Step 3 — Connect the Central Flower Server (`server/flora_strategy.py`)
- Call `client_selector.select_clients()` inside `configure_fit()`.
- Compute cosine alignment & LoRA divergence inside `aggregate_fit()`.
- Write every client's scores + role (`hunter`, `anchor`, `skipped`) into `server/data/server_history.db`.
- **Check:** Run 1 server + 2–3 local clients and inspect `server_history.db` rows.

### Step 4 — Generate 6-Class CTI Dataset (for Real Rare-Attack Testing)
Your repo already has `Data/MITRE_ATTACK/enterprise-attack.json` downloaded. Run:
1. `Notebooks/03a_extract_real_cti_dataset.py` (creates `client/data/real_cti_dataset.csv`)
2. `Notebooks/03c_train_val_test_split.py` (creates `train_cti.csv`, `val_cti.csv`, `test_cti.csv`)

### Step 5 — Run Proper Multi-Client Testing & 4-Way Benchmark
- Run `scripts/benchmark_selection.py` comparing all 4 strategies on the exact same Non-IID client split (see Section 5 below).
- Saves `results/selection_benchmark.csv` and `results/selection_comparison.png`.

### Step 6 — Build & Launch the NEW Server Dashboard (`server/dashboard_api.py` + `server/dashboard/`)
- Connect the API directly to `server/data/server_history.db` and `results/selection_benchmark.csv`.
- Open **`http://localhost:5174`** to watch live federated rounds, client selection decisions, and benchmark charts!

---

## 5. How to Properly Test & Verify the Implementation

You should run **4 levels of testing** (from fastest to most impressive for your viva/report):

### Test 1 — Unit Tests (Logic Check, ~1 second, no GPU)
File: `server/test_client_selector.py`
Verify every mathematical guarantee independently:
- [ ] **Rarity test:** A client with rare class `T1098` gets a strictly higher $R_k$ than a client with only Benign/DoS.
- [ ] **Novelty test:** An uncertain softmax output (`[0.2, 0.2, 0.2, 0.2, 0.1, 0.1]`) scores higher $N_k$ than a confident one (`[0.98, 0.01, ...]`).
- [ ] **Quality test:** A correlated multi-sensor campaign (`is_campaign=True`) beats single-packet noise on $Q_k$.
- [ ] **Alignment test:** Opposite/noisy LoRA delta gets lower cosine alignment ($U_k$) than a constructive update.
- [ ] **Fairness test:** A client ignored for 5 rounds gets a UCB exploration boost; a client picked 3 times straight gets a repeat penalty.
- [ ] **Anchor test:** When $K = 3$, TA-CSFedAvg++ always selects **2 Hunters + 1 lowest-divergence quality Anchor** (not 3 Hunters!).

### Test 2 — Privacy Audit Test (Zero Raw Data Check)
Inspect the exact `FitRes.metrics` and `get_properties()` dictionary leaving the client:
- [ ] Assert **no** IP addresses, hostnames, usernames, packet payloads, or incident narrative strings exist in any Flower message.
- [ ] Assert **only** floats (`novelty`, `quality`, `local_loss`), integer counts (`class_counts`), and LoRA parameter arrays cross the gRPC wire.

### Test 3 — Live Multi-Client Flower gRPC Test (Real Client-Server Stack)
Run on your laptop using `127.0.0.1:8080`:
- Start `server/server.py` with `FEDTHREAT_MIN_FIT_CLIENTS=3`, `FEDTHREAT_SELECTION_MODE=ta_csfedavg_pp`.
- Start **3–4 separate client processes** with different profiles:
  - Client A: mostly Benign + DoS (common)
  - Client B: Benign + rare `T1098` Cloud IAM (multi-sensor campaign)
  - Client C: noisy single-packet false positives
  - Client D: balanced clean common attacks (anchor candidate)
- **Pass criteria:**
  - Server picks Client B as **HUNTER** (high $R_k + Q_k$).
  - Server picks Client D (or A) as **ANCHOR** (steady, low divergence).
  - Server down-ranks noisy Client C.
  - All scores and roles appear in `server_history.db` AND live on the **new Server Dashboard (`:5174`)**.

### Test 4 — 4-Way Ablation Benchmark (Report & Viva Proof!)
File: `scripts/benchmark_selection.py`
*(Hardware tip for your **ASUS TUF F15 RTX 3050 4 GB VRAM**: loads **one** frozen SecureBERT backbone on `cuda` and swaps tiny 3.5 MB LoRA adapter dicts per client in RAM — stays comfortably under **2 GB VRAM**!)*

**Setup:** 10 simulated Non-IID clients, **$K = 3$ selected per round**, **12–15 rounds**, same random seed across all 4 strategies:
- 7 normal clients (Benign + DoS + Brute Force)
- 2 rare-threat clients (`T1098` Cloud IAM & `T1190` Web Exploit)
- 1 noisy client (flipped labels + low `Q_k`)

**Compare these 4 strategies side-by-side:**
1. **`random`** — Baseline random sampling
2. **`csfedavg`** — Reference paper (Zhang et al., 2021) — low divergence / IID-biased
3. **`threat_only`** — Top-$K$ by $T_k$ only (no Anchor, no UCB/fairness)
4. **`ta_csfedavg_pp`** — Your full proposed method (Hunters + 1 Anchor + UCB + Repeat Penalty)

**Metrics to record & check (what "success" looks like):**

| Metric | Random | CSFedAvg | Threat-Only | TA-CSFedAvg++ (Target) |
| :--- | :---: | :---: | :---: | :---: |
| **Overall Accuracy** | Medium | High | Drops / unstable | **Highest (or tied best)** |
| **Macro-F1** | Low–Med | Medium | Medium | **Highest** |
| **Rare-Class Recall (`T1098`/`T1190`)** | Low | Lowest | High | **High (fast catch-up)** |
| **Benign / Common Recall** (no forgetting) | Medium | High | Drops | **High (thanks to Anchor!)** |
| **Noisy-Client Selection Rate** | ~10% | Varies | Low–Med | **Lowest** |
| **Client Fairness (Gini / max streak)** | Fair | Biased | Over-picks rare | **Balanced** |

---

## 6. Design Plan for the NEW Separate Server Dashboard (`:5174`)

This is **completely separate** from your existing Client Dashboard (`:5173`).
- **Client Dashboard (`:5173`)** = *What one organization's laptop sees (SOC analyst view).*
- **Server Dashboard (`:5174`)** = *What the central federated coordinator sees (admin / viva / researcher view — zero raw client data!).*

### Backend API Endpoints (`server/dashboard_api.py` on `:8090`)

| Endpoint | Returns |
| :--- | :--- |
| `GET /api/server/overview` | Server status, active strategy (`ta_csfedavg_pp`), current round, total clients, total rounds, average aggregation time, global loss, **zero-raw-data compliance badge**. |
| `GET /api/server/clients` | All registered org clients, online status, total samples, times selected, current streak, last active time, last assigned role (`HUNTER` / `ANCHOR` / `SKIPPED`). |
| `GET /api/server/selection/latest` | Full scoring breakdown for the latest round: $N_k, R_k, Q_k, U_k, T_k$, UCB bonus, repeat penalty, final $S_k$, cosine alignment, LoRA divergence, role. |
| `GET /api/server/selection/history` | Round-by-round selection history (filterable by `round_num`) for timeline replay. |
| `GET /api/server/class_distribution` | Aggregated **privacy-safe class counts** across clients (heatmap matrix: Clients x 6 MITRE Classes). |
| `GET /api/server/rounds` | Chronological round history (`round_num`, `num_clients`, `duration_ms`, `global_loss`, `status`). |
| `GET /api/server/benchmark` | Reads `results/selection_benchmark.csv` to plot the 4-way comparison charts directly in the UI. |
| `GET /api/server/logs` | Live immutable SQLite audit log stream (`server_logs`). |
| `POST /api/server/config` | *(Optional live demo control)* Switch `SELECTION_MODE` (`random` / `csfedavg` / `threat_only` / `ta_csfedavg_pp`) and adjust weights `wN, wR, wQ, wU` for the next round! |

### What MUST Be Included on the New Server Dashboard (5 Clean Pages / Tabs)

#### Page 1 — **Federation Overview (Home)**
- **Top KPI Cards (4–5 cards):**
  - Active Strategy badge (e.g. `TA-CSFedAvg++`) + `ONLINE` status
  - Current Round (e.g. `Round 6 / 12`)
  - Registered Clients vs Selected This Round (e.g. `10 Online • 2 Hunters • 1 Anchor`)
  - Avg Aggregation Latency (`ms`) + Payload Size (`3.56 MB LoRA ΔW`)
  - Privacy Banner: **`ZERO RAW DATA • Scores + Counts + LoRA Weights Only`**
- **Global Training Health Charts:**
  - Round-by-round **Global Loss / Accuracy** line chart
  - **Aggregation Time per Round** bar chart
- **Live Round Snapshot:** Shows the exact 3 clients picked in the latest round — 2 highlighted purple/amber as **`HUNTER`**, 1 highlighted green/blue as **`ANCHOR`**.

#### Page 2 — **Client Selection & TA-CSFedAvg++ Brain (Main Demo Page!)**
- **Interactive Client Leaderboard Table (sortable):**
  - Columns: `Client / Org` | `Role Badge` (`HUNTER` / `ANCHOR` / `COLD START` / `SKIPPED`) | `N_k (Novelty)` | `R_k (Rarity)` | `Q_k (Quality)` | `U_k (Utility)` | `T_k (Threat)` | `+UCB` | `-Penalty` | **`Final S_k`** | `Cosine Align` | `LoRA Divergence`
- **4-Signal Radar or Stacked Bar Chart:** Click any client to visually see *why* it won (e.g., "Org B won because Rarity = 0.92 and Quality = 0.88").
- **Weight Tuning Panel (for viva demos):** Sliders showing `wN=0.25, wR=0.30, wQ=0.25, wU=0.20`, `UCB β`, and `Repeat Penalty γ` so evaluators can see the math is real and configurable.
- **Why-Not Panel:** Shows why skipped/noisy clients were NOT picked (e.g., `"Client C skipped: low Q_k (0.18), high divergence"`).

#### Page 3 — **Threat Rarity & Fairness Analytics**
- **Client × MITRE Class Heatmap (6 classes):** Instantly shows which organization is the only one seeing a rare attack (`T1098` / `T1190`) — makes the value of Rarity ($R_k$) obvious in 2 seconds!
- **Selection Frequency Bar Chart (Fairness):** How many times each client was picked across all rounds (proves UCB + Repeat Penalty prevent one client from monopolizing training).
- **Round-by-Round Selection Timeline Grid:** Colored matrix (`Round 1..15` × `Client 1..10`) showing `H` (Hunter), `A` (Anchor), or `-` (Skipped) in every round.

#### Page 4 — **4-Way Benchmark Comparison (Viva / Paper Results)**
Reads directly from `results/selection_benchmark.csv` and renders clean interactive Recharts graphs comparing **`Random`**, **`CSFedAvg`**, **`Threat-Only`**, and **`TA-CSFedAvg++`**:
- Line chart 1: **Overall Accuracy vs. Round**
- Line chart 2: **Macro-F1 vs. Round**
- Line chart 3: **Rare-Class Recall (`T1098` / `T1190`) vs. Round**
- Line chart 4: **Benign / Common Class Recall vs. Round** *(proves the Anchor prevents forgetting!)*
- Bar chart: **Noisy-Client Selection Rate (%)** *(lower is better!)*
- Summary Comparison Table showing the final winning row highlighted.

#### Page 5 — **Live Audit Logs & Privacy Proof**
- Filterable table of `server_logs` (filter by `CLIENT_REGISTERED`, `ROUND_CONFIGURED`, `SELECTION_DECISION`, `CONTRIBUTION_RECORDED`, `ROUND_COMPLETED`, `SERVER_ERROR`).
- **Payload Inspector Card:** Shows a sample JSON of what the server actually received from a client (`novelty_score`, `quality_score`, `local_loss`, `class_counts`, `tensor_count: 52`, `size_mb: 3.56`) — visual proof that **zero raw logs, IPs, or packets** ever enter the server!

### Visual Style Suggestion
- Use a crisp **light/dark-slate technical ops aesthetic** distinct from the Client Dashboard (e.g., **indigo/emerald for Hunters/Anchors**, clear color-coded role pills, auto-refresh every 3 seconds with a live pause toggle).
- Keep the tech stack identical to what you already know: **React + Vite + Tailwind CSS + Recharts + Lucide Icons** (so zero new frameworks to learn!).

---

## 7. Final Checklist Before You Demo / Viva

- [x] `server/client_selector.py` + `server/test_client_selector.py` passing 100% (10/10 OK)
- [x] `client/edge/threat_metrics.py` + `client/edge/client.py` sending only 4 scalars + class counts + LoRA ΔW (`test_threat_metrics.py`: 5/5 OK, privacy guard passing, RTX 3050 CUDA + `use_kernels=False` verified)
- [x] `server/flora_strategy.py` logging Hunters, Anchors, and full score breakdown to SQLite with live `selector_config.json` hot-reload (`test_flora_strategy.py`: 3/3 OK)
- [x] 6-class authentic CTI dataset extracted & stratified (`client/data/train_cti.csv`, `val_cti.csv`, `test_cti.csv` — 1,896 samples, 316/class)
- [x] `client/edge/main.py` wired end-to-end (passes `correlator_incidents`, fixed `level` → `log_level` SQL bug, reads real rounds & selection decisions)
- [x] Separate **White Server Dashboard** built & production-build verified (`npm run build`: ✓ 1.48s) on **`http://localhost:5174`** (API on `:8090`) alongside existing Client Dashboard on **`http://localhost:5173`** (API on `:8000`)
- [ ] *Optional manual run:* Execute `.\venv\Scripts\python.exe scripts\benchmark_selection.py --rounds 5 --clients 6 --k 3 --offline` on your laptop to generate `results/selection_benchmark.csv` & `results/selection_comparison.png` and populate the **4-Way Benchmark** tab
- [x] One-line summary ready for viva: *"Reference paper CSFedAvg ignores rare-attack clients because they look Non-IID; Threat-Only forgets common traffic and is hurt by noise. TA-CSFedAvg++ picks **K−1 Threat Hunters + 1 Stability Anchor** using Novelty, Rarity, Quality, and LoRA Cosine Alignment — with zero raw data leaving any client."*
