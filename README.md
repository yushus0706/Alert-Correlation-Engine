# C2: Alert Correlation & Risk-Prioritization Engine

**Turning noisy SIEM firehoses into ranked, explainable attack stories.**

**Live Demo:** [alert-correlation-engine.onrender.com](https://alert-correlation-engine.onrender.com/)

---

## The Problem

Modern Security Operations Centers (SOCs) drown in disconnected, chronological alerts. Industry studies show roughly **22% of alerts go uninvestigated**—and noisy volumetric events like DDoS floods or isolated port scans routinely bury stealthy, multi-stage intrusions.

**C2** ingests **CIC-IDS2017 (`TrafficLabelling`)** network flow telemetry, runs a zero-leakage **LightGBM** multi-class detector with exact **TreeSHAP** attributions, correlates related alerts across **30-minute sliding windows** and **NetworkX host-interaction graphs**, and ranks unified **Attack Stories** using an explainable **0–100 Risk Score**.

---

## Architecture

```mermaid
flowchart LR
  A["CIC-IDS2017 Flow Telemetry"] --> B["LightGBM Detector (numeric features only)"]
  B --> C["Alert Stream + TreeSHAP Attribution"]
  C --> D["30-min Windows + NetworkX Connected Components"]
  D --> E["Attack Stories (0-100 Risk Score)"]
  E --> F["3-Pane SOC Command Center"]
  E --> G["Empirical Benchmarks & STIX 2.1 Export"]
```

---

## Key Capabilities

- **Before vs. After Triage Workflow:** Switch directly from the ungrouped **Raw Firehose** (paginated, filterable SIEM alert stream) to the **3-Pane SOC Command Center**.
- **Zero-Leakage ML Detection:** LightGBM multi-class classifier trained strictly on numerical flow features (excluding `Flow ID`, `Source IP`, `Destination IP`, `Timestamp`, and `Label`), producing realistic true positives and false positives on the held-out 40% split.
- **Exact TreeSHAP Explainability:** Every detection and correlated story surfaces its top 3 LightGBM feature contributions (`pred_contrib=True`) alongside exact mean flow values.
- **Interactive Attack Graph & Timeline:** React Flow topology maps external actors, internal hosts, and critical assets (RFC 1918–aware) with clickable edges and a chronological MITRE ATT&CK kill-chain timeline.
- **Live Risk Weight Re-Scoring:** Analysts with Lead/Admin access can adjust scoring weights (`Balanced`, `Kill-chain first`, `Volume raw`, or custom sliders) and watch noisy DDoS bursts vs. stealthy APTs re-rank instantly.
- **Role-Gated Triage & Audit Trail:** Escalate, suppress/reopen, export **STIX 2.1** JSON bundles, upload CIC-IDS2017 CSVs (≤ 50 MB) or download ready-to-test synthetic scenario CSVs (`APT`, `DDoS + APT`, `False-positive stress test`, `Full demo`). All operator actions are persisted in SQLite and viewable in the Admin **Audit Log**.

---

## Explainable Risk Score (0–100)

Each story's risk score is the exact sum of four normalized components:

$$\text{Risk Score} = \text{Severity} + \text{Kill-Chain Progression} + \text{Blast Radius} + \text{Volume}$$

| Component | Default Weight | Formula / Rationale |
| --- | --- | --- |
| **Base Severity** | `0.30` | Maximum alert-class severity weight × average LightGBM confidence |
| **Kill-Chain Progression** | `0.35` | Multi-stage bonus across MITRE ATT&CK tactics (2+ tactics heavily prioritized, with extra credit for Recon → C2/Exfiltration) |
| **Blast Radius** | `0.20` | Unique RFC 1918 internal targets and critical ports hit (`22`, `445`, `3306`, `5432`, `3389`, etc.) |
| **Volume (log-scaled)** | `0.15` | `log10(alert_count + 1) / 3.5`, preventing high-volume DDoS noise from burying low-count intrusions |

---

## Benchmark Results (Default Demo Stream)

Measured on the built-in deterministic CIC-IDS2017-schema stream (`10,415` flows, 60/40 train/test split):

| Metric | Value |
| --- | --- |
| Raw Alerts Emitted | `1,959` *(incl. `22` held-out false positives)* |
| Correlated Attack Stories | `17` |
| **Alert Compression Ratio** | **`99.13%`** *(115.2× reduction)* |
| **LightGBM Accuracy / Macro-F1** | **`99.35%` / `98.09%`** |
| **Average Story Purity** | **`100.0%`** |
| **Precision@5 / Precision@10** | **`80.0%` / `60.0%`** |
| **Material Attack Recall (Top 20%)** | **`44.4%`** *(vs. `15.6%` unranked FIFO baseline)* |

---

## Tech Stack

- **Backend:** Python 3.12 · FastAPI · Pydantic v2 · LightGBM · NetworkX · Pandas / NumPy · scikit-learn · SQLAlchemy 2.0 (SQLite) · `slowapi` · `python-jose` · `bcrypt`
- **Frontend:** React 18 · TypeScript · Vite · Tailwind CSS · `@xyflow/react` · Recharts · `lucide-react`
- **Deployment:** Multi-stage Docker container (Node 22 + Python 3.12 Slim, non-root `appuser`) serving both the API and static SPA from a single origin on Render.

---

## Security Architecture

- **Authentication & Sessions:** JWT stored exclusively in `HttpOnly`, `SameSite=Lax`, `Secure` (production) cookies—never `localStorage`.
- **RBAC:** `analyst` (read-only) vs. `admin` (re-scoring, triage, STIX export, CSV upload, audit log) enforced via FastAPI dependencies.
- **CSRF Protection:** Double-submit cookie (`soc_csrf_token`) + `X-CSRF-Token` header verified with `hmac.compare_digest` on all state-changing routes.
- **Validation & Hardening:** Strict Pydantic v2 `extra="forbid"` schemas, parameterized SQLAlchemy ORM queries, CSV formula/control-character sanitization, strict CSP / HSTS / `X-Frame-Options: DENY` / `X-Content-Type-Options: nosniff` / `Referrer-Policy` / `Permissions-Policy` headers, `slowapi` rate limiting, and production mode disabling OpenAPI/Swagger docs and verbose error traces.
- **Safe Ingestion:** `.csv` extension and MIME validation, filename path-traversal stripping, UTF-8 header verification, and a streamed 50 MB upload cap.

---

## Project Structure

```text
├── backend/
│   ├── app/
│   │   ├── config.py                # Environment configuration (pydantic-settings)
│   │   ├── correlator.py            # Time-window + NetworkX correlation & STIX 2.1 export
│   │   ├── database.py              # SQLAlchemy ORM models (triage, audit, ingestion)
│   │   ├── evaluator.py             # Compression, Precision@K, purity, and recall metrics
│   │   ├── generate_sample_data.py  # Deterministic CIC-IDS2017-schema flow generator
│   │   ├── main.py                  # FastAPI routes, middleware, and SPA serving
│   │   ├── pipeline.py              # Thread-safe engine state & live reload
│   │   ├── schemas.py               # Strict Pydantic v2 request/response contracts
│   │   ├── security.py              # JWT cookies, CSRF, RBAC, rate limits, headers
│   │   └── train_detector.py        # Zero-leakage LightGBM + TreeSHAP pipeline
│   └── tests/
│       └── test_api.py              # Automated API, correlation, and security test suite
├── frontend/
│   └── src/
│       ├── components/
│       │   ├── AttackGraphPanel.tsx # React Flow attack graph & kill-chain timeline
│       │   ├── AuditLogView.tsx     # Admin-only filterable security audit log
│       │   ├── AuthModal.tsx        # Role-aware login modal
│       │   ├── BenchmarksView.tsx   # Recharts evaluation suite & confusion matrix
│       │   ├── CsvUploadModal.tsx   # Validated CSV uploader & test scenario downloads
│       │   ├── EvidenceDrawer.tsx   # Risk decomposition bar, TreeSHAP cards, triage
│       │   ├── RawFirehoseView.tsx  # Paginated, filterable SIEM alert firehose
│       │   └── StoryQueuePane.tsx   # Ranked story queue & live weight sliders
│       ├── api.ts                   # Typed API client with CSRF header handling
│       ├── App.tsx                  # App shell, KPI strip, and view routing
│       └── types.ts                 # TypeScript contracts mirroring backend schemas
├── Dockerfile                       # Multi-stage single-container build
└── render.yaml                      # Render Blueprint specification
```

---

## Testing

The backend ships with an automated **Pytest** suite covering security headers, authentication (`401`), RBAC enforcement (`403`), CSRF rejection (`403`), rate limiting (`429`), Pydantic validation bounds (`422`), CSV upload validation (`400`/`415`), sample CSV downloads, CSV formula sanitization, correlation math, and live risk re-ranking.
