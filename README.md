# C2: SOC Alert Correlation & Risk-Prioritization Engine

*"The Alerts Nobody Opens"* — a production-hardened SOC command center that ingests **CIC-IDS2017 (`TrafficLabelling`)** network flow data, runs a zero-leakage **LightGBM** multi-class detector with **exact TreeSHAP (`pred_contrib=True`)** feature attribution, correlates raw detections into unified **Attack Stories** using sliding **30-minute time buckets** and a **NetworkX host-interaction graph**, and ranks them by an explainable **0–100 Risk Score**.

---

## Architecture

- **Backend (`/backend`):** Python 3.11+ · FastAPI · Pydantic v2 · LightGBM · NetworkX · Pandas/NumPy · SQLite via SQLAlchemy ORM (parameterized queries) · `slowapi` rate limiting · `python-jose` + `bcrypt` (HttpOnly JWT cookies + double-submit CSRF protection)
- **Frontend (`/frontend`):** Vite · React 18 · TypeScript · Tailwind CSS · `@xyflow/react` (interactive attack graphs) · `recharts` (benchmarks) · `lucide-react`

---

## Quick Start

### 1. Environment Configuration
```bash
cp .env.example .env
# Generate a strong JWT secret:
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 2. Backend Setup & Tests
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run automated pytest suite (correlation math, RBAC 401/403, CSRF 403, rate limit 429, CSV validation)
pytest -v

# Start FastAPI server (auto-generates deterministic CIC-IDS2017-schema demo stream if /data/raw is empty)
uvicorn app.main:app --reload --port 8000
```

To use the full real **CIC-IDS2017 `TrafficLabelling`** dataset, drop one or more CSV files into `backend/data/raw/` (or upload a CSV ≤50 MB via the Admin UI).

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open **http://localhost:5173** and pick a one-click demo role:
- **SOC Analyst (read-only):** Inspect raw firehose, attack stories, React Flow graphs, TreeSHAP evidence, and benchmarks.
- **SOC Lead / Admin:** Full access including live risk weight re-scoring, triage escalation/suppression, STIX 2.1 export, and CSV upload.

---

## Key Security Controls & Deployment Checklist

- [x] **No hardcoded secrets:** Loaded via `pydantic-settings` from `.env`; `.gitignore` blocks `.env`, `*.pem`, `*.key`, `*.sqlite`, and raw dataset dumps.
- [x] **HttpOnly JWT Cookie Auth:** Tokens stored exclusively in `HttpOnly`, `SameSite=Lax`, `Secure` (in production) cookies—never `localStorage`.
- [x] **RBAC Enforcement:** `admin` role required for `/api/stories/rescore`, `/api/stories/{id}/triage`, `/api/upload/csv`, and `/api/audit`.
- [x] **CSRF Protection:** Double-submit cookie (`soc_csrf_token`) + `X-CSRF-Token` header verified via `hmac.compare_digest` on all state-changing routes.
- [x] **Strict Input Validation & XSS/SQLi Defense:** Pydantic v2 `extra="forbid"` schemas with bounded weights (`0.0–1.0`), CSV formula/control-char sanitization, zero `dangerouslySetInnerHTML`/`innerHTML`/`eval()`, SQLAlchemy ORM exclusively.
- [x] **Hardened CSV Upload:** Extension allowlist (`.csv`), MIME validation, path traversal stripping (`os.path.basename`), 50 MB streamed cap, UTF-8 header verification before parsing.
- [x] **Rate Limiting, CORS & Headers:** `slowapi` limits (stricter on `/api/auth/login` and `/api/upload/csv`), explicit `ALLOWED_ORIGINS` allowlist, plus `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, and `Strict-Transport-Security` (when `APP_ENV=production`).
- [x] **Production Mode:** Set `APP_ENV=production` to disable `/docs`, `/redoc`, `/openapi.json`, demo one-click login, and verbose error details.
- [x] **AI Spend Guardrail:** Optional AI brief flag defaults to `ENABLE_AI_BRIEF=false` with configurable daily cap and token ceiling.

### Pre-Deployment Production Checklist
1. Set `APP_ENV=production` and `COOKIE_SECURE=true` behind TLS/HTTPS.
2. Replace `JWT_SECRET_KEY`, `DEMO_ANALYST_PASSWORD`, and `DEMO_ADMIN_PASSWORD` with strong random values.
3. Set `ALLOWED_ORIGINS` to your exact HTTPS frontend origin(s).
4. Run `pytest -v` in `backend/` and `npm run build` in `frontend/`.
