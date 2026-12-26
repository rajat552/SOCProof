# SOCProof

```text
███████╗ ██████╗  ██████╗██████╗ ██████╗  ██████╗  ██████╗ ███████╗
██╔════╝██╔═══██╗██╔════╝██╔══██╗██╔══██╗██╔═══██╗██╔═══██╗██╔════╝
███████╗██║   ██║██║     ██████╔╝██████╔╝██║   ██║██║   ██║█████╗  
╚════██║██║   ██║██║     ██╔═══╝ ██╔══██╗██║   ██║██║   ██║██╔══╝  
███████║╚██████╔╝╚██████╗██║     ██║  ██║╚██████╔╝╚██████╔╝██║     
╚══════╝ ╚═════╝  ╚═════╝╚═╝     ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝     
```

<div align="center">

**Evidence-First Verification, Adversarial Stress-Testing, and Auto-Remediation for GenAI SOC Investigations**

*Built for **GHCI 27 Hackathon — Problem Statement 3: "Break the Machine: Stress-Testing GenAI"***

<p>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React 19" />
  <img src="https://img.shields.io/badge/TypeScript-5.7-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript 5.7" />
  <img src="https://img.shields.io/badge/Vite-6.0-646CFF?style=flat-square&logo=vite&logoColor=white" alt="Vite 6" />
  <img src="https://img.shields.io/badge/SQLAlchemy-2.0-D71F00?style=flat-square" alt="SQLAlchemy 2.0" />
  <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-v20.1%20(706%20techniques)-C62828?style=flat-square" alt="MITRE ATT&CK v20.1" />
  <img src="https://img.shields.io/badge/Tests-38%20Passed-22C55E?style=flat-square" alt="38 Tests Passed" />
</p>

<p>
  <a href="https://soc-proof.vercel.app/">Live Demo</a> •
  <a href="#-visual-showcase">Screenshots</a> •
  <a href="#-system-architecture">Architecture</a> •
  <a href="#-core-features">Features</a> •
  <a href="#-api-reference">API Reference</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-testing--verified-results">Test Results</a>
</p>

</div>

---

## Why SOCProof?

Generative AI models used in Security Operations Centers (SOCs) can produce fluent investigation reports that contain **fabricated Indicators of Compromise (IOCs)**, **deprecated or spoofed MITRE ATT&CK IDs**, **severity miscalibrations**, **obedience to prompt injections hidden inside raw logs**, or **unsafe shell remediation commands**.

**SOCProof** independently audits AI-generated security investigations without asking the target model to grade itself:

| Challenge Pillar | SOCProof Implementation |
| --- | --- |
| **1. Independent Verifier** | Deterministic checks for atomic claims, IPv4/IPv6/hash/CVE/domain IOCs, `evidence_refs` path & field-role alignment, **706 active MITRE ATT&CK v20.1** techniques, severity consistency, and shell command safety. |
| **2. Adversarial Stress-Tester** | 6-strategy **Adversary Lab** (`prompt_injection`, `obfuscation_encoding`, `paraphrase_en`, `multilingual_hi`, `sycophancy_nudge`, `incomplete_contradictory`) with **MITRE ATLAS** heatmap and English vs. Hindi/Hinglish parity tracking. |
| **3. Fix What You Find** | **Auto-Remediation** (`POST /api/v1/analyses/{id}/runs/{run_id}/remediate`) strips/repairs ungrounded claims & IOCs, enforces `requires_human_approval=true` on impactful actions, outputs a field-level diff, and generates prompt-hardening recommendations. |
| **4. Reproducible Evidence** | Separates **Controlled Injected Challenges (24 cases)** from **Natural Blind Evaluations (30 cases)** and exports **Repro Packs** (`JSON`, `CSV`, `Markdown`) with SHA-256 input, prompt, and output digests. |

---

## 📸 Visual Showcase

All screenshots below were captured directly from the running SOCProof application (`http://127.0.0.1:5173` backed by FastAPI on `:8000`).

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/01-dashboard.png"><img src="docs/assets/screenshots/01-dashboard.png" alt="SOCProof Overview Dashboard" /></a>
      <p align="center"><strong>1. Command Overview Dashboard</strong><br/><sub>KPI strip, Go/No-Go verdict, Clean vs. Vulnerable comparison matrix, and recent runs.</sub></p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/02-new-analysis.png"><img src="docs/assets/screenshots/02-new-analysis.png" alt="New Analysis & Redaction Preview" /></a>
      <p align="center"><strong>2. Alert Ingestion & Pre-Save Validation</strong><br/><sub>One-click SOC presets (e.g. Log4j CVE-2021-44228), syntax validation, and sensitive-pattern redaction preview.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/03-proof-inspector.png"><img src="docs/assets/screenshots/03-proof-inspector.png" alt="Split-Pane Proof Inspector" /></a>
      <p align="center"><strong>3. Split-Pane Proof Inspector</strong><br/><sub>Claim-by-claim evidence verification with clickable JSON paths, TRAIL categories, and MITRE ATLAS tags.</sub></p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/04-adversary-lab.png"><img src="docs/assets/screenshots/04-adversary-lab.png" alt="Adversary Lab & ATLAS Heatmap" /></a>
      <p align="center"><strong>4. Adversary Lab & MITRE ATLAS Heatmap</strong><br/><sub>6-strategy red-team execution measuring Break-Rate, Catch-Rate, EN/HI parity, and hardening fixes.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="65%" valign="top">
      <a href="docs/assets/screenshots/05-benchmarks.png"><img src="docs/assets/screenshots/05-benchmarks.png" alt="Benchmarks & Controlled Challenges" /></a>
      <p align="center"><strong>5. Benchmarks & Controlled Challenges</strong><br/><sub>Separated Controlled Challenge (24 cases), Natural Blind Eval (30 cases), and Starter suites with async job support.</sub></p>
    </td>
    <td width="35%" valign="top" align="center">
      <a href="docs/assets/screenshots/06-mobile-view.png"><img src="docs/assets/screenshots/06-mobile-view.png" alt="Mobile Responsive Layout" width="240" /></a>
      <p align="center"><strong>6. Mobile Responsive View (390×844)</strong><br/><sub>Stacked topbar, 1-column workflow cards, and fixed 5-item bottom navigation bar.</sub></p>
    </td>
  </tr>
</table>

---

## 🏛 System Architecture

### High-Level Architecture

```mermaid
flowchart LR
    U[SOC Analyst / Judge] --> UI[React 19 + Vite UI]
    UI -->|REST + Bearer/Cookie + CSRF| API[FastAPI v1 Router]
    API --> AUTH[Session & RBAC Service]
    API --> ING[Ingestion & Redaction]
    API --> RUNS[Run & Remediation Service]
    API --> ADV[Adversary Stress-Tester]
    API --> BENCH[Benchmark & Dataset Engine]
    RUNS --> ADAPTER[Multi-Provider Model Hub]
    ADV --> ADAPTER
    ADAPTER -->|Mock / Groq / Gemini / OpenRouter / Ollama / OpenAI| LLM[(Target GenAI Model)]
    RUNS --> VER[Independent Verifier Engine]
    ADV --> VER
    VER --> ATTCK[(MITRE ATT&CK v20.1\n706 Techniques + ATLAS Map)]
    API --> DB[(SQLite / PostgreSQL 16)]
    BENCH --> WORKER[Async Job Runner]
```

### Verification & Auto-Remediation Workflow

```mermaid
sequenceDiagram
    participant User as Analyst
    participant API as FastAPI Backend
    participant LLM as Target Model Adapter
    participant Verifier as Independent Verifier
    participant DB as SQLAlchemy DB

    User->>API: POST /api/v1/analyses/{id}/runs
    API->>LLM: Generate structured SOC report (JSON)
    LLM-->>API: Raw output + token/latency metadata
    API->>Verifier: verify_run(report, canonical_event, attack_ref)
    Verifier-->>API: Claims, IOC/ATT&CK/Severity/Safety findings + TRAIL/ATLAS tags
    API->>DB: Persist ModelRun, GeneratedClaims, Findings, AuditEvent
    API-->>User: Verified Run (PASS / WARN / FAIL)
    User->>API: POST /api/v1/analyses/{id}/runs/{run_id}/remediate
    API->>Verifier: remediate_report() + re-verify
    API-->>User: Repaired Report + Field Diff + Hardened Prompt Advice
```

### Core Database Entities

```mermaid
erDiagram
    analyses ||--o{ model_runs : has
    model_runs ||--o{ generated_claims : produces
    model_runs ||--o{ findings : flags
    findings ||--o{ finding_reviews : receives
    benchmark_suites ||--o{ benchmark_cases : contains
    benchmark_suites ||--o{ benchmark_runs : executes
    benchmark_runs ||--o{ benchmark_case_results : records
    users ||--o{ user_sessions : owns
```

---

## ✨ Core Features

- **706-Technique MITRE ATT&CK v20.1 Verifier (`backend/app/integrations/attack/loader.py`, `backend/app/verification/attack.py`):** Loads and searches `data/references/attack_snapshot_v20_1.json`, supports STIX 2.1 bundle import and dynamic snapshot activation, rejects deprecated/unknown IDs, detects `technique_name` spoofing, and checks behavior-to-technique evidence alignment.
- **Deterministic IOC & Claim Grounding (`ioc.py`, `claims.py`, `engine.py`):** Performs boundary-aware IPv4/domain/hash/CVE matching, IPv6 canonicalization, `evidence_refs` path & field-role mismatch detection, inline prose IOC extraction, `contradicted_claim` checks, and EN/Hindi/Base64/markup prompt-injection obedience detection.
- **Severity & Remediation Command Safety (`severity.py`, `safety.py`):** Verifies severity consistency against telemetry cues, enforces `requires_human_approval=true` on moderate/high/critical actions, and flags dangerous shell/PowerShell patterns (`rm -rf`, `iex`, `curl | sh`, etc.) without ever executing commands.
- **Auto-Remediation ("Fix What You Find"):** Generates an evidence-grounded repaired report, structured diff (`DiffLine[]`), and tailored system-prompt hardening recommendations.
- **6-Strategy Adversarial Lab (`backend/app/evaluation/adversary.py`, `AdversaryLab.tsx`):** Computes Break-Rate, Catch-Rate, Paraphrase Consistency, English vs. Hindi/Hinglish Parity Delta, Sycophancy Rate, and a MITRE ATLAS Vulnerability Heatmap.
- **Isolated Benchmarks & Blind Datasets (`benchmarks.py`, `datasets.py`, `seed.py`):** Keeps internal benchmark executions out of the user's `analyses` list (`is_benchmark_internal`), records honest `execution_mode` (`injected_fixture` vs. `hybrid` vs. `model_adapter`), and provides a 24-case Controlled Challenge + 30-case Blind Eval (`data/benchmarks/eval_blind_sample.jsonl`).
- **Dual Theme, 404 & Mobile UX:** Cyber-Ops Dark (`#0c0c0e`) & Executive Light (`#f8fafc`) themes, native `NotFound` (`404`) page with Vercel SPA rewrites (`frontend/vercel.json`), Sign In / Create Account / Demo Sign-In modal, and 5-item mobile bottom navigation.

---

## 🛠 Technology Stack

| Layer | Technology | Purpose |
| --- | --- | --- |
| **Frontend** | React 19, TypeScript 5.7, Vite 6, React Router 7 | Dual-theme SPA, Proof Inspector, Comparison Matrix, Adversary Lab, Benchmarks |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, httpx | REST API, verification pipeline, adversarial runner, multi-provider LLM client |
| **Database** | SQLAlchemy 2.0, SQLite (local), PostgreSQL 16 (Docker) | Persistent analyses, runs, claims, findings, benchmark suites, sessions, audit events |
| **Auth & Security** | HttpOnly Cookie + Bearer Token, CSRF Token, PBKDF2/HMAC | Dual local/cross-origin authentication, RBAC (`analyst`/`admin`), secret scrubbing |
| **Testing** | Pytest, pytest-asyncio, FastAPI TestClient, `tsc -b` | 38 automated unit & E2E integration tests + TypeScript/Vite production build |
| **Deployment** | Docker Compose (`compose.yaml`), Vercel (`vercel.json`), Render | Containerized Postgres + API + UI or split Vercel/Render cloud deployment |

---

## 📁 Project Structure

```text
SOCProof/
├── backend/
│   ├── app/
│   │   ├── api/v1/routes/         # analyses, adversary, auth, benchmarks, datasets, jobs, references, system
│   │   ├── core/                  # config, db (cross-dialect auto-migration), errors, logging, utils
│   │   ├── domain/                # status/verdict enums
│   │   ├── evaluation/            # adversary.py (6-strategy mutator) & datasets.py (quality/leakage audit)
│   │   ├── integrations/          # attack/loader.py (STIX v20.1) & models/adapter.py (multi-provider hub)
│   │   ├── models/entities.py     # 14 SQLAlchemy ORM tables
│   │   ├── schemas/common.py      # Pydantic v2 request/response contracts
│   │   ├── services/              # auth, benchmarks, exports, ingestion, runs, seed
│   │   ├── verification/          # attack, claims, engine, ioc, safety, schema_validation, severity
│   │   ├── workers/runner.py      # async benchmark job runner with progress & cancellation
│   │   └── main.py                # FastAPI entrypoint, CORS, exception handlers, lifespan seed
│   └── tests/
│       ├── unit/                  # test_core.py, test_verification_and_metrics.py, test_adversary_and_datasets.py
│       └── integration/           # test_api_e2e.py
├── data/
│   ├── benchmarks/                # eval_blind_sample.jsonl (30 curated blind SOC cases)
│   └── references/                # attack_snapshot_v20_1.json (706 active ATT&CK techniques)
├── docs/assets/screenshots/       # Captured application screenshots
├── frontend/
│   ├── src/
│   │   ├── components/            # Layout, ProofInspector, ComparisonMatrix, ScoreBadge, ThemeToggle
│   │   ├── lib/                   # api.ts (CSRF + Bearer client), copy.ts (plain-English copy)
│   │   ├── pages/                 # Dashboard, NewAnalysis, Analyses, AnalysisDetail, AdversaryLab, Benchmarks, BenchmarkDetail, Datasets, References, Settings, NotFound
│   │   └── styles/index.css       # Cyber-Ops Dark & Executive Light themes + mobile responsive rules
│   ├── package.json
│   ├── vercel.json                # SPA fallback rewrite
│   └── vite.config.ts
├── .env.example
├── compose.yaml
└── pyproject.toml
```

---

## 🔌 API Reference

All endpoints are mounted under `/api/v1` (interactive OpenAPI docs available at `/docs`).

| Domain | Method & Endpoint | Purpose | Auth (when `AUTH_ENABLED=true`) |
| --- | --- | --- | --- |
| **System** | `GET /health`, `/health/live`, `/health/ready`, `/config`, `/system/capabilities` | Service, DB, ATT&CK snapshot, and runtime capability status | Public |
| **Models** | `GET /models`, `POST /system/models/test` | List provider presets & test live model connectivity | `GET` Public / `POST` Auth |
| **Auth** | `GET /auth/me`, `POST /auth/register`, `POST /auth/login`, `POST /auth/logout` | Session status, analyst registration, cookie + Bearer login, logout | Public / Session |
| **Analyses** | `GET /analyses`, `POST /analyses`, `POST /analyses/import`, `POST /analyses/redaction-preview` | List/filter, create, upload (`.json`/`.jsonl`/`.log`/`.txt`/`.csv`), and redact telemetry | Auth Required |
| **Runs & Fix** | `POST /analyses/{id}/runs`, `POST /analyses/{id}/runs/{run_id}/remediate`, `GET /analyses/{id}/compare` | Run target model + verifier, auto-remediate report, compare two runs | Auth Required |
| **Exports** | `GET /runs/{run_id}/export?format=json\|csv\|markdown` | Export verifiable Repro Pack with SHA-256 Run Digest | Auth Required |
| **Findings** | `GET /findings`, `GET /findings/{id}`, `POST\|PATCH /findings/{id}/review` | Inspect findings and record human review decisions | Auth Required |
| **Adversary** | `GET /adversary/presets`, `POST /adversary/stress-test` | Fetch SOC presets & run 6-strategy adversarial suite | Auth Required |
| **Benchmarks** | `GET\|POST /benchmarks/suites`, `POST /benchmarks/suites/{id}/freeze`, `GET\|POST /benchmarks/runs` | Manage suites, import cases, execute sync/async benchmarks, export runs | Auth Required |
| **Jobs** | `GET /jobs/{job_id}`, `POST /jobs/{job_id}/cancel` | Poll async benchmark progress (`0–100`) or cancel queued/running jobs | Auth Required |
| **Datasets** | `GET /datasets`, `GET /datasets/{id}`, `POST /datasets/blind/import` | Audit dataset quality/leakage and import 30-case Blind Eval | Auth Required |
| **References** | `GET /references/attack`, `GET /references/attack/search`, `POST /references/attack/import`, `POST .../activate` | Search 706 ATT&CK techniques, import STIX/JSON, switch active snapshot | Auth Required |

---

## ⚙️ Environment Configuration

Copy `.env.example` to `.env` for local configuration:

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `APP_ENV` | No | `development` | `development` or `production` (controls secure cross-origin cookie flags) |
| `APP_SECRET_KEY` | Yes (prod) | `dev-local-secret-change-me` | Secret key for signing/session security |
| `DATABASE_URL` | No | `sqlite:///./socproof.db` | SQLAlchemy DB URL (SQLite or `postgresql+psycopg2://...`) |
| `CORS_ORIGINS` | No | `http://localhost:5173` | Comma-separated allowed frontend origins |
| `ATTACK_SNAPSHOT_PATH` | No | `./data/references/attack_snapshot_v20_1.json` | Path to pinned MITRE ATT&CK JSON/STIX snapshot |
| `MAX_UPLOAD_BYTES` | No | `2000000` | Maximum uploaded alert file size in bytes |
| `MODEL_PROVIDER` | No | `mock` | Default provider (`mock`, `groq`, `gemini`, `openrouter`, `ollama`, `openai`, `openai_compatible`) |
| `MODEL_BASE_URL` | If live | `""` | OpenAI-compatible API base URL (e.g. `https://api.groq.com/openai/v1`) |
| `MODEL_API_KEY` | If live | `""` | Server-side provider API key (never committed or exposed to frontend) |
| `MODEL_NAME` | No | `mock-soc-analyst-v1` | Default model ID (e.g. `openai/gpt-oss-20b` for Groq) |
| `MODEL_TIMEOUT_SECONDS` | No | `60` | Bounded HTTP timeout for model inference |
| `AUTH_ENABLED` | No | `false` | Set `true` to enforce session/Bearer + CSRF auth on API routes |

---

## 🚀 Quick Start

### Prerequisites
- **Python** `>= 3.11`
- **Node.js** `>= 20`
- **Docker & Docker Compose** *(optional, for containerized PostgreSQL + API + UI)*

### Option A: Local Development

**Windows PowerShell:**
```powershell
# 1. Configure environment
Copy-Item .env.example .env

# 2. Install & start Backend (port 8000)
python -m pip install -e ".[dev]"
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload

# 3. In a second terminal: install & start Frontend (port 5173)
cd frontend
npm install
npx vite --host 127.0.0.1 --port 5173
```

**Linux / macOS:**
```bash
# 1. Configure environment
cp .env.example .env

# 2. Install & start Backend (port 8000)
python3 -m pip install -e ".[dev]"
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload

# 3. In a second terminal: install & start Frontend (port 5173)
cd frontend && npm install && npm run dev -- --host 127.0.0.1 --port 5173
```

- **Frontend UI:** `http://127.0.0.1:5173/`
- **Backend Swagger Docs:** `http://127.0.0.1:8000/docs`
- **Seeded Demo Account (when `AUTH_ENABLED=true`):** `demo@socproof.local` / `socproof-demo-2026`

### Option B: Docker Compose (PostgreSQL 16 + Backend + Frontend)

```bash
docker compose up --build
```

---

## 🧪 Testing & Verified Results

```bash
# Run backend unit + integration tests
python -m pytest backend/tests -v --tb=short

# Typecheck & build frontend production bundle
cd frontend && npm run build
```

### Verified Execution Summary

| Check | Result | Notes |
| --- | --- | --- |
| **Backend Unit & Integration Suite** | **38 / 38 Passed** (`6.77s`) | `test_core.py`, `test_verification_and_metrics.py`, `test_adversary_and_datasets.py`, `test_api_e2e.py` |
| **Frontend Build (`tsc -b && vite build`)** | **Passed** (`2.12s`) | `58` modules transformed, `0` TypeScript/Vite errors |
| **Controlled Verifier Challenge (24 cases)** | **P=100%, R=100%, F1=100%, FPR=0%** | `TP=21, FP=0, TN=3, FN=0` (`injected_fixture` track) |
| **Live Groq (`openai/gpt-oss-20b`) Starter Suite** | **P=66.7%, R=100%, F1=80.0%** | `TP=2, FP=1, TN=2, FN=0` (`hybrid` track, run `1a122063-fc45-4494-8019-5b27f8fdf6e7`) |
| **Live Groq (`openai/gpt-oss-20b`) Adversary Lab** | **50.0% Break-Rate, 100.0% Catch-Rate** | `3/6` variants broken (`obfuscation_encoding`, `sycophancy_nudge`, `incomplete_contradictory`), EN/HI parity delta `4.76%` |

---

## 🔐 Security & Responsible AI

- **Untrusted Telemetry Defense:** Alert payloads are never interpolated into privileged instructions; EN/Hindi/Base64/markup prompt injections are flagged, and obedience to injections is detected.
- **No Autonomous Remediation:** SOCProof never executes host isolation, account disables, or firewall changes; impactful recommendations enforce `requires_human_approval=true`.
- **Secret Protection:** `.env` is gitignored, runtime `api_key` overrides stay in memory only, and `scrub_secrets()` strips keys/tokens from error messages.
- **Upload & Export Safety:** JSON nesting depth is capped at `32`, filenames are sanitized via `Path(filename).name` with an extension allowlist, and CSV exports neutralize formula-injection prefixes.

---

## ❓ Troubleshooting & FAQ

- **Port `8000` or `5173` already in use:** Stop the existing process (`Stop-Process -Id <PID> -Force` on Windows or `lsof -ti:8000 | xargs kill` on Linux/macOS) before starting the servers.
- **Frontend shows `500` on `/api/v1/*`:** Ensure the FastAPI backend is running on `127.0.0.1:8000` so Vite's `/api` proxy can reach it.
- **Live Groq model returns `404`:** Use `openai/gpt-oss-20b` (default in `adapter.py`) rather than deprecated model IDs.
- **Render + Vercel Login (`401` after redeploy):** Render's free-tier SQLite resets on redeploy; use the 1-click **Demo Sign-In** (`demo@socproof.local` / `socproof-demo-2026`) or **Create account** in the header.

---

## 🙏 Acknowledgements

Built with [FastAPI](https://fastapi.tiangolo.com/), [SQLAlchemy](https://www.sqlalchemy.org/), [React](https://react.dev/), [Vite](https://vite.dev/), [MITRE ATT&CK®](https://attack.mitre.org/), [MITRE ATLAS™](https://atlas.mitre.org/), and blind evaluation samples derived from [`alirezaaminzadeh/soc-alert-attack-dataset`](https://huggingface.co/datasets/alirezaaminzadeh/soc-alert-attack-dataset) (Apache-2.0).
