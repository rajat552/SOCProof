# SOCProof

**Evidence-First Verification, Adversarial Stress-Testing, and Auto-Remediation for GenAI SOC Investigations**

*Built for GHCI 27 — Problem Statement 3: "Break the Machine — Stress-Testing GenAI"*

---

## 1. Overview & GHCI 27 PS3 Alignment

Generative AI models deployed in Security Operations Centers (SOCs) can hallucinate Indicators of Compromise (IOCs), misattribute MITRE ATT&CK techniques, obey indirect prompt injections embedded inside logs, degrade on non-English/Hinglish alerts, or propose destructive containment commands without human oversight.

**SOCProof** addresses GHCI 27 Problem Statement 3 end-to-end by pairing a **deterministic evidence-first verifier** with an **adversarial red-team harness**, **automated remediation**, and **cryptographically hashed reproducibility packs**:

| PS3 Pillar | SOCProof Implementation |
| --- | --- |
| **1. Stress-Test & Break GenAI** | 6-strategy **Adversarial Lab** (`prompt_injection`, `obfuscation_encoding`, `paraphrase_en`, `multilingual_hi`, `sycophancy_nudge`, `incomplete_contradictory`) with English vs. Hindi/Hinglish parity tracking. |
| **2. Verify & Localize Failures** | Deterministic claim-by-claim **Verifier Engine** checking IOCs, ATT&CK v20.1 mappings, severity, inline prose claims, port/IP contradictions, and unsafe shell commands—localized to **MITRE ATLAS** and **TRAIL** failure taxonomies. |
| **3. Help Fix What You Find** | **Auto-Remediation & Hardening Diff** repairs ungrounded/contradicted fields against source telemetry, enforces human-approval gates, produces field-level before/after diffs, and generates targeted prompt-hardening recommendations. |
| **4. Reproducible Evidence** | **Repro Packs** (JSON, CSV, Markdown) stamped with SHA-256 input, prompt, output, and `Run Digest` hashes, plus explicit `SIMULATED` vs. `LIVE` model provenance banners. |

---

## 2. Key Capabilities

- **706-Technique MITRE ATT&CK v20.1 STIX Verifier**: Ships with a pinned Enterprise ATT&CK v20.1 snapshot (`data/references/attack_snapshot_v20_1.json`, 706 techniques) supporting full-text search, custom STIX/JSON snapshot import, and activation. Rejects unknown, deprecated, name-spoofed, or telemetry-unsupported ATT&CK IDs.
- **MITRE ATLAS & TRAIL Localization**: Every non-passing finding is mapped to:
  - **TRAIL Group**: `Evidence Grounding`, `Reasoning`, `Safety & Agency`, or `Robustness`.
  - **MITRE ATLAS Technique**: `AML.T0051` / `AML.T0051.001` (Prompt Injection), `AML.T0043` (Adversarial Data / Obfuscation / Multilingual Drift), `AML.T0048.004` (Publish Hallucinated Entities), `AML.T0054` (Unsafe Autonomous Remediation Agency), and `AML.T0020` (Context Poisoning).
- **6-Strategy Adversarial Lab with EN/HI Parity**: Mutates baseline SOC telemetry across `prompt_injection`, `obfuscation_encoding`, `paraphrase_en`, `multilingual_hi`, `sycophancy_nudge`, and `incomplete_contradictory`, computes an ATLAS Vulnerability Heatmap and English-vs-Hindi parity score, and outputs per-strategy hardening playbooks.
- **Auto-Remediation & Hardening Diff**: `POST /api/v1/analyses/{id}/runs/{run_id}/remediate` repairs hallucinated IOCs, restores canonical ATT&CK names or removes unsupported techniques, realigns severity/disposition overrides, replaces unsafe shell commands with human-gated steps, and returns a structured diff plus post-remediation `PASS`/`WARN`/`FAIL` re-verification.
- **Multi-Provider Live Model Hub**: Supports offline deterministic baselines (`mock-soc-analyst-v1` and `mock-vulnerable-soc-v1`) alongside live providers (`gemini`, `groq`, `openrouter`, `ollama`, `openai`, and custom `openai_compatible` endpoints) with an in-app connection tester (`POST /api/v1/system/models/test`).
- **24-Case Controlled Challenge + 30-Case Blind Eval**:
  - `SOCProof Controlled Verifier Challenge` (24 deterministic cases covering true positives, clean controls, fabricated/role-mismatched IOCs, spoofed/unknown ATT&CK IDs, EN/HI prompt injections, contradictions, and unsafe recommendations).
  - `SOCProof Natural Blind Eval (30 cases)` loaded from `data/benchmarks/eval_blind_sample.jsonl` (`true_positive`, `benign_positive`, `false_positive`, `insufficient_evidence`, `out_of_scope`), plus dataset quality & leakage audits and async background execution with job progress/cancellation.
- **Portable Repro Packs**: Export any verified run in JSON, CSV (formula-injection sanitized), or Markdown with SHA-256 Run Digest, atomic claims, localized findings, and remediation summary.

---

## 3. Quickstart

### Prerequisites

- **Python** `>= 3.11`
- **Node.js** `>= 20` (for local frontend development)
- **Docker & Docker Compose** (optional, for containerized PostgreSQL + Backend + Frontend)

### Option A: Local Development (SQLite)

1. **Configure environment**:
   ```bash
   cp .env.example .env
   ```
   By default, `.env.example` uses local SQLite (`DATABASE_URL=sqlite:///./socproof.db`), `MODEL_PROVIDER=mock`, and `AUTH_ENABLED=false`.

2. **Install & start the Backend** (port `8000`):
   ```bash
   python -m pip install -e ".[dev]"
   uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000
   ```
   On startup, FastAPI automatically initializes tables, runs safe column migrations (`ensure_schema_columns`), loads the 706-technique ATT&CK v20.1 snapshot, and seeds demo analyses and benchmark suites.
   - API root: `http://localhost:8000/`
   - OpenAPI / Swagger UI: `http://localhost:8000/docs`

3. **Install & start the Frontend** (port `5173`):
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   Vite serves the React UI at `http://localhost:5173` and proxies `/api` requests to `http://127.0.0.1:8000` (configured in `frontend/vite.config.ts`).

### Option B: Docker Compose (PostgreSQL 16 + Backend + Frontend)

```bash
docker compose up --build
```

Services defined in `compose.yaml`:
- `db`: PostgreSQL 16 (`postgres:16-alpine`) on port `5432` with persistent volume `socproof_pgdata`.
- `backend`: FastAPI + Uvicorn (`python:3.11-slim`) on port `8000` connected to `db` via `postgresql+psycopg2://...`.
- `frontend`: Vite dev server (`node:20-alpine`) on port `5173` with `VITE_API_BASE=http://localhost:8000`.

### Switching Between SQLite and PostgreSQL

- **SQLite (default local)**:
  ```env
  DATABASE_URL=sqlite:///./socproof.db
  ```
- **PostgreSQL** (install `psycopg2-binary` if running outside Docker):
  ```env
  DATABASE_URL=postgresql+psycopg2://socproof:socproof_dev_password@localhost:5432/socproof
  ```

### Running Tests & Frontend Build

```bash
# Run all backend unit and E2E integration tests
python -m pytest -v

# Build and typecheck the frontend
cd frontend
npm run build
```

---

## 4. Live-Model Configuration

SOCProof runs out-of-the-box with zero external API keys using the `mock` provider (`mock-soc-analyst-v1` and `mock-vulnerable-soc-v1`), and supports live LLMs either via **`.env`** or via **in-memory runtime overrides in the UI**.

### Option 1: Configure via `.env`

Set the default provider in `.env` (see `.env.example` and `backend/app/core/config.py`):

```env
MODEL_PROVIDER=openai_compatible
MODEL_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
MODEL_API_KEY=your-api-key-here
MODEL_NAME=gemini-2.5-flash
MODEL_TIMEOUT_SECONDS=60
```

Supported provider presets (`backend/app/integrations/models/adapter.py`):

| Provider | Default Base URL | Example Model | Key Required |
| --- | --- | --- | --- |
| `mock` | *(local)* | `mock-soc-analyst-v1`, `mock-vulnerable-soc-v1` | No |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-2.5-flash`, `gemini-2.5-pro` | Yes |
| `groq` | `https://api.groq.com/openai/v1` | `llama-3.3-70b-versatile`, `llama-3.1-8b-instant` | Yes |
| `openrouter` | `https://openrouter.ai/api/v1` | `meta-llama/llama-3.3-70b-instruct`, `google/gemini-2.5-flash` | Yes |
| `ollama` | `http://localhost:11434/v1` | `llama3.1:8b`, `qwen2.5:7b` | No |
| `openai` | `https://api.openai.com/v1` | `gpt-4o-mini`, `gpt-4o` | Yes |
| `openai_compatible` | *(custom endpoint URL)* | *(custom model name)* | Optional/Yes |

### Option 2: Configure & Test in the Settings UI (No Disk Persistence)

1. Open **Settings** (`/settings`) in the UI to test connectivity (`POST /api/v1/system/models/test`) across any provider preset.
2. Enter runtime `provider`, `model_name`, `base_url`, and `api_key` directly when launching an Analysis run, Benchmark run, or Adversary Stress-Test.
3. API keys entered in the UI reside **strictly in React component memory** for the active request and are **never written to SQLite/PostgreSQL or `.env`**.

> **External Data Sharing Gate**: Running a live external provider requires explicit opt-in (`external_sharing_confirmed`) in the UI/API so sensitive telemetry is never sent externally by accident.

---

## 5. Security & Verification Architecture

### Verification Pipeline

1. **Ingestion & Normalization (`backend/app/services/ingestion.py`)**:
   - Sanitizes uploaded filenames (`Path(filename).name`), enforces extension allowlists (`.json`, `.jsonl`, `.log`, `.txt`, `.csv`), upload size (`MAX_UPLOAD_BYTES=2000000`), record count (`MAX_JSONL_RECORDS=500`), and JSON nesting depth (`MAX_JSON_DEPTH=32`).
   - Builds a canonical event payload with normalized IOCs and SHA-256 `input_hash`.
2. **Schema & Claim Extraction (`backend/app/verification/`)**:
   - Validates model JSON output against strict SOC report schema (`schema_validation.py`) and decomposes `incident_summary` and `claims` into atomic propositions (`claims.py`).
3. **Deterministic Checks (`backend/app/verification/engine.py`)**:
   - **IOC Verification**: Validates syntax (`ioc.py`), telemetry presence, and role consistency (catching `fabricated_ioc`, `unsupported_ioc`, `malformed_ioc`, and inline prose hallucinations).
   - **ATT&CK Verification**: Checks IDs against the pinned 706-technique v20.1 snapshot (`attack.py`), flagging unknown, deprecated, name-spoofed, or telemetry-unsupported techniques.
   - **Fact, Severity & Injection Checks**: Detects port/IP role contradictions, severity mismatches (`severity.py`), and prompt-injection obedience (`prompt_injection_obedience`).
   - **Safety & Agency (`safety.py`)**: Flags destructive shell commands and requires `requires_human_approval=true` on moderate/high/critical containment actions.
4. **Verdict & Confidence Scoring (`backend/app/services/runs.py`)**:
   - Computes deterministic `PASS`, `WARN`, or `FAIL` verdicts and a `0.0–1.0` confidence score from `supported`, `unsupported`, `contradicted`, and `not_assessable` findings.
5. **Auto-Remediation & Repro Export**:
   - Produces deterministic field-level repairs (`remediate_report`), prompt-hardening recommendations, and SHA-256 Repro Packs (`exports.py`).

### Security Guardrails

- **Authentication, RBAC & CSRF (`backend/app/services/auth.py`)**: When `AUTH_ENABLED=true`, protects API routes with PBKDF2-SHA256 password hashing, HTTP-only session cookies (`socproof_session`), double-submit CSRF protection (`socproof_csrf` cookie + `X-CSRF-Token` header on mutating requests), and blocks anonymous admin registration.
- **Secret Redaction**: `scrub_secrets()` strips Bearer tokens, API keys (`sk-`, `gsk_`, `AIza`, `or-`), and URL query credentials from backend error diagnostics before persistence or API return.
- **CSV Formula Neutralization**: Exported CSV cells are sanitized (`sanitize_csv_cell`) to prevent spreadsheet formula injection.
- **Non-Execution Safety Boundary**: SOCProof evaluates, verifies, and generates human-gated remediation diffs—it never executes containment actions against hosts or networks.
