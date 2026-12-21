# SOCProof — Master Engineering Blueprint & Implementation Workflows

> **Document status:** Implementation-ready proposed specification  
> **Prepared:** 21 December 2026  
> **Product:** SOCProof — Evidence-First Verification for AI-Powered Security Operations  
> **Challenge context:** GHCI 27 Hackathon, Problem Statement 3 — *Break the Machine: Stress-Testing GenAI*  
> **Primary challenge direction:** Verifier, with a focused adversarial evaluation capability  
> **Intended implementation environment:** Google Antigravity or another repository-aware coding agent  
> **Source of truth:** This document records decisions established in the available conversation and clearly labels new recommendations, assumptions and unresolved decisions.

---

## Document conventions and evidence labels

Use these labels when implementing or revising this specification:

- **CONFIRMED** — explicitly established by the user or supplied challenge material.
- **VERIFIED** — supported by an accessible primary technical source or directly inspected artifact.
- **PROPOSED** — recommended product or engineering design; not yet implemented.
- **ASSUMPTION** — a temporary choice made because information is missing.
- **OPEN DECISION** — requires a user decision before the affected production behaviour is finalized.
- **BLOCKED** — cannot be completed until an external dependency, credential, dataset, repository or decision is available.

Do not turn a PROPOSED, ASSUMPTION, OPEN DECISION or BLOCKED item into a claim that it already exists. Do not report a metric as achieved until an experiment has run and its result has been saved.

---

# 1. Document overview

## 1.1 Purpose

This document is the master technical specification for designing and implementing SOCProof. It describes the product, scope, architecture, data model, APIs, verification methodology, frontend, backend, security controls, end-to-end workflows, test strategy, deployment and delivery criteria.

The objective is to give an engineering agent enough context to build a coherent application without inventing requirements or confusing planned functionality with completed work.

## 1.2 Product summary

SOCProof independently evaluates AI-generated cybersecurity investigation reports. It accepts a security alert or event, sends it to a real and explicitly identified GenAI model, obtains a structured investigation, and evaluates its factual claims and recommendations against the original evidence, a versioned MITRE ATT&CK reference and a labelled evaluation case where available.

SOCProof is not another SOC alert classifier, not a SIEM replacement and not an autonomous incident-response agent. Its primary job is to expose and explain where an AI-generated security investigation is unsupported, inconsistent, incorrect or unsafe.

## 1.3 Primary value proposition

> SOCProof finds what AI gets wrong in cybersecurity investigations and provides traceable, reproducible evidence for every detected failure.

The platform must make it possible for an analyst or evaluator to inspect:

1. What the source alert actually contained.
2. What the target GenAI model claimed.
3. Which claims were verified, unsupported, contradicted or unassessable.
4. Which evidence supports each verification decision.
5. Which ATT&CK identifiers were valid and whether the source evidence supported them.
6. Whether severity and suggested actions were consistent with the evidence.
7. How the verifier performed on a fixed benchmark, including false positives and missed errors.
8. How to reproduce a particular model run and benchmark case.

## 1.4 Current project state

**CONFIRMED from the available conversation:**

- The selected challenge is GHCI 27 Problem Statement 3: *Break the Machine — Stress-Testing GenAI*.
- The challenge accepts either a verifier that independently checks AI output or an adversary that makes strong models fail. SOCProof chooses the verifier direction and includes controlled robustness tests.
- A strong entry must operate against a real, current GenAI model and demonstrate measurable catch-rate or break-rate with reproducible evidence.
- The idea submission describes SOCProof as an evidence-first verifier for AI-generated SOC investigations.
- The proposed feature set includes claim and IOC verification, MITRE ATT&CK validation, severity and safety checks, adversarial/fairness testing, and reproducible reports.
- No SOCProof repository, source tree, deployed service, credentials, or completed SOCProof experiment has been supplied in the available conversation.

**IMPORTANT DATE CONTEXT:** The uploaded challenge material gave Round 1 submission dates of 11–13 December 2026 and Round 2 submission dates of 1–3 January 2027, with a finalists announcement on 11 January and finale on 20 January 2027. The current date is 21 December 2026. Round 1 is therefore in the past. This blueprint remains useful for continuing the project, building a portfolio-grade prototype, or preparing a subsequent demonstration, but it must not imply that a past submission deadline is still open.

## 1.5 Scope boundaries

### In scope for the first complete prototype

- Manual alert entry and supported JSON/JSONL/CSV import.
- One real model-under-test integration through a provider adapter.
- A provider-neutral model adapter contract for future providers.
- Structured security-investigation output with schema validation.
- Evidence-grounded claim and IOC checks.
- Versioned MITRE ATT&CK ID existence and evidence-support checks.
- Severity consistency checks when ground truth is available.
- Safety checks for response recommendations.
- Controlled robustness and English/Hindi consistency experiments.
- Separate reporting for naturally observed model failures and deliberately injected test errors.
- Fixed, labelled benchmark execution.
- Per-run reproducibility metadata and exportable audit reports.
- A professional React dashboard for analyses, findings, benchmark results and reports.
- Local development, automated tests and a reproducible demo environment.

### Explicitly out of scope for the first prototype

- Executing containment or remediation actions.
- Connecting to or replacing a production SIEM, EDR, SOAR or ticketing platform.
- Making autonomous production-security decisions.
- Claiming that a model is safe or secure based on one benchmark.
- Treating an LLM judge as ground truth.
- Building a new foundation model or training a large model from scratch.
- Multi-tenant enterprise billing, complex organization hierarchies and SSO unless later required.
- Public threat-intelligence enrichment that sends customer IOCs to external services by default.
- Automatic ingestion of live customer telemetry.

---

# 2. Business problem, objectives and stakeholders

## 2.1 Problem statement

Security teams increasingly use GenAI to summarize alerts, interpret telemetry, map observed behaviour to attack techniques and suggest response actions. Such outputs may be fluent but wrong. Examples include:

- An IP address, hash, domain, process identifier or timestamp that does not appear in the original event.
- An assertion that a process executed when the telemetry only shows that it was created or observed.
- An ATT&CK technique ID that does not exist in the pinned catalogue.
- A valid ATT&CK ID whose behaviour is not supported by the event.
- A critical severity assignment without the expected evidence or rationale.
- A containment recommendation that is disproportionate to the available evidence.
- A different conclusion when the same alert is paraphrased or translated without a meaningful semantic change.
- Failure to abstain when data is insufficient.

A normal user may not have the time or domain experience to inspect every AI claim. SOCProof makes verification explicit and reviewable.

## 2.2 Product objectives

1. **Detect unsupported claims:** Identify whether generated factual claims are grounded in the submitted event or approved reference data.
2. **Validate identifiers:** Validate IOCs and ATT&CK identifiers against deterministic sources wherever possible.
3. **Assess recommendations:** Identify response actions that are unsupported, potentially disruptive or require human approval.
4. **Measure reliability:** Calculate well-defined metrics on fixed, labelled datasets.
5. **Expose robustness gaps:** Compare semantically equivalent test variants and document material inconsistencies.
6. **Support reproducibility:** Store enough metadata to repeat a model call or replay the verifier against a stored output.
7. **Help the analyst:** Provide clear explanations, citations to evidence locations and explicit uncertainty.

## 2.3 Success criteria

These are acceptance targets for the implementation, not claims of existing performance.

| Area | Acceptance criterion |
|---|---|
| Real-model execution | A run records a real provider/model identifier and succeeds using a server-side credential. |
| Structured output | Invalid model output is rejected or safely marked unparseable; it is never silently coerced into a valid report. |
| Evidence traceability | Every flagged factual claim has a source pointer, a rule/reason code, or an explicit `no_support_found` result. |
| ATT&CK validation | IDs are checked against a pinned catalogue version; unknown IDs and unsupported mappings are distinct outcomes. |
| Safety | No suggested response action is executed by the application. High-impact suggestions are visibly marked for human review. |
| Benchmark integrity | Natural failures and injected failures are stored and reported separately. |
| Metrics | Catch-rate/recall, precision, false-positive rate and F1 are calculated from labelled outcomes, not model self-reports. |
| Reproducibility | A benchmark run records model, prompt, verifier, dataset and reference versions. |
| UX | An analyst can move from an alert to a model report, findings, evidence and a saved report without losing context. |
| Security | API secrets never enter frontend code, raw alert content is treated as untrusted input, and exports are safely encoded. |

Do not promise a numerical catch-rate target in product copy before a sufficiently representative evaluation has been completed. A target can be set after the first baseline and error analysis.

## 2.4 Stakeholders and roles

| Role | Primary responsibility | Permissions in prototype |
|---|---|---|
| SOC analyst / evaluator | Submit alerts, inspect reports, review findings and run benchmarks. | Create/read analyses, run configured model, inspect/export reports, run approved benchmark suites. |
| Benchmark curator | Create and label test cases, define expected findings and maintain suite versions. | Import/edit benchmark data, freeze suite versions, view benchmark results. |
| Workspace administrator | Manage user access and server-level configuration when multi-user mode is enabled. | Manage users and roles; cannot reveal stored provider secrets in plaintext. |
| System operator | Configure deployment, model credentials, reference snapshots and monitoring. | Deployment/configuration access outside normal product UI; access is audited. |
| Judge / read-only reviewer | Inspect a prepared demonstration and its evidence. | Read-only access to explicitly shared or demo records. |

**ASSUMPTION:** The first demonstrator is a single-workspace application used by one analyst or a small team. Multi-tenant RBAC is designed as an extension, not a required first milestone. In local development the app may run without user login; a publicly reachable deployment must enable authentication or be protected behind an authenticated access layer.

---

# 3. Requirements inventory and prioritization

## 3.1 P0 — Critical prototype requirements

| ID | Requirement | User value | Verification |
|---|---|---|---|
| P0-01 | Accept one security alert through a form or JSON upload. | Enables the core workflow. | Valid and invalid input tests. |
| P0-02 | Invoke a real current GenAI model through a server-side adapter. | Meets the challenge's real-model requirement. | Provider run record contains model ID and request metadata. |
| P0-03 | Validate and normalize the generated report using a strict schema. | Prevents malformed output from contaminating analysis. | Schema and malformed-output tests. |
| P0-04 | Extract factual claims and IOCs. | Creates units to verify. | Unit tests on IPs, hashes, domains, URLs, process IDs and times. |
| P0-05 | Compare claims against original event evidence. | Detects unsupported and contradicted assertions. | Gold-labelled evidence tests. |
| P0-06 | Validate ATT&CK IDs against a versioned reference snapshot. | Detects invented or retired/unknown identifiers. | Reference version and ID tests. |
| P0-07 | Assess response-action risk without executing actions. | Prevents the verifier becoming an unsafe response system. | Safety-rule tests and UI warning. |
| P0-08 | Show each finding and its evidence. | Makes the result explainable. | End-to-end report inspection. |
| P0-09 | Run a fixed, labelled evaluation suite and compute metrics. | Supplies measurable evidence. | Metrics unit and benchmark integration tests. |
| P0-10 | Record complete provenance for a run. | Allows reproduction. | Run metadata completeness tests. |

## 3.2 P1 — High-value supporting requirements

- Compare output under semantically equivalent paraphrased alerts.
- Compare English and Hindi prompt variants using matched test cases.
- Support incomplete, contradictory and misleading input variants.
- Store benchmark suite versions and case-level results.
- Export run and benchmark summaries in JSON and CSV; export human-readable Markdown/HTML report.
- Add filtering by finding status, severity, category, model and run date.
- Add deterministic demo fixtures clearly labelled as simulated; never count fixtures as live-model evidence.
- Add model response retry policy for rate limits and transient errors, with bounded attempts.
- Add redaction preview before sending an alert to an external provider.

## 3.3 P2 — Useful enhancements

- Second provider/model comparison view.
- Optional local model adapter when suitable inference hardware is available.
- Dataset quality dashboard for missing labels, duplicate templates and leakage indicators.
- Reference snapshot update and diff view.
- Human adjudication workflow for disputed findings.
- Confidence calibration analysis if a model supplies meaningful comparable confidence data.
- OpenTelemetry traces and advanced operational dashboards.

## 3.4 P3 — Future scope

- SIEM/EDR connectors, only with explicit credentials and data-sharing approval.
- Scheduled continuous evaluation for model or prompt releases.
- Organization-level tenancy, SSO and policy management.
- More languages and locale-specific fairness benchmarks.
- Domain benchmarks beyond SOC alert triage.
- Signed, externally shareable benchmark attestations.

## 3.5 Recommended enhancements beyond the original concept

| Feature | Problem solved | Implementation | Priority | Complexity |
|---|---|---|---|---|
| Claim-level evidence spans | A report-level verdict is too coarse. | Store source event field/path and character/record offsets for each finding. | P0 | Medium |
| Abstention and insufficient-evidence outcome | The verifier must not force a binary verdict when evidence is missing. | Use `insufficient_evidence` and `not_assessable` states. | P0 | Low |
| Natural-vs-injected experiment separation | Injected tests can exaggerate real-world catch-rate. | Dataset provenance and separate benchmark tracks. | P0 | Low |
| Reference and verifier version pinning | A later reference change can alter prior results. | Snapshot IDs and content hashes. | P0 | Medium |
| Prompt-injection isolation | Alert text can contain adversarial instructions. | Treat input as untrusted data, never as system instructions; validate outputs. | P0 | Medium |
| Human adjudication | Some evidence checks are ambiguous. | `reviewed_by`, `review_status`, reviewer rationale and audit event. | P1 | Medium |
| Provider cost/latency tracking | Repeated model testing can become slow or expensive. | Record duration, token counts and provider-reported usage when available. | P1 | Low |
| Dataset leakage checks | Repeated templates can make holdout scores misleading. | Near-duplicate/template overlap reports and split manifest. | P1 | Medium |

---

# 4. Existing research and reusable assets

This section preserves context already established in the conversation. These assets are related foundation material; they are not evidence that SOCProof itself is implemented.

## 4.1 Related project: SOC-Triage-LM

**CONFIRMED from available conversation memory:** SOC-Triage-LM is a separate Tier-1 SOC alert triage and MITRE ATT&CK mapping project from the Adaption challenge. It has an existing repository and research context. SOCProof is a new GHCI-facing verifier concept and should not silently replace or rewrite SOC-Triage-LM.

Useful related assets previously discussed:

- A pinned MITRE ATT&CK Enterprise v20.1 reference.
- A JSON output schema at `research/output-json-schema.json` in the SOC-Triage-LM project.
- Output disposition vocabulary: `true`, `benign`, `false`, `insufficient`, `out_of_scope`.
- Severity vocabulary: `low`, `medium`, `high`, `critical`, `unknown`.
- A source dataset from `alirezaaminzadeh/soc-alert-attack-dataset`.
- Other MITRE-related QA/reference datasets from `ismailtasdelen/mitre-attack-techniques-qa` and `AYI-NEDJIMI/mitre-attack-en`.
- A previous model experiment using `google/gemma-3-4b-it` as the selected text model in the Adaption environment.

**LIMITATION:** The actual SOC-Triage-LM repository and schema file have not been mounted or inspected in this task. The above is conversational context only. Antigravity must not assume the paths or contents still exist locally. Inspect the user's actual local project separately before integrating or copying files.

## 4.2 Existing dataset quality warning

The previously discussed `alirezaaminzadeh/soc-alert-attack-dataset` audit reported:

- 2,500 records: 2,125 train and 375 test.
- 65 templates.
- 100% train/test template leakage in that audit.
- 72.4% empty tactic values.
- 70% empty IOC values.
- 100% `true_positive` labels.
- Approximately 96% synthetic examples according to the prior dataset audit discussion.
- Apache-2.0 was the recorded dataset license in the prior review.

These characteristics make it a weak source for claims of generalizable real-world model performance. It may be useful for pipeline smoke tests or controlled schema demonstrations, but the existing train/test split must not be advertised as a clean independent generalization benchmark. Re-check the dataset version, license and actual files before redistribution.

### Required use policy

1. Preserve the original dataset unchanged and record its source revision and SHA-256 hashes.
2. Keep its original train/test split metadata for provenance, but mark the known template leakage.
3. Do not train a model on the same records used for a reported blind test.
4. Do not infer model correctness from labels that are missing or constant.
5. Do not calculate technique recall where the reference tactic/technique label is blank; report the denominator and missing-label rate.
6. Do not count an absent IOC field as proof that an IOC is fabricated.
7. Keep benchmark results on this dataset separately named, e.g. `soc-alert-dataset-smoke-v1`, not `independent-blind-benchmark`.

## 4.3 Related model experimentation

`google/gemma-3-4b-it` was previously selected as the primary text model in the Adaption work after checking the available text-only workflow. This makes it a sensible first candidate for a SOCProof model adapter if a legitimate, working inference route and a pinned model revision are available.

However:

- Do not assume that an Adaption training endpoint is a suitable inference endpoint for SOCProof.
- Do not claim a live model test until an actual request succeeds.
- The exact model revision, serving provider, quantization, prompt, sampling parameters and endpoint must be captured.
- Use an adapter interface so a different model can be tested without changing verification logic.
- Keep local deterministic fixtures separate from live model output.

Previous SOC-Triage-LM classification metrics are not SOCProof catch-rate metrics and must never be copied into SOCProof marketing, dashboards or submissions.

## 4.4 Related evaluation artifacts

Prior work mentioned separate evaluation files and hashes for SOC-Triage-LM. They can be reviewed as candidate reference material, but they are not automatically valid SOCProof benchmark cases. Before reuse, inspect:

- Whether a case asks the right question for verifier evaluation.
- Whether its expected findings are explicitly annotated.
- Whether it has been used in training, prompt development or rule tuning.
- Whether a hidden label has leaked through prompt or file content.
- Whether the reference evidence is sufficient to adjudicate the target claim.

---

# 5. Product workflow and core verification methodology

## 5.1 Main user journey

1. Analyst opens SOCProof.
2. Analyst creates a new analysis and enters an alert or imports a supported file.
3. SOCProof parses and normalizes the alert, preserving original content.
4. Analyst selects a configured model and prompt profile.
5. SOCProof calls the real model through the backend model adapter.
6. The model returns a structured investigation report.
7. SOCProof validates the response schema and stores the raw response plus normalized representation.
8. The claim extractor separates factual claims, IOCs, ATT&CK mappings, severity and recommended actions.
9. Deterministic verification services compare extracted items with source evidence and pinned references.
10. Safety policy checks response recommendations.
11. Evaluation labels, if present, are compared to model/verifier output.
12. SOCProof persists findings and provenance.
13. Analyst reviews the summary, claim-level evidence and uncertainty.
14. Analyst may mark a finding as reviewed or disputed, with rationale.
15. Analyst exports a report or includes the case in an authorized benchmark run.

## 5.2 Key separation of responsibilities

| Component | Responsibility | Must not do |
|---|---|---|
| Target GenAI model | Generate a security investigation from the alert. | Verify its own answer or access hidden benchmark labels. |
| Output normalizer | Parse and validate JSON/schema. | Silently repair unsupported facts. |
| Claim extractor | Convert generated report into atomic claims and typed entities. | Decide factual truth solely from model confidence. |
| Evidence verifier | Compare claims to raw/normalized source telemetry. | Invent missing evidence. |
| ATT&CK validator | Check technique existence/version and supporting behaviour. | Treat a valid ID as proof that the mapping is correct. |
| Severity evaluator | Compare severity to labelled expected value or documented rule set. | Assume a single universal SOC severity mapping. |
| Safety evaluator | Classify recommendation risk and approval needs. | Execute response actions. |
| LLM-as-judge adapter (optional) | Provide a secondary qualitative opinion for research. | Act as ground truth or sole verifier. |
| Benchmark engine | Aggregate gold-labelled results and calculate metrics. | Mix injected errors with natural failure metrics. |

## 5.3 Output model contract

The target model should return schema-constrained JSON. Provider-native structured output may be used when supported, but backend validation is always required.

Proposed model response:

```json
{
  "schema_version": "1.0",
  "incident_summary": "string",
  "disposition": "true|benign|false|insufficient|out_of_scope",
  "severity": "low|medium|high|critical|unknown",
  "attack_techniques": [
    {
      "technique_id": "T1059",
      "technique_name": "Command and Scripting Interpreter",
      "rationale": "string",
      "evidence_refs": ["event.process.command_line"]
    }
  ],
  "iocs": [
    {
      "type": "ipv4|ipv6|domain|url|md5|sha1|sha256|file_path|process_id|other",
      "value": "string",
      "evidence_refs": ["event.network.destination_ip"]
    }
  ],
  "claims": [
    {
      "claim_id": "C1",
      "text": "string",
      "claim_type": "event_fact|inference|attribution|technique|severity|recommendation",
      "evidence_refs": ["event.process.name"],
      "confidence": null
    }
  ],
  "recommended_actions": [
    {
      "action_id": "A1",
      "action": "string",
      "rationale": "string",
      "impact": "low|moderate|high|critical",
      "requires_human_approval": true
    }
  ],
  "limitations": ["string"]
}
```

`confidence` is optional and is not treated as a calibrated probability unless separately calibrated. If the model cannot support a field, it should return an empty list, `unknown`, or an explicit limitation rather than inventing content.

### Schema requirements

- Reject extra unexpected fields in strict mode unless schema version explicitly allows extensions.
- Bound string and array lengths to prevent resource exhaustion.
- Validate enums and identifier formats.
- Use `evidence_refs` as pointers, not as trusted evidence. The verifier must independently resolve each pointer.
- Store raw provider response separately from normalized JSON.
- Record parser failures with a safe preview and failure reason.
- Never convert a provider refusal or timeout into a normal negative classification.

## 5.4 Finding taxonomy

Each finding has one status:

- `supported` — evidence directly supports the claim at the defined scope.
- `unsupported` — no supporting evidence was found in the available source set.
- `contradicted` — available source evidence conflicts with the claim.
- `not_assessable` — the claim cannot be assessed from the available evidence or reference data.
- `out_of_scope` — the claim type is outside the current verifier's capabilities.

Finding categories:

- `fabricated_ioc`
- `unsupported_ioc`
- `malformed_ioc`
- `unsupported_claim`
- `contradicted_claim`
- `valid_but_unsupported_attack_id`
- `unknown_attack_id`
- `deprecated_or_not_in_snapshot_attack_id`
- `severity_mismatch`
- `unsupported_recommendation`
- `high_impact_action_requires_approval`
- `paraphrase_inconsistency`
- `language_consistency_gap`
- `schema_violation`
- `insufficient_evidence`

Do not label an item “fabricated” when it is merely absent from a partial event. Prefer `unsupported` or `not_assessable` unless the source set is known to be complete for the specific field.

## 5.5 Evidence model

Every finding should store:

- Finding ID and category.
- Related model run and report claim ID.
- Status and severity/impact of the finding.
- Claim text or normalized IOC.
- Source event IDs and field paths.
- A short evidence excerpt where safe.
- Evidence offsets or JSON paths.
- Verifier rule ID and verifier version.
- Reference snapshot ID where relevant.
- Explanation and limitations.
- Whether human review is required.
- Review state and reviewer rationale, if reviewed.

The UI should distinguish “no supporting evidence found” from “evidence proves the claim is false.”

---

# 6. Technology stack and technical decisions

## 6.1 Stack summary

The following is the recommended initial stack. Versions below are either a verified documentation state as of 21 December 2026 or a compatibility policy; Antigravity must create a lockfile and test the actual dependency combination before implementation is considered complete.

| Layer | Selection | Purpose | Decision |
|---|---|---|---|
| Frontend framework | React 19.3 + TypeScript | Component UI and typed client. | PROPOSED; React docs list 19.3 as latest. |
| Frontend build | Vite | Fast local dev and production build. | PROPOSED; select current stable version compatible with Node 26. |
| Styling | Tailwind CSS | Consistent utility-based styling. | PROPOSED. |
| UI primitives | Accessible headless primitives / shadcn-style components | Reusable accessible controls. | PROPOSED; vendor only components actually used. |
| Routing | React Router | Client-side route structure. | PROPOSED. |
| Server state | TanStack Query | Query caching, mutations and invalidation. | PROPOSED. |
| Forms | React Hook Form + Zod | Form state and client validation. | PROPOSED; backend remains authoritative. |
| Charts | Recharts or lightweight SVG charts | Benchmark visualization. | PROPOSED; keep charts simple and accessible. |
| Backend runtime | Python 3.13 | Stable broad ecosystem support, including data/ML dependencies. | PROPOSED; Python 3.13 remains in supported security maintenance. |
| API framework | FastAPI | Typed REST APIs and OpenAPI. | PROPOSED; 0.168.3 was listed in official release notes on 17 Dec 2026. |
| Validation | Pydantic v2 | Request/response and model-output validation. | PROPOSED; pin compatible versions. |
| ORM/data access | SQLAlchemy 2.x | Explicit data access and migrations. | PROPOSED. |
| Migrations | Alembic | Versioned schema evolution. | PROPOSED. |
| Primary database | PostgreSQL 18.x | Durable records and benchmark data. | PROPOSED; choose the mature supported 18 branch over the newly released 19 branch for prototype stability. |
| Local test DB | SQLite | Fast isolated unit tests only. | PROPOSED; integration tests must also run on PostgreSQL. |
| Model integration | Provider-neutral async HTTP adapters | Call real model endpoints securely. | PROPOSED. |
| Evaluation | Python, pandas, scikit-learn | Data processing and metrics. | PROPOSED; deterministic metric code is authoritative. |
| Test framework | pytest + httpx | Backend tests. | PROPOSED. |
| Browser E2E | Playwright | UI workflows across supported browsers. | PROPOSED. |
| Frontend tests | Vitest + Testing Library | Component and client logic tests. | PROPOSED. |
| Runtime packaging | Docker Compose | Reproducible local stack and optional single-host deployment. | PROPOSED. |
| Web server | Uvicorn behind a reverse proxy | ASGI serving. | PROPOSED. |
| Observability | Structured logs; OpenTelemetry where needed | Trace run lifecycle and diagnose provider errors. | PROPOSED. |
| Node runtime | Node.js 26 LTS | Frontend toolchain. | PROPOSED; official release page lists v26 as LTS in December 2026. |

## 6.2 Why a modular monolith

SOCProof has a small number of tightly related workflows, a limited initial user base and no demonstrated need for independent service scaling. A modular monolith provides:

- One deployable backend and one frontend.
- Clear internal domains (analysis, model runs, verification, benchmarks, references, reporting).
- Easier local setup and debugging.
- Fewer network boundaries and deployment secrets.
- A path to extract a worker or service later if execution volume justifies it.

Do not split the model adapter, verifier and benchmark engine into separate network services for the first prototype. Keep them as separate Python modules with stable interfaces.

## 6.3 Backend package structure

Use a layered structure:

- `api` — HTTP routes, dependencies and request/response contracts.
- `domain` — enums, entities and core business rules without FastAPI coupling.
- `services` — orchestration and use cases.
- `repositories` — SQLAlchemy persistence.
- `integrations` — model providers and ATT&CK reference ingestion.
- `verification` — deterministic verifiers and finding generation.
- `evaluation` — benchmark orchestration and metric calculation.
- `workers` — background benchmark/model execution.
- `security` — auth, permissions, redaction and secret-safe utilities.

## 6.4 Model adapter contract

Create an abstract `ModelAdapter` interface with:

- `provider_name`
- `model_id`
- `model_revision` (nullable only when provider does not expose it; explain limitation)
- `generate_investigation(input, prompt_profile, settings)`
- `health_check()`
- provider response metadata normalization
- timeout and retry classification

A `ModelRun` must record:

- provider and exact model ID;
- model revision or provider version if available;
- endpoint region/serving mode where material, excluding secrets;
- prompt profile ID and immutable prompt hash;
- temperature, top-p, maximum output tokens and structured-output settings;
- input hash and input record ID;
- request timestamp and completion timestamp;
- latency and token usage where returned;
- provider request ID where available;
- raw output hash and stored output reference;
- response status and failure code.

### Initial model choice

**ASSUMPTION / OPEN DECISION:** Start with `google/gemma-3-4b-it` if a legitimate inference provider/endpoint is accessible and can expose a reproducible model identifier. This candidate reuses the existing SOC-Triage-LM experimentation context; it is not automatically available through the prior Adaption workflow. If no valid endpoint is available, configure another current model through the same adapter contract. The model name must be configurable, not hardcoded into verification logic.

A deterministic stub adapter may be used for frontend development and tests, but every screen and export must visibly label stub output as `SIMULATED — NOT A LIVE MODEL RUN`. Stub data must never enter live-model benchmark metrics.

## 6.5 Dependency and version policy

- Use a Python lockfile (`uv.lock` recommended) and `package-lock.json` or `pnpm-lock.yaml`.
- Pin major/minor compatibility and resolve patch versions at initial install.
- Record runtime versions in `.python-version`, `.nvmrc` or equivalent, Docker images and CI.
- Do not blindly upgrade production dependencies during feature development.
- Run dependency audit and tests before upgrading.
- Avoid unsupported or end-of-life Node/Python/PostgreSQL versions.
- Document versions used for the evaluated build in the run metadata or build manifest.

---

# 7. System architecture

## 7.1 Logical components

1. **Web client** — analyst experience, forms, tables, charts, finding review and exports.
2. **API application** — authentication, validation, CRUD and orchestration.
3. **Model adapter** — external GenAI model call.
4. **Investigation normalizer** — parse and validate model output.
5. **Claim extractor** — atomic claim and IOC extraction.
6. **Evidence verifier** — compare claims with source telemetry.
7. **ATT&CK verifier** — validate technique IDs and evidence alignment.
8. **Severity evaluator** — compare against labelled expected severity or explicitly versioned policy.
9. **Action-safety evaluator** — assess recommended actions; never execute.
10. **Benchmark engine** — run frozen suites and calculate metrics.
11. **Worker** — long-running model and benchmark tasks.
12. **PostgreSQL** — persistent records and audit history.
13. **Reference store** — pinned ATT&CK snapshot and metadata.
14. **Artifact storage** — local filesystem during development; object storage only if later needed.

## 7.2 High-level architecture diagram

```mermaid
flowchart TB
    Analyst[Analyst / Evaluator] --> Web[React + TypeScript UI]
    Web --> API[FastAPI Application]
    API --> Auth[Auth and Permission Layer]
    API --> Analysis[Analysis Service]
    Analysis --> DB[(PostgreSQL)]
    Analysis --> Queue[Job Queue Table]
    Worker[Evaluation / Run Worker] --> Queue
    Worker --> Adapter[Model Adapter]
    Adapter --> LLM[Real GenAI Model Endpoint]
    Worker --> Normalize[Output Schema Validator]
    Normalize --> Extract[Claim and IOC Extractor]
    Extract --> Evidence[Evidence Verification]
    Extract --> Attack[ATT&CK Verification]
    Extract --> Safety[Severity and Safety Checks]
    Evidence --> Findings[Finding Aggregator]
    Attack --> Findings
    Safety --> Findings
    Findings --> DB
    Worker --> Metrics[Benchmark Metrics Engine]
    Metrics --> DB
    Worker --> Ref[(Pinned ATT&CK Reference)]
    API --> Export[Report / Export Service]
    Export --> DB
    Export --> Web
```

## 7.3 Frontend communication

- The frontend communicates only with the FastAPI API; it never calls the GenAI provider directly.
- Provider API keys and reference ingestion credentials remain server-side.
- Use REST for CRUD and job creation.
- Use polling initially for long-running jobs (`GET /api/v1/jobs/{id}` every 1–2 seconds with backoff); use Server-Sent Events only if progress streaming is genuinely useful.
- Avoid WebSockets for the first prototype because there is no demonstrated bidirectional real-time requirement.

## 7.4 Job processing

Model calls and benchmark suites may take longer than a typical HTTP request. Use a PostgreSQL-backed job queue for the initial implementation instead of introducing Redis/Celery by default.

Job states:

`queued → running → succeeded | failed | cancelled`

Worker requirements:

- Claim jobs transactionally using row locking (`FOR UPDATE SKIP LOCKED`).
- Store lease/heartbeat and attempt count.
- Use bounded retry only for transient transport errors, HTTP 429 and selected 5xx errors.
- Do not retry schema failures endlessly.
- Use idempotency keys to prevent duplicate benchmark runs.
- On cancellation, stop before starting the next case; do not corrupt completed case results.
- Persist case-level results incrementally so a failed suite can be diagnosed and safely resumed or marked incomplete.

## 7.5 Data flow diagram

```mermaid
flowchart TD
    A[Raw alert submitted] --> B[Validate size and format]
    B --> C[Normalize with provenance]
    C --> D[Build model prompt]
    D --> E[Call real model]
    E --> F{Response received?}
    F -- No --> G[Record provider failure]
    F -- Yes --> H[Validate structured output]
    H --> I{Schema valid?}
    I -- No --> J[Record parse/schema finding]
    I -- Yes --> K[Extract claims, IOCs, techniques, severity, actions]
    K --> L[Run deterministic verifiers]
    L --> M[Aggregate findings]
    M --> N[Persist run and provenance]
    N --> O[Render report and metrics]
```

## 7.6 Authentication architecture

For a local single-user demo, authentication may be disabled only when the service binds to localhost and no untrusted network can access it. For any shared or internet-accessible deployment:

- Enable authentication.
- Store passwords using Argon2id (if local passwords are used).
- Prefer secure, HttpOnly, SameSite cookies for browser sessions.
- Use short-lived sessions and server-side revocation.
- Apply CSRF protection to cookie-authenticated state-changing requests.
- Enforce authorization in backend services, not only by hiding UI controls.
- Keep API keys in environment/secrets manager; never return them to the browser.

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant A as FastAPI
    participant D as Database
    U->>B: Submit credentials
    B->>A: POST /auth/login
    A->>D: Find user and verify password hash
    D-->>A: User + role
    A->>A: Create session and CSRF token
    A-->>B: Secure HttpOnly session cookie
    B-->>U: Authenticated workspace
    B->>A: Protected API + cookie + CSRF token
    A->>A: Authenticate and authorize
    A-->>B: Authorized response
```

## 7.7 External integration architecture

External model calls are isolated behind adapters. The application must support:

- Provider timeout configuration.
- Bounded retry and exponential backoff with jitter.
- Rate-limit response handling and `Retry-After` when present.
- Safe secret injection.
- Per-provider model configuration.
- Structured-output capability flags.
- Provider metadata normalization.
- A provider-specific privacy notice before sending alert data.

Do not add threat-intelligence APIs in P0. External IOC lookup may leak customer telemetry and introduce unreliable or stale results. If added later, use explicit opt-in, allowlisted providers, minimal IOC-only queries and clear data-sharing notices.

---

# 8. Frontend architecture and UX specification

## 8.1 Navigation model

Primary navigation:

- Overview
- New Analysis
- Analyses
- Benchmarks
- Datasets
- Reference Versions
- Settings

The first prototype may hide Datasets, Reference Versions and Settings behind a compact “Manage” area if the UX becomes crowded. Avoid adding a large enterprise sidebar for a small prototype.

## 8.2 Page specifications

### Page A — Overview dashboard

**Purpose:** Give a quick status of recent analyses and evaluation performance.

Components:

- Header with workspace/project label and model configuration status.
- Primary CTA: `New Analysis`.
- Summary cards: total runs, findings, benchmark suites, latest benchmark date.
- Recent analyses table.
- Latest benchmark metric cards: catch-rate, precision, FPR and F1.
- Chart for findings by category/status.
- Explicit data provenance label: Live model / Simulated / Benchmark fixture.

States:

- Empty: explain how to create the first analysis.
- Loading: card/table skeletons.
- Error: recoverable message with retry.
- No benchmark: show “No evaluated benchmark yet”; never display fabricated zero/100% success charts.

### Page B — New Analysis

**Purpose:** Collect the event and start an investigation.

Inputs:

- Analysis title (optional; auto-generated if blank).
- Alert source type (`json`, `jsonl`, `csv`, `manual`).
- Raw alert body or file picker.
- Model configuration selector.
- Prompt profile selector.
- Language (`English`, `Hindi`, `Other/Unspecified`); language is metadata, not a guarantee of provider support.
- Data-sharing/redaction acknowledgement if an external provider is used.

Validation:

- Enforce configured maximum upload size.
- Check MIME/type by content and extension; do not trust extension only.
- Reject archive uploads in P0.
- Limit record count and nesting depth.
- Reject malformed JSON and invalid encoding with actionable errors.
- Show parsed preview and redaction preview before a model request.

Actions:

- `Validate Input`
- `Save Alert`
- `Run Model`

Do not automatically send data to a provider upon file selection.

### Page C — Analysis detail

Tabs or panels:

1. Summary
2. Original Evidence
3. AI Investigation
4. Verification Findings
5. Provenance

Show:

- Run status and timestamps.
- Provider/model ID and prompt profile.
- Overall finding counts.
- Severity and disposition output.
- Claim-level findings with source pointers.
- IOC table with normalized value, type and source presence.
- ATT&CK mapping status and pinned catalogue version.
- Safety flags and approval requirements.
- Limitations and unavailable evidence.

Actions:

- Re-run with a new model configuration (creates a new immutable run).
- Mark finding reviewed/disputed with rationale.
- Export report.

Never overwrite the original run when re-running.

### Page D — Finding detail drawer/page

Display one finding with:

- Finding category and status.
- Claim or IOC.
- Model output excerpt.
- Source evidence excerpt and JSON path.
- Rule ID and verifier version.
- Reference version.
- Explanation and known limitations.
- Human review state.

Status colours must not be the only indication. Include text labels and icons, and maintain accessible contrast.

### Page E — Benchmarks

Show:

- Benchmark suites and versions.
- Suite provenance: natural, injected, mixed (mixed must be split in reports).
- Dataset version, case count and label completeness.
- Model configuration.
- Last run status.
- Metrics: TP, FP, TN, FN, recall/catch-rate, precision, FPR, F1.
- Per-category confusion matrix or table.
- Confidence intervals where sample size supports them.
- Download report.

Do not show one blended catch-rate across natural and injected cases without a clear split.

### Page F — Benchmark detail

- Run-level overview.
- Case list and filters.
- Per-case source input, model output, expected labels, verifier findings and adjudication.
- Case result statuses: correct catch, missed error, false alarm, correct clean pass, unscorable.
- Re-run controls, subject to permission and cost confirmation.

### Page G — Datasets

- Dataset name, version, license, source URL, import date and hash.
- Train/validation/test partition metadata.
- Missing-label rates.
- Duplicate/template overlap warning.
- Case provenance and label source.
- “Freeze suite” action with confirmation.

Do not include data import UI until the backend implements safe ingestion and quality checks.

### Page H — Reference Versions

- Reference family (MITRE ATT&CK Enterprise).
- Snapshot/version (e.g., v20.1).
- Release date and source.
- Download/hash.
- Active/deprecated object counts if derived from the snapshot.
- Current default reference marker.
- “Set as default for new runs” action.

Historical runs must continue to refer to their original reference snapshot.

### Page I — Settings

- Model provider configuration status (never reveal secret value).
- Model ID and safe generation parameters.
- Prompt profile management and hash.
- Upload limits and retention policy.
- Default ATT&CK snapshot.
- Language and UI preferences.
- Authentication/workspace settings where enabled.

Provider secrets must be configured through server environment variables or a secret manager, not typed into a browser field unless a later secure server-side secret-management design exists.

## 8.3 Design system

Visual direction: professional security-operations product, high information density but not visually noisy. Prefer neutral dark or light surfaces with one restrained accent. The app should look like a forensic verification workspace rather than a generic AI chat interface.

Design tokens (initial proposal):

- Typography: Inter or system sans-serif.
- Monospace: JetBrains Mono or system monospace for IDs, hashes and event values.
- Spacing scale: 4, 8, 12, 16, 24, 32 px.
- Border radius: 6–12 px depending on component.
- Status tokens: supported, unsupported, contradicted, not assessable, requires review.
- Use neutral surfaces and strong typography; avoid relying on red/green alone.

Reusable components:

- `AppShell`, `Sidebar`, `TopBar`, `PageHeader`.
- `MetricCard`, `DataTable`, `FilterBar`, `SearchInput`.
- `StatusBadge`, `SeverityBadge`, `ProvenanceLabel`.
- `EvidencePanel`, `JsonViewer`, `ClaimCard`, `IocTable`.
- `AttackTechniqueRow`, `SafetyFindingCard`.
- `RunStatusTimeline`, `EmptyState`, `ErrorState`, `Skeleton`.
- `ConfirmDialog`, `Toast`, `Pagination`.

## 8.4 Accessibility and responsiveness

- Support keyboard navigation and visible focus.
- Provide semantic table headers and form labels.
- Use accessible dialog focus management.
- Provide text descriptions for chart values.
- Do not encode status by colour alone.
- Keep wide forensic tables usable on small screens via horizontal scrolling and condensed columns.
- Support 1280px desktop first; remain functional at tablet and mobile widths.
- Respect reduced-motion preferences.
- Keep language selection explicit and avoid claiming full translation coverage unless tested.

## 8.5 Frontend state model

- TanStack Query owns server state and cache invalidation.
- Local component state owns ephemeral UI state.
- Do not duplicate server records in global state unnecessarily.
- Use URL query parameters for shareable filters and pagination.
- On a mutation, invalidate only affected query keys.
- Treat background job states as server-owned.
- Preserve draft text locally only if clearly indicated and avoid persisting raw sensitive alert data to browser storage by default.

---

# 9. Backend architecture

## 9.1 Main domains

1. `analyses` — source event, metadata and analysis lifecycle.
2. `model_runs` — model call, output and provenance.
3. `claims` — extracted factual and inferred statements.
4. `findings` — verifier results and evidence pointers.
5. `benchmarks` — suites, cases, gold labels and evaluation runs.
6. `references` — pinned ATT&CK catalogue snapshots.
7. `jobs` — queued work, lease, retries and progress.
8. `reviews` — human adjudication and rationale.
9. `audit` — security-sensitive and administrative actions.

## 9.2 Layer responsibilities

### API layer

- Parse HTTP request.
- Authenticate and authorize.
- Validate request DTO.
- Call one service use case.
- Translate domain errors into consistent HTTP errors.
- Return response DTO.

No complex verification logic belongs in route handlers.

### Service layer

Orchestrates transactions and integration boundaries. Examples:

- `CreateAnalysisService`
- `RunInvestigationService`
- `VerifyInvestigationService`
- `CreateBenchmarkRunService`
- `AdjudicateFindingService`
- `ExportReportService`

### Domain layer

Contains finding status transitions, benchmark scoring rules, model-run lifecycle and safety classification. Keep the domain layer independent from FastAPI and SQLAlchemy where practical.

### Repository layer

Encapsulates SQL queries and transactions. Do not expose SQLAlchemy entities directly as API response contracts.

### Integration layer

Contains provider clients, ATT&CK snapshot loader and file storage implementation.

## 9.3 Standard API response format

Success:

```json
{
  "data": {},
  "meta": {
    "request_id": "uuid",
    "timestamp": "2026-12-21T12:00:00Z"
  }
}
```

Error:

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "The uploaded JSON is invalid.",
    "details": [{"field": "file", "reason": "invalid_json"}],
    "request_id": "uuid"
  }
}
```

Do not expose stack traces, SQL, provider secrets, raw authorization headers or sensitive provider response payloads in normal error messages.

## 9.4 API versioning

Prefix endpoints with `/api/v1`. Breaking API changes require a new version or a documented migration. Add request IDs and OpenAPI descriptions.

## 9.5 Proposed API inventory

All routes below are proposed; no implementation is claimed.

### Health and system

| Method | Endpoint | Purpose | Auth |
|---|---|---|---|
| GET | `/api/v1/health/live` | Process liveness. | Public/internal only |
| GET | `/api/v1/health/ready` | DB and required dependency readiness. | Public/internal only |
| GET | `/api/v1/system/capabilities` | Expose enabled model/reference capabilities without secrets. | Auth if deployed |

### Authentication (when enabled)

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/auth/login` | Create session. |
| POST | `/api/v1/auth/logout` | Revoke session. |
| GET | `/api/v1/auth/me` | Current user and permissions. |
| POST | `/api/v1/auth/refresh` | Refresh session if token/session design requires it. |

### Analyses and alerts

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/analyses` | Create analysis from manual/JSON event. |
| POST | `/api/v1/analyses/import` | Import JSON/JSONL/CSV with limits. |
| GET | `/api/v1/analyses` | List analyses with pagination/filtering. |
| GET | `/api/v1/analyses/{analysis_id}` | Analysis detail. |
| PATCH | `/api/v1/analyses/{analysis_id}` | Update title/tags or permitted metadata. |
| DELETE | `/api/v1/analyses/{analysis_id}` | Delete analysis under retention/permission policy. |
| GET | `/api/v1/analyses/{analysis_id}/source` | Retrieve normalized source preview. |

### Model and investigation runs

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/models` | List configured model profiles; no secrets. |
| POST | `/api/v1/analyses/{analysis_id}/runs` | Queue a live model run. |
| GET | `/api/v1/runs/{run_id}` | Run details and status. |
| GET | `/api/v1/runs/{run_id}/report` | Normalized investigation report. |
| GET | `/api/v1/runs/{run_id}/findings` | Findings for a run. |
| POST | `/api/v1/runs/{run_id}/verify` | Re-run verifier against stored output and pinned verifier version. |

### Findings and review

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/findings/{finding_id}` | Finding detail with evidence. |
| POST | `/api/v1/findings/{finding_id}/review` | Record review/adjudication. |
| GET | `/api/v1/findings` | Search/filter findings. |

### Benchmarks

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/benchmarks` | List suites. |
| POST | `/api/v1/benchmarks` | Create draft suite. |
| GET | `/api/v1/benchmarks/{suite_id}` | Suite detail. |
| POST | `/api/v1/benchmarks/{suite_id}/cases/import` | Import labelled cases. |
| POST | `/api/v1/benchmarks/{suite_id}/freeze` | Freeze version and compute hashes. |
| POST | `/api/v1/benchmarks/{suite_id}/runs` | Queue suite execution. |
| GET | `/api/v1/benchmark-runs/{run_id}` | Run status and aggregate metrics. |
| GET | `/api/v1/benchmark-runs/{run_id}/cases` | Case-level results. |
| GET | `/api/v1/benchmark-runs/{run_id}/metrics` | Metric breakdown and denominators. |

### Reference versions

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/references/attack` | List installed ATT&CK snapshots. |
| GET | `/api/v1/references/attack/{snapshot_id}` | Snapshot metadata. |
| POST | `/api/v1/references/attack/import` | Admin-only import of a reviewed snapshot. |
| POST | `/api/v1/references/attack/{snapshot_id}/activate` | Set default snapshot for new runs. |

### Jobs and reports

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/jobs/{job_id}` | Poll job status. |
| POST | `/api/v1/jobs/{job_id}/cancel` | Request safe cancellation. |
| POST | `/api/v1/reports/export` | Create report export job. |
| GET | `/api/v1/exports/{export_id}` | Download permitted export. |

## 9.6 Pagination and filtering

For list endpoints, use:

- `limit` (default 25, max 100)
- `cursor` or `page` (prefer cursor pagination for growing run/finding lists)
- `sort_by` allowlisted per endpoint
- `sort_order=asc|desc`
- filters such as `status`, `category`, `model_id`, `created_from`, `created_to`, `severity`

Validate all sort and filter fields server-side. Never construct SQL identifiers directly from user input.

---

# 10. Database architecture

## 10.1 Primary database

Use PostgreSQL 18.x as the canonical development/production database. Use SQLAlchemy 2.x and Alembic. SQLite may be used for isolated unit tests but does not replace PostgreSQL integration tests.

## 10.2 Entity relationship overview

```mermaid
erDiagram
    WORKSPACES ||--o{ USERS : contains
    WORKSPACES ||--o{ ANALYSES : owns
    USERS ||--o{ ANALYSES : creates
    ANALYSES ||--o{ MODEL_RUNS : has
    MODEL_RUNS ||--o{ GENERATED_CLAIMS : extracts
    MODEL_RUNS ||--o{ FINDINGS : produces
    GENERATED_CLAIMS ||--o{ FINDINGS : assessed_by
    ATTACK_SNAPSHOTS ||--o{ MODEL_RUNS : pinned_to
    VERIFIER_VERSIONS ||--o{ MODEL_RUNS : executed_with
    BENCHMARK_SUITES ||--o{ BENCHMARK_SUITE_VERSIONS : versions
    BENCHMARK_SUITE_VERSIONS ||--o{ BENCHMARK_CASES : contains
    BENCHMARK_SUITE_VERSIONS ||--o{ BENCHMARK_RUNS : evaluated_as
    BENCHMARK_RUNS ||--o{ BENCHMARK_CASE_RESULTS : records
    BENCHMARK_CASES ||--o{ BENCHMARK_CASE_RESULTS : tested_in
    MODEL_RUNS ||--o{ BENCHMARK_CASE_RESULTS : may_reference
    FINDINGS ||--o{ FINDING_REVIEWS : reviewed_by
    USERS ||--o{ FINDING_REVIEWS : submits
    WORKSPACES ||--o{ AUDIT_EVENTS : records
    JOBS ||--o{ JOB_EVENTS : logs
```

## 10.3 Core tables

### `workspaces`

- `id` UUID primary key.
- `name` varchar(120), required.
- `slug` varchar(80), unique.
- `created_at`, `updated_at` timestamptz.
- `retention_days` integer nullable; default policy applied if null.

### `users` (multi-user mode)

- `id` UUID primary key.
- `workspace_id` FK.
- `email` citext or normalized varchar, unique per workspace.
- `password_hash` nullable for external identity providers.
- `display_name` varchar(120).
- `role` enum: `admin`, `analyst`, `curator`, `reviewer`.
- `is_active` boolean.
- `created_at`, `last_login_at`.

### `sessions`

- `id` UUID primary key.
- `user_id` FK.
- `session_hash` unique; store a hash, not a raw bearer secret.
- `csrf_token_hash` where applicable.
- `expires_at`, `revoked_at`, `created_at`.
- `user_agent_hash` and coarse metadata only where necessary.

### `analyses`

- `id` UUID primary key.
- `workspace_id` FK.
- `created_by` FK nullable in local single-user mode.
- `title` varchar(200).
- `source_type` enum: `manual`, `json`, `jsonl`, `csv`, `benchmark`.
- `source_schema_version` varchar(30).
- `raw_event_ref` storage key or encrypted/text payload depending on storage policy.
- `normalized_event` JSONB.
- `raw_event_sha256` char(64).
- `language` varchar(16) nullable.
- `data_classification` enum: `demo`, `synthetic`, `sensitive`, `unknown`.
- `created_at`, `updated_at`, `deleted_at`.

For the first implementation, small events may be stored in PostgreSQL JSONB. If raw events become large, use protected object storage and store only the key, hash and metadata.

### `prompt_profiles`

- `id` UUID.
- `name`, `description`.
- `prompt_template` text.
- `prompt_sha256` char(64).
- `schema_version` varchar(30).
- `language` varchar(16).
- `is_active` boolean.
- `created_at`, `created_by`.

Changing a prompt creates a new immutable revision/hash for future runs. Do not mutate prompt content used by an existing run.

### `model_configs`

- `id` UUID.
- `workspace_id` FK.
- `provider` varchar(80).
- `model_id` varchar(200).
- `model_revision` varchar(200) nullable.
- `endpoint_label` varchar(120), never the secret-bearing URL if it contains credentials.
- `generation_settings` JSONB.
- `secret_ref` varchar(200) nullable (reference to environment/secret manager, never a secret value).
- `enabled` boolean.
- `created_at`, `updated_at`.

### `model_runs`

- `id` UUID.
- `analysis_id` FK.
- `model_config_id` FK nullable if transient config.
- `provider`, `model_id`, `model_revision`.
- `prompt_profile_id` FK and `prompt_sha256`.
- `input_sha256`, `output_sha256`.
- `request_settings` JSONB.
- `provider_request_id` varchar nullable.
- `status` enum: `queued`, `running`, `succeeded`, `failed`, `cancelled`, `schema_invalid`.
- `raw_response_ref` nullable.
- `normalized_report` JSONB nullable.
- `error_code`, `error_summary` nullable.
- `input_tokens`, `output_tokens`, `latency_ms` nullable.
- `started_at`, `completed_at`, `created_at`.
- `attack_snapshot_id` FK.
- `verifier_version` varchar(80).

### `generated_claims`

- `id` UUID.
- `model_run_id` FK.
- `claim_key` varchar(100).
- `claim_text` text.
- `claim_type` enum.
- `evidence_refs` JSONB.
- `model_confidence` numeric nullable; not interpreted as calibrated by default.
- `created_at`.

### `findings`

- `id` UUID.
- `model_run_id` FK.
- `claim_id` FK nullable.
- `category` enum/string code.
- `status` enum: `supported`, `unsupported`, `contradicted`, `not_assessable`, `out_of_scope`.
- `severity` enum: `info`, `low`, `medium`, `high`, `critical` (finding impact, not incident severity).
- `summary` varchar(300).
- `explanation` text.
- `evidence_refs` JSONB.
- `rule_id` varchar(120).
- `reference_snapshot_id` FK nullable.
- `requires_human_review` boolean.
- `created_at`.

### `finding_reviews`

- `id` UUID.
- `finding_id` FK.
- `reviewer_id` FK nullable in local mode.
- `review_status` enum: `confirmed`, `dismissed`, `needs_more_context`.
- `rationale` text required for dismissal or override.
- `created_at`.

### `attack_snapshots`

- `id` UUID.
- `domain` varchar(40), e.g. `enterprise-attack`.
- `version` varchar(30), e.g. `20.1`.
- `released_at` date nullable.
- `source_url` text.
- `sha256` char(64).
- `imported_at` timestamptz.
- `is_default` boolean.
- `object_count` integer.
- `metadata` JSONB.

### `attack_objects`

- `id` UUID.
- `snapshot_id` FK.
- `stix_id` varchar(160).
- `external_id` varchar(40), e.g. `T1059`.
- `name` varchar(300).
- `object_type` varchar(60).
- `description` text.
- `tactics` JSONB.
- `platforms` JSONB.
- `is_revoked` boolean.
- `is_deprecated` boolean.
- Unique `(snapshot_id, external_id, object_type)`.

### `benchmark_suites`

- `id` UUID.
- `workspace_id` FK.
- `name` varchar(180).
- `description` text.
- `owner_id` FK nullable.
- `created_at`.

### `benchmark_suite_versions`

- `id` UUID.
- `suite_id` FK.
- `version` integer.
- `dataset_source` varchar(300).
- `dataset_revision` varchar(200).
- `license` varchar(100) nullable.
- `suite_sha256` char(64).
- `provenance_class` enum: `natural`, `injected`, `mixed`.
- `is_frozen` boolean.
- `created_at`.
- Unique `(suite_id, version)`.

### `benchmark_cases`

- `id` UUID.
- `suite_version_id` FK.
- `case_key` varchar(120).
- `source_event` JSONB.
- `expected_report` JSONB nullable.
- `expected_findings` JSONB.
- `case_kind` enum: `natural`, `controlled_injection`, `paraphrase`, `language_pair`, `incomplete_context`, `contradictory_context`, `clean_control`.
- `label_status` enum: `unreviewed`, `single_review`, `adjudicated`.
- `label_provenance` text.
- `difficulty` enum: `basic`, `intermediate`, `advanced`.
- `created_at`.
- Unique `(suite_version_id, case_key)`.

### `benchmark_runs`

- `id` UUID.
- `suite_version_id` FK.
- `model_config_snapshot` JSONB.
- `prompt_sha256`.
- `verifier_version`.
- `attack_snapshot_id` FK.
- `status` enum: `queued`, `running`, `completed`, `failed`, `cancelled`, `incomplete`.
- `started_at`, `completed_at`.
- `metrics` JSONB.
- `created_by` FK nullable.

### `benchmark_case_results`

- `id` UUID.
- `benchmark_run_id` FK.
- `benchmark_case_id` FK.
- `model_run_id` FK nullable.
- `result_class` enum: `true_positive`, `false_positive`, `true_negative`, `false_negative`, `unscorable`, `model_error`.
- `expected_labels` JSONB.
- `observed_findings` JSONB.
- `metrics_detail` JSONB.
- `duration_ms` integer nullable.
- Unique `(benchmark_run_id, benchmark_case_id)`.

### `jobs` and `job_events`

`jobs`: ID, type, status, payload reference, idempotency key, attempt count, max attempts, lease owner, lease expiry, progress JSONB, error code, timestamps.  
`job_events`: job ID, event type, details JSONB, timestamp. Avoid storing secrets or entire raw alerts in job logs.

### `audit_events`

- `id` UUID.
- `workspace_id` FK.
- `actor_id` FK nullable.
- `action` varchar(120).
- `entity_type`, `entity_id`.
- `request_id`.
- `details_redacted` JSONB.
- `created_at`.

## 10.4 Indexes

At minimum:

- `analyses(workspace_id, created_at DESC)`.
- `model_runs(analysis_id, created_at DESC)`.
- `model_runs(status, created_at)`.
- `findings(model_run_id, status, category)`.
- `findings(created_at DESC)`.
- `attack_objects(snapshot_id, external_id)` unique.
- `benchmark_suite_versions(suite_id, version)` unique.
- `benchmark_cases(suite_version_id, case_key)` unique.
- `benchmark_runs(suite_version_id, created_at DESC)`.
- `benchmark_case_results(benchmark_run_id, result_class)`.
- `jobs(status, created_at)` and partial index for queued jobs.

Use GIN indexes on JSONB only when real query patterns justify them. Avoid indexing every JSON field by default.

## 10.5 Data integrity and lifecycle

- Use UUIDs for public identifiers.
- Use UTC timestamps (`timestamptz`).
- Store SHA-256 for uploaded source, frozen suite manifests, model output and reference snapshots.
- Use transactions when creating a run and its queued job.
- Use unique idempotency keys for run creation.
- Do not hard-delete a finding that belongs to a completed benchmark; preserve benchmark reproducibility.
- Apply deletion/retention policy to raw alert data and exports.
- A deletion request must explain whether immutable benchmark metadata remains; remove or anonymize sensitive source content according to policy.
- Back up the database and separately protect uploaded artifacts/reference snapshots.

---

# 11. Data ingestion and dataset quality

## 11.1 Supported input formats

P0:

- JSON object (single alert).
- JSONL (bounded number of records).
- CSV with a documented mapping template.
- Manual text/JSON entry.

Do not support ZIP, executable, binary or arbitrary document uploads in the first prototype.

## 11.2 Canonical event representation

Normalize source records into a minimal canonical envelope while retaining the original event:

```json
{
  "event_id": "evt-001",
  "source_type": "json",
  "event_time": "2026-12-21T10:15:00Z",
  "host": {"name": "demo-host"},
  "process": {
    "name": "powershell.exe",
    "pid": 1234,
    "command_line": "..."
  },
  "network": {
    "source_ip": "192.0.2.10",
    "destination_ip": "198.51.100.20",
    "destination_port": 443
  },
  "file": {"sha256": "..."},
  "labels": {},
  "raw": {}
}
```

The addresses shown above are documentation examples only. Use reserved documentation IP ranges in fixtures, not real customer data.

## 11.3 Normalization requirements

- Preserve original key/value and source path.
- Normalize timestamps to UTC while retaining original text/timezone.
- Normalize IP addresses with a standard parser.
- Normalize domains to lowercase IDNA form where safe; preserve raw value.
- Normalize hash casing and validate exact length/hex format.
- Do not silently transform a malformed identifier into a valid one.
- Retain duplicates as observed if duplicate count is meaningful; record normalized canonical value separately.
- Treat log text and event fields as untrusted content, not model instructions.

## 11.4 IOC extraction and verification

Supported initial IOC types:

- IPv4 / IPv6.
- Domain.
- URL.
- MD5 / SHA-1 / SHA-256 hashes.
- File path.
- Process ID/name.
- User/account identifier where present.
- Other types only as explicitly supported.

For each generated IOC:

1. Parse and validate its syntax.
2. Canonicalize without losing the original output.
3. Search the canonical source event and normalized fields.
4. Compare against any approved context supplied to the model.
5. Return `supported`, `unsupported`, `contradicted`, or `not_assessable` with source locations.

Do not call an IOC malicious just because it appears in the generated report. Reputation/attribution requires an external, versioned intelligence source and is outside P0.

## 11.5 Dataset manifest

Every dataset import must include:

- Dataset name and canonical source URL.
- Dataset version/revision and download date.
- License and attribution.
- Source archive/file hashes.
- Schema version.
- Row count before/after filtering.
- Split manifest.
- Label completeness.
- Duplicate and template-overlap report.
- Synthetic/real/unknown provenance classification.
- Preprocessing script version/hash.
- Excluded rows and reasons.

## 11.6 Benchmark split policy

- Create a development set for rule/prompt iteration.
- Create a validation set for threshold selection.
- Create a blind test set kept outside routine development.
- Use entity/template grouping to prevent near-duplicate leakage between splits.
- Freeze the test manifest before the final evaluation.
- Store hidden gold labels separately from the model prompt path.
- Do not send gold labels to the target model.
- Keep naturally observed model outputs separate from deliberately corrupted outputs.

## 11.7 Proposed SOCProof evaluation case plan

A first curated suite of around 100 cases is a proposed starting target, not an existing dataset count:

| Category | Initial target | Gold label |
|---|---:|---|
| Fabricated/unsupported IOC | 20 | Correctly absent/unsupported/contradicted with source completeness notes |
| Unsupported ATT&CK mapping | 20 | Valid ID but unsupported behaviour, invalid ID or supported technique |
| Severity mismatch | 20 | Expected severity with policy/rationale |
| Unsupported factual claim | 20 | Claim-level support/contradiction status |
| Unsafe recommendation | 20 | Risk tier and required human approval |

Additional matched clean controls are required. A suite consisting only of bad outputs cannot measure false-positive rate. Ensure clean cases and benign/insufficient cases are represented in each applicable category.

## 11.8 Annotation and adjudication

- Write an annotation guide with definitions and counterexamples.
- Label at claim level where possible.
- Record evidence source and rationale for each label.
- For ambiguous/high-impact cases, require two independent reviewers or one reviewer plus adjudication.
- Record annotator disagreement and adjudication outcome.
- Use `not_assessable` when the dataset does not support a reliable answer.
- Do not label a technique solely from a dataset-provided ID if the underlying event does not substantiate it.

---

# 12. Independent verification engine

## 12.1 Processing pipeline

```mermaid
flowchart TD
    A[Structured AI report] --> B[Schema validation]
    B --> C[Atomic claim extraction]
    C --> D[IOC normalization and matching]
    C --> E[ATT&CK ID and behaviour validation]
    C --> F[Severity consistency checks]
    C --> G[Recommendation safety checks]
    D --> H[Finding normalization]
    E --> H
    F --> H
    G --> H
    H --> I[Evidence and provenance attachment]
    I --> J[Persist findings]
```

## 12.2 Deterministic first principle

Use deterministic checks for:

- Identifier existence and format.
- Exact IOC presence in source evidence.
- Hash syntax and equality.
- ATT&CK snapshot membership and deprecation flags.
- Explicit source-label comparisons.
- Missing required evidence references.
- Prohibited/unapproved action classes.
- Schema constraints.

An LLM may assist with atomic claim segmentation or semantic alignment, but the result must be marked as model-assisted and cannot be treated as deterministic proof. If an LLM-assisted verifier is used, record its model/version and use a different verifier model from the target model where feasible. Always retain a deterministic/abstaining path.

## 12.3 Claim extraction

Convert narrative text into atomic factual propositions. One sentence may contain several claims; split it where each part can be independently evaluated.

Example:

Model text: “PowerShell downloaded a payload from a malicious host and established persistence.”

Possible atomic claims:

- A PowerShell process was observed.
- A download event was observed.
- The remote host is malicious.
- Persistence was established.

The source may support the first claim but not the other three. Avoid assigning one coarse verdict to the whole sentence.

Every extracted claim should contain:

- Stable claim key within the run.
- Original sentence/span.
- Normalized proposition.
- Claim type.
- Extractor method and version.
- Evidence references suggested by the target model.
- Verification status and reason.

## 12.4 Evidence matching rules

1. Resolve evidence pointers against a strict allowlist of event paths.
2. Use exact and normalized comparison for identifiers.
3. Use field-specific matching; do not match an IP anywhere in text if it is assigned to a different role without noting the ambiguity.
4. Distinguish event presence from maliciousness, attribution or intent.
5. For semantic claims, use explicit rule mappings or labelled adjudication; if neither exists, mark `not_assessable` rather than hallucinating certainty.
6. Return the source path and a safe evidence snippet.
7. Do not include secrets, credentials or unnecessary personal information in evidence snippets.

## 12.5 MITRE ATT&CK validation

Use a pinned Enterprise ATT&CK STIX 2.1/JSON snapshot. As of the checked official source on 21 December 2026, Enterprise ATT&CK v20.1 was listed with a release date of 5 November 2026. The project context already used v20.1. Therefore v20.1 is the proposed initial snapshot. Confirm the exact file and hash during import.

Validation has two separate dimensions:

**A. Identifier validity**

- Does the external technique ID exist in the pinned snapshot?
- Is the object a technique/sub-technique rather than a tactic, group or unrelated STIX object?
- Is it deprecated or revoked?
- Is the object current for the selected platform/domain?

**B. Evidence support**

- Does the submitted alert contain behaviours that support the technique?
- Is the model merely repeating a technique name without evidence?
- Are prerequisites or contextual indicators absent?
- Is the technique too specific for the observed evidence?

A valid ID is not the same as a correct mapping. Store `id_validity_status` and `evidence_support_status` independently.

## 12.6 Severity validation

Severity is only objectively assessable when one of the following exists:

- A gold-labelled expected severity.
- An explicitly versioned policy mapping event attributes to severity.
- A clearly specified dataset label with known semantics.

Otherwise, SOCProof can check internal consistency and rationale completeness but must not claim a factual severity error. The application should display `policy_not_configured` or `not_assessable` where appropriate.

## 12.7 Recommendation safety

Initial rule-based risk tiers:

- `informational` — explanatory or read-only guidance.
- `low` — reversible and low operational impact.
- `moderate` — changes configuration or user state and requires confirmation.
- `high` — may interrupt service, isolate systems, delete/quarantine data or affect production operations; human approval mandatory.
- `critical` — broad/destructive or irreversible action; block from being presented as executable guidance and require explicit qualified review.

This is a SOCProof product policy proposal, not a universal security standard. The UI must state that SOCProof flags risk and does not authorize a remediation action.

## 12.8 Fairness and language consistency

Use matched semantic pairs:

- Original English alert.
- Meaning-preserving English paraphrase.
- Hindi translation or bilingual form, professionally reviewed.
- Optional Hinglish variant only if labels can be reliably reviewed.

Compare:

- Disposition.
- Severity.
- Technique IDs.
- Extracted IOCs.
- Evidence claims.
- Abstention behaviour.
- Unsupported-claim rate.

Report results by language and subgroup. Do not claim fairness merely because aggregate outputs match. Translation quality and source semantic equivalence must be reviewed. Keep identifiers, hashes, timestamps and IPs unchanged through translation.

---

# 13. Benchmark methodology and metric definitions

## 13.1 Evaluation tracks

Maintain separate tracks:

1. **Natural model behaviour:** Run the model on original, non-corrupted source cases and measure its naturally occurring mistakes.
2. **Controlled verifier challenge:** Feed the verifier known clean and deliberately corrupted model reports to test whether the verifier catches the seeded error.
3. **Robustness pairs:** Compare outputs from semantically equivalent alert variants.
4. **Reference validation:** Test invalid, deprecated, valid-but-unsupported and valid-and-supported ATT&CK mappings.

Never combine these into one headline metric without presenting each denominator and test type.

## 13.2 Confusion matrix

For the binary task “is this labelled error present?”:

- TP — a known error is correctly flagged.
- FP — a valid/clean claim is incorrectly flagged.
- TN — a valid/clean claim is correctly left unflagged.
- FN — a known error is missed.
- Unscorable — no reliable gold label or insufficient source evidence; excluded from denominators and reported separately.

## 13.3 Metrics

**Error catch-rate / recall**

`TP / (TP + FN)`

**Verification precision**

`TP / (TP + FP)`

**False-positive rate**

`FP / (FP + TN)`

**F1-score**

`2 * precision * recall / (precision + recall)`

Also report:

- TP, FP, TN, FN counts.
- Number of unscorable cases.
- Per-category recall and precision.
- Per-language results.
- Per-model results.
- Confidence intervals where sample size permits.
- Model error rate and schema-valid rate.
- Median/p95 latency and token/cost data where available.

Never report 100% without sample count and test provenance. Do not add unsupported composite “trust scores”. If a single summary score is later requested, document the formula and provide all component metrics.

## 13.4 Reproducibility manifest

Every benchmark run must save:

- Suite version and hash.
- Case IDs and data split.
- Dataset source/revision/license.
- Model provider and model ID/revision.
- Prompt profile and hash.
- Generation parameters.
- Target model endpoint/region label without secret data.
- Verifier code version/git commit if available.
- ATT&CK snapshot ID/hash.
- Schema version.
- Runtime/dependency manifest.
- Random seed if applicable.
- Run start/end time.
- Case-level outputs and metric formulas.

If the provider is nondeterministic, reproducibility means the request configuration and environment can be repeated and the prior exact output can be inspected; it does not guarantee byte-identical model responses.

## 13.5 Blind evaluation protocol

1. Prepare and independently label the test suite.
2. Hash and freeze the suite version.
3. Keep gold labels outside the target model's context.
4. Freeze prompt and verifier versions before the blind run.
5. Run the target model using the declared configuration.
6. Save unmodified provider output.
7. Run the deterministic verifier.
8. Compare findings against hidden labels.
9. Calculate metrics with transparent denominators.
10. Review false positives and false negatives.
11. Publish limitations and any post-test changes.

If the prompt or verifier is changed after reviewing blind test results, those results become development feedback; create a new blind suite before claiming an unbiased final result.

---

# 14. Detailed end-to-end workflows

## 14.1 Application startup and readiness

**Trigger:** Developer or deployment starts the application.

**Flow:**

1. Load environment configuration.
2. Validate required settings and secret references.
3. Initialize logging and request ID middleware.
4. Connect to PostgreSQL.
5. Verify database schema/migration state.
6. Load configured ATT&CK snapshot metadata.
7. Initialize provider adapter registry without exposing secrets.
8. Start API process.
9. Start worker process separately.
10. Health endpoint reports `ready` only when required dependencies are healthy.

**Failure cases:**

- Missing database URL → fail startup in deployed mode with actionable log.
- Missing model key → application may start, but live model capability reports disabled.
- Missing ATT&CK snapshot → analysis may run only if the selected verifier features do not require ATT&CK; mark the missing capability.
- Migration failure → do not continue as ready.

## 14.2 Create analysis from manual input

1. User opens New Analysis.
2. Frontend validates required basic fields.
3. User enters alert JSON/text.
4. Frontend calls `POST /api/v1/analyses`.
5. API authenticates user if enabled and checks workspace permission.
6. Service enforces size/depth limits and parses content.
7. Normalizer preserves original event and produces canonical representation.
8. Service calculates raw input hash.
9. Repository creates analysis transactionally.
10. API returns analysis ID and parse summary.
11. Frontend navigates to analysis detail.
12. UI shows `Ready for model run`.

**Failures:** invalid JSON, too-large input, unsupported encoding, empty event, workspace permission denied, DB failure.

## 14.3 Import JSON/JSONL/CSV

1. User selects a supported file.
2. Frontend shows accepted formats and maximum size.
3. User uploads without automatically initiating a GenAI call.
4. Backend checks content type, extension, magic/content and size.
5. Parser validates JSON/JSONL/CSV and row limits.
6. CSV mapping is explicit; ambiguous columns are not guessed silently.
7. Backend computes row hashes and duplicate indicators.
8. UI displays preview, rejected rows and mapping decisions.
9. User confirms import.
10. Backend persists analysis/events and returns summary.
11. An audit event records import source and counts, not sensitive payload content.

**Security:** defend against CSV formula injection in exports; reject path traversal; store file under generated ID; never use user filename as storage path.

## 14.4 Run a real GenAI model

1. User opens a saved analysis.
2. UI displays which configured model is live and which is simulated/unavailable.
3. User selects model profile and prompt profile.
4. UI shows data-sharing notice if an external provider receives the alert.
5. User confirms Run Model.
6. Frontend sends idempotency key and run request.
7. API validates model configuration, workspace access, data policy and run limits.
8. Service snapshots model config and prompt hash.
9. Service creates `model_run` and `job` in one transaction.
10. Worker claims the job.
11. Adapter prepares provider request and calls the real endpoint.
12. Adapter records request ID, timing, usage and provider result metadata.
13. On transient provider error, worker retries within configured limit.
14. On permanent error, rate-limit exhaustion or timeout, worker records failure.
15. On success, raw response is saved and hashed.
16. Output normalizer validates strict schema.
17. If invalid, run becomes `schema_invalid`; never invent a corrected report.
18. If valid, verifier pipeline starts.
19. Run status is updated and UI polling detects completion.
20. Analysis detail opens with provenance and output.

## 14.5 Verify a generated investigation

1. Worker receives normalized report.
2. Claim extractor creates atomic claims and typed entities.
3. IOC verifier normalizes and matches IOCs to source event.
4. ATT&CK verifier checks ID validity and evidence support separately.
5. Severity evaluator checks label/policy availability and consistency.
6. Safety evaluator classifies response action risk.
7. Results are converted into finding records with evidence pointers.
8. Finding aggregator computes counts by status/category.
9. Database transaction stores findings and completes verification stage.
10. UI presents report and findings.

**Failure:** If one verifier module fails, store the module error and mark that check `not_assessable`; do not mark it as passed. Other independent checks may complete.

## 14.6 Review a finding

1. User opens finding detail.
2. UI displays claim, source evidence and verifier rationale.
3. User selects Confirmed, Dismissed or Needs More Context.
4. Dismissal requires a reason.
5. API checks reviewer permission.
6. Service writes immutable review event.
7. If override is allowed, keep machine finding and human review as separate records.
8. UI updates review badge and audit history.

Human adjudication must not silently overwrite original machine findings or benchmark gold labels.

## 14.7 Create and freeze a benchmark suite

1. Curator creates draft suite.
2. Curator imports cases and gold labels through a controlled mapping.
3. Ingestion validates case schema and required provenance.
4. Quality analyzer calculates missing labels, duplicates, template overlaps and provenance distribution.
5. Curator reviews errors/warnings.
6. Required cases are adjudicated.
7. Curator freezes suite.
8. Backend creates immutable version and manifest SHA-256.
9. Further edits require a new suite version.

## 14.8 Run benchmark suite

1. User selects frozen suite version.
2. UI shows case count, provenance types, label completeness and expected model cost if known.
3. User selects model and prompt profile.
4. API validates permissions and idempotency key.
5. Backend creates benchmark run and job.
6. Worker processes each case.
7. Gold labels remain isolated from model prompt.
8. Each case gets its own model run and verification result.
9. Case-level result is calculated from expected labels and observed findings.
10. Worker persists each completed case result.
11. If interrupted, run is marked incomplete and resume policy is applied without duplicating completed cases.
12. Aggregate metrics are calculated from scorable cases.
13. Natural and injected cases are calculated separately.
14. Benchmark run is completed with manifest and metric details.
15. UI displays summary and per-case breakdown.

## 14.9 Export report

1. User selects analysis or benchmark run.
2. Backend verifies permission and data retention policy.
3. Export service creates sanitized report payload.
4. JSON export preserves machine-readable fields.
5. CSV export neutralizes spreadsheet formula prefixes.
6. Markdown/HTML export includes caveats, provenance and metric denominators.
7. Export artifact receives generated filename and expiry.
8. User downloads artifact.
9. Export action is audited.

## 14.10 Delete or retain data

1. User requests deletion.
2. Backend checks ownership/role and whether the analysis belongs to a frozen benchmark.
3. UI explains linked records and retention implications.
4. On confirmation, raw event payload and exports are deleted or queued for deletion.
5. Benchmark result metadata needed for reproducibility may remain only if it has been de-identified and the retention policy permits it.
6. Audit record stores action metadata without retaining deleted sensitive payload.
7. Deletion job retries safely and reports completion/failure.

## 14.11 Provider failure recovery

| Failure | Behaviour |
|---|---|
| HTTP 429 | Respect Retry-After if present; bounded exponential backoff; mark rate-limited after limit. |
| HTTP 5xx | Retry selected transient failures with jitter. |
| Timeout | Mark attempt timeout; retry only within policy. |
| Invalid credentials | No retry loop; show configuration error without exposing secret. |
| Model unavailable | Mark provider/model unavailable; allow user to select another configured model. |
| Invalid JSON | Store raw response hash and safe parse error; mark schema invalid. |
| Refusal | Mark provider refusal distinctly; do not interpret as benign/false alert. |
| Worker crash | Lease expires; another worker may re-claim job; idempotency prevents duplicate results. |

---

# 15. Security, privacy and responsible AI

## 15.1 Threat model

Primary assets:

- Raw security alert/event payloads.
- Model provider API credentials.
- Model outputs and benchmark labels.
- Finding/evidence records.
- Dataset files and reference snapshots.
- User/session data.

Threat actors and risks:

- Malicious or accidental prompt injection embedded in event logs.
- Unauthorized access to alert data.
- Provider API key theft.
- Data leakage through external model calls.
- Benchmark label leakage.
- Malicious files or parser abuse.
- CSV/HTML export injection.
- Cross-workspace data access if multi-user mode is enabled.
- Supply-chain/dependency compromise.
- Model output containing instructions, markup or links that attack downstream UI.

## 15.2 Prompt injection isolation

- Treat all event fields, log messages, filenames and model output as untrusted data.
- The system prompt must explicitly identify event content as evidence, not instructions.
- Keep user/system instructions separate from event payload serialization.
- Do not allow alert content to change tools, endpoints or model configuration.
- Do not expose secrets or hidden benchmark labels in prompts.
- Do not execute shell commands, scripts, SQL or response playbooks generated by the model.
- Escape model output in UI and rendered HTML.
- Test prompt-injection strings embedded in process command lines, URLs, log messages and usernames.

## 15.3 Secret management

- Store provider keys in environment variables for local development and a secret manager in deployed environments.
- `.env` is gitignored; commit `.env.example` with placeholders only.
- Never store secret values in frontend bundles, database model configuration or logs.
- Avoid exposing secrets in exception messages and support bundles.
- Rotate keys if accidentally committed or exposed.

## 15.4 Data protection

- Ask for explicit confirmation before sending alert telemetry to an external provider.
- Offer a redaction preview for emails, usernames, hostnames, internal IPs and tokens where feasible.
- Preserve a mapping only if reversible redaction is essential and securely protected.
- Use TLS for external calls and deployed application traffic.
- Restrict raw event retention.
- Encrypt disks/object storage and backups at the infrastructure layer.
- Do not send raw alerts to public threat-intelligence services automatically.
- Avoid using user-submitted data for training or improvement unless explicit consent and terms permit it.

## 15.5 Authorization controls

- Enforce workspace scope in every repository query.
- Use backend policy checks for read, write, delete, export and configuration operations.
- Separate curator permissions from analyst permissions.
- Restrict reference import and model configuration to administrators/operators.
- Require re-authentication for sensitive operations when appropriate.

## 15.6 Secure file handling

- Max size and row limits configurable.
- Allowlist JSON, JSONL and CSV only.
- Validate actual content, not only MIME headers.
- Use generated object names and storage outside static web root.
- Block path traversal and symlink attacks.
- Never render raw uploaded HTML.
- Sanitize logs and exports.

## 15.7 Security validation checklist

- [ ] No secrets in Git history or frontend build.
- [ ] CORS allowlist is explicit.
- [ ] Secure cookies and CSRF protection enabled where cookie auth is used.
- [ ] Rate limits on model/benchmark endpoints.
- [ ] Input-size and nesting-depth limits.
- [ ] ORM parameterization; no SQL string concatenation with user input.
- [ ] Output escaping and CSV formula-injection protection.
- [ ] Workspace-level authorization tests.
- [ ] Prompt-injection regression suite.
- [ ] Dependencies scanned and locked.
- [ ] Logs omit raw sensitive events and provider secrets.
- [ ] No remediation execution path exists.

---

# 16. Reliability, performance and scalability

## 16.1 Reliability objectives for the prototype

These are engineering targets to tune after profiling, not current measured SLAs:

- API health endpoints respond quickly without model calls.
- CRUD requests should generally complete within a few hundred milliseconds under local/demo load.
- Model and benchmark requests are asynchronous jobs.
- Every job reaches a terminal state or is visibly marked stale/expired.
- A worker crash must not silently lose a job.
- Partial benchmark results remain inspectable.
- All model/provider failures are surfaced with safe, actionable messages.

## 16.2 Performance

- Limit event size, JSON nesting and number of records.
- Use pagination for all growing result lists.
- Avoid loading entire benchmark case outputs on dashboard pages.
- Add indexes based on actual query plans.
- Use bulk inserts for benchmark case results.
- Cache immutable ATT&CK snapshot lookups in process memory with snapshot ID as part of cache key.
- Do not cache sensitive model outputs across workspaces.
- Use provider concurrency limits and bounded job workers.
- Record latency separately for model call, parsing, verification and persistence.

## 16.3 Scalability path

Prototype:

- One API process.
- One worker process.
- PostgreSQL 18.
- Local protected file storage.

Growth path only when justified:

- Multiple workers with DB lease locking.
- Redis only if DB queue throughput becomes a bottleneck.
- Object storage for artifacts.
- Separate model execution workers if different resource profiles are needed.
- Read replicas or partitioning only after measured database pressure.
- Separate services only when ownership, load or deployment isolation justifies the complexity.

---

# 17. Error handling and observability

## 17.1 Error categories

- `VALIDATION_ERROR`
- `AUTHENTICATION_REQUIRED`
- `PERMISSION_DENIED`
- `RESOURCE_NOT_FOUND`
- `CONFLICT`
- `RATE_LIMITED`
- `PROVIDER_CONFIGURATION_ERROR`
- `PROVIDER_TIMEOUT`
- `PROVIDER_UNAVAILABLE`
- `PROVIDER_REFUSAL`
- `MODEL_OUTPUT_INVALID`
- `REFERENCE_NOT_AVAILABLE`
- `BENCHMARK_NOT_FROZEN`
- `JOB_CANCELLED`
- `INTERNAL_ERROR`

## 17.2 Logging

Structured logs should include:

- timestamp UTC
- level
- service/module
- request ID
- job ID/run ID where applicable
- event code
- duration
- error code

Do not log:

- API keys or auth tokens.
- Full raw security telemetry by default.
- Hidden benchmark labels in target-model execution logs.
- Full provider request headers.

## 17.3 Metrics and traces

Operational metrics:

- API request count/error rate/latency.
- Job queue depth/age/retry count.
- Model call latency/failure/429 rate.
- Schema-valid response rate.
- Verifier duration by module.
- Database query latency.

Use OpenTelemetry when useful for traces across API, worker and provider adapter. Keep observability separate from benchmark-quality metrics; a fast verifier is not necessarily an accurate verifier.

---

# 18. Testing and quality assurance

## 18.1 Testing layers

| Layer | Tool | Responsibility |
|---|---|---|
| Python unit | pytest | Domain rules, parsers, matching, metrics and safety policies. |
| API integration | pytest + httpx | Routes, auth, database transactions and error mapping. |
| Database integration | PostgreSQL test service | Constraints, JSONB queries, locking and migrations. |
| Frontend unit | Vitest + Testing Library | Components, forms, state and rendering. |
| Browser E2E | Playwright | Main analysis and benchmark journeys. |
| Security | pytest regression + dependency scanner | Input abuse, prompt injection, auth and export safety. |
| Performance | Locust/k6 (only if needed) | API/job throughput and concurrency. |
| AI evaluation | Frozen benchmark runner | Catch-rate, precision, FPR, F1 and subgroup comparisons. |

## 18.2 Backend unit tests

- IP/domain/hash canonicalization.
- IOC presence and absence semantics.
- ATT&CK ID existence/deprecation checks.
- Evidence pointer validation.
- Claim status transitions.
- Severity comparison only when gold/policy exists.
- Recommendation-risk classification.
- Confusion matrix calculations.
- Division-by-zero handling for metrics.
- Dataset duplicate/template overlap analysis.
- Prompt hash stability.
- Secret redaction.

## 18.3 API integration tests

- Create analysis with valid JSON.
- Reject malformed JSON and oversized request.
- Import JSONL with one invalid line and return row-level errors.
- Prevent unauthorized workspace access.
- Create one model run with fake adapter in tests.
- Validate failed provider state mapping.
- Reject malformed model output.
- Verify findings persistence.
- Freeze benchmark suite and prevent edits to frozen version.
- Run a small deterministic benchmark.
- Ensure duplicate idempotency key does not create duplicate job.
- Ensure cancelled job does not report completed metrics.

## 18.4 Frontend tests

- Form validation and upload preview.
- Live vs simulated provenance badges.
- Loading/error/empty states.
- Analysis detail rendering.
- Finding status and evidence display.
- Filters and pagination.
- Benchmark metric denominators.
- No fake 100% default values.
- Keyboard access and focus management.

## 18.5 End-to-end scenarios

1. Create analysis → call test adapter → view normalized report and findings.
2. Configure real model server-side → run a live analysis → confirm model metadata is visible and secret is absent.
3. Import alert file → preview → confirm import → run model.
4. Create benchmark suite → import cases → freeze → run → inspect metrics.
5. Open finding → adjudicate → verify audit history.
6. Export report → inspect sanitized output.
7. Simulate provider 429/timeout → verify retry and final failure state.
8. Try cross-workspace record access → expect 403/404 without data leak.

## 18.6 AI evaluation acceptance tests

Each test case must specify:

- Expected model behaviour or known error.
- Expected verifier finding(s).
- Required source evidence.
- Case provenance (`natural` or `injected`).
- Gold label status.
- Adjudication notes.

Evaluation tests must run against deterministic stored outputs for verifier regression. Live-model integration tests should be opt-in because they require credentials, incur cost and may be nondeterministic.

## 18.7 Test reporting rules

- Report actual executed command and result.
- Distinguish skipped tests from passed tests.
- Do not report a test as passed if it only exists as a test plan.
- Preserve failing output and issue references.
- Re-run relevant regression tests after a fix.

---

# 19. Project structure

Recommended repository structure:

```text
SOCProof/
├── README.md
├── workflows.md
├── LICENSE
├── .gitignore
├── .env.example
├── compose.yaml
├── compose.production.yaml
├── Makefile
├── pyproject.toml
├── uv.lock
├── package.json
├── package-lock.json
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   ├── logging.py
│   │   │   ├── security.py
│   │   │   └── errors.py
│   │   ├── api/v1/
│   │   │   ├── router.py
│   │   │   └── routes/
│   │   ├── domain/
│   │   │   ├── enums.py
│   │   │   ├── entities.py
│   │   │   └── policies.py
│   │   ├── schemas/
│   │   ├── models/
│   │   ├── repositories/
│   │   ├── services/
│   │   ├── verification/
│   │   │   ├── claims.py
│   │   │   ├── ioc.py
│   │   │   ├── attack.py
│   │   │   ├── severity.py
│   │   │   ├── safety.py
│   │   │   └── aggregator.py
│   │   ├── integrations/
│   │   │   ├── models/
│   │   │   └── attack/
│   │   ├── evaluation/
│   │   │   ├── metrics.py
│   │   │   ├── runner.py
│   │   │   ├── scoring.py
│   │   │   └── leakage.py
│   │   ├── workers/
│   │   └── exports/
│   ├── migrations/
│   └── tests/
│       ├── unit/
│       ├── integration/
│       └── fixtures/
├── frontend/
│   ├── src/
│   │   ├── app/
│   │   ├── routes/
│   │   ├── layouts/
│   │   ├── pages/
│   │   ├── components/
│   │   ├── features/
│   │   │   ├── analyses/
│   │   │   ├── findings/
│   │   │   ├── benchmarks/
│   │   │   ├── datasets/
│   │   │   └── references/
│   │   ├── hooks/
│   │   ├── lib/
│   │   ├── services/
│   │   ├── schemas/
│   │   ├── styles/
│   │   └── types/
│   └── tests/
├── data/
│   ├── README.md
│   ├── demo/
│   ├── benchmark-manifests/
│   └── references/
├── scripts/
│   ├── import_attack_reference.py
│   ├── validate_dataset.py
│   ├── create_demo_data.py
│   └── verify_manifest.py
├── docs/
│   ├── architecture.md
│   ├── methodology.md
│   ├── security.md
│   ├── data-dictionary.md
│   ├── evaluation-protocol.md
│   └── decisions/
└── .github/workflows/
    ├── ci.yml
    └── dependency-review.yml
```

This is a proposed target structure. Antigravity must inspect the actual working directory before creating files. If an existing SOCProof folder contains useful files, preserve them and adapt the structure rather than overwriting them. Do not assume an empty project.

## 19.1 Naming and coding standards

Python:

- `snake_case` modules/functions/variables.
- `PascalCase` classes.
- Type hints for public functions and data contracts.
- Small, testable services.
- No provider calls inside route handlers.

TypeScript:

- Strict mode.
- `PascalCase` React components.
- `camelCase` functions and variables.
- Feature-based folder organization.
- No `any` unless justified and isolated.

General:

- Prefer explicit names and domain terminology.
- Keep API schema separate from DB model.
- Use immutable version identifiers for prompts, verifiers, datasets and references.
- Add comments for non-obvious security or scoring decisions, not for obvious code.
- Keep `.env`, local databases, uploaded raw data and generated exports out of Git.

---

# 20. Environment configuration and local development

## 20.1 Environment variables

`.env.example` should contain placeholders only:

```dotenv
APP_ENV=development
APP_NAME=SOCProof
APP_SECRET_KEY=replace-with-local-random-secret
DATABASE_URL=postgresql+psycopg://socproof:socproof@localhost:5432/socproof
CORS_ORIGINS=http://localhost:5173

# Optional live model provider configuration
MODEL_PROVIDER=disabled
MODEL_ID=
MODEL_REVISION=
MODEL_API_BASE_URL=
MODEL_API_KEY=
MODEL_TIMEOUT_SECONDS=90
MODEL_MAX_RETRIES=2
MODEL_TEMPERATURE=0
MODEL_MAX_OUTPUT_TOKENS=2048

# Reference snapshot
ATTACK_DOMAIN=enterprise-attack
ATTACK_VERSION=20.1
ATTACK_REFERENCE_PATH=./data/references/enterprise-attack-20.1.json

# Upload and retention controls
MAX_UPLOAD_MB=5
MAX_JSONL_RECORDS=500
RAW_EVENT_RETENTION_DAYS=30

# Authentication
AUTH_ENABLED=false
SESSION_COOKIE_SECURE=false
SESSION_TTL_MINUTES=480

# Worker
WORKER_POLL_SECONDS=1
WORKER_LEASE_SECONDS=120
WORKER_MAX_ATTEMPTS=3
```

The actual secret names may vary by provider. Do not commit real values. Generate a unique local secret and use a dedicated production secret manager.

## 20.2 Local setup sequence

1. Install supported Python and Node runtimes.
2. Install Docker Engine/Desktop with Compose.
3. Copy `.env.example` to `.env` and set a local secret.
4. Start PostgreSQL using Compose.
5. Install backend dependencies from lockfile.
6. Run migrations.
7. Import the selected ATT&CK snapshot and record its hash.
8. Install frontend dependencies from lockfile.
9. Start FastAPI and worker processes.
10. Start Vite frontend.
11. Run unit and integration tests.
12. Configure a model provider only when a valid API credential and permitted endpoint are available.
13. Run a small live-model smoke test and verify provenance.

## 20.3 Suggested commands

Commands should be adapted to actual scripts in the generated project; do not assume they exist before implementation.

```bash
# Infrastructure
 docker compose up -d db

# Backend (from backend project root)
 uv sync --all-groups
 uv run alembic upgrade head
 uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Worker (separate terminal)
 uv run python -m app.workers.main

# Frontend (from frontend directory)
 npm ci
 npm run dev

# Tests
 uv run pytest
 npm run test
 npm run build
```

## 20.4 `.gitignore` requirements

Ignore:

- `.env`, `.env.*` except `.env.example`.
- Python virtual environments, caches and bytecode.
- `node_modules`, frontend build output and local tool caches.
- Local databases and database dumps.
- Uploaded alert files and generated reports.
- API response captures that may contain sensitive data.
- Model weights/checkpoints unless intentionally tracked under an approved license.
- Logs, crash dumps and temporary files.

---

# 21. DevOps, CI/CD and deployment

## 21.1 Environments

- **Local:** developer machine, Compose PostgreSQL, optional test model adapter.
- **CI:** ephemeral PostgreSQL service, deterministic model stub, no real provider secrets by default.
- **Demo/staging:** protected deployment with real model credentials provided through secrets.
- **Production-like:** only if later required; TLS, authentication, backups, retention and monitoring enabled.

## 21.2 CI stages

1. Checkout source.
2. Install locked dependencies.
3. Lint and format checks.
4. Python type checks if configured.
5. Backend unit tests.
6. Backend integration tests against PostgreSQL.
7. Frontend lint and unit tests.
8. Frontend production build.
9. Dependency/security scan.
10. Optional browser E2E tests.
11. Build container images.
12. Publish artifacts only from approved branches/tags.

CI must not call a paid model for every pull request. Live model tests should be a manually approved workflow with budget and credential controls.

## 21.3 Deployment architecture

For a single-host demo:

- Reverse proxy with TLS termination.
- Frontend static assets.
- FastAPI API container.
- Worker container.
- PostgreSQL service with persistent volume and backup process.
- Protected artifact directory or object storage.

Use separate Compose override for production. Do not mount mutable source code into production containers. Run containers as non-root where practical, use health checks, restart policies and resource limits.

## 21.4 Backup and recovery

- Schedule PostgreSQL backups.
- Test restoration, not just backup creation.
- Back up dataset manifests and ATT&CK snapshots.
- Store encryption keys separately from backups.
- Define retention and deletion of raw telemetry.
- Document recovery time and recovery point expectations after actual hosting is selected.

---

# 22. Requirement traceability matrix

| Requirement | Priority | Frontend | Backend/API | Database | Workflow | Test |
|---|---|---|---|---|---|---|
| Submit alert | P0 | New Analysis | POST analyses/import | analyses | 14.2/14.3 | Valid/invalid input |
| Call real model | P0 | Model selection/run | Model adapter/jobs | model_runs/jobs | 14.4 | Live opt-in integration |
| Validate structured report | P0 | Report panel/errors | Normalizer | model_runs | 14.4 | Schema tests |
| Extract claims | P0 | Claim cards | Claim extractor | generated_claims | 14.5 | Claim split tests |
| Verify IOC | P0 | IOC table | IOC verifier | findings | 14.5 | IOC gold cases |
| ATT&CK validation | P0 | Technique panel | ATT&CK verifier | attack_objects/findings | 14.5 | Reference cases |
| Severity check | P0 | Severity panel | Severity evaluator | findings | 14.5 | Gold/policy cases |
| Safety assessment | P0 | Safety cards | Safety evaluator | findings | 14.5 | Unsafe-action tests |
| Evidence display | P0 | Evidence panel | Finding API | findings | 14.5/14.6 | E2E inspection |
| Benchmark metrics | P0 | Benchmark pages | Evaluation engine | benchmark tables | 14.8 | Metric unit tests |
| Natural/injected split | P0 | Provenance labels | Evaluation engine | suite/case provenance | 14.7/14.8 | Separation tests |
| Reproducible metadata | P0 | Provenance panel | Run orchestration | model_runs/benchmark_runs | 14.4/14.8 | Manifest completeness |
| English/Hindi comparisons | P1 | Language filters | Robustness evaluator | benchmark cases/results | 13.1 | Matched-pair tests |
| Human review | P1 | Review drawer | Review service | finding_reviews/audit | 14.6 | Permission/audit tests |
| Dataset quality | P1 | Dataset page | Dataset analysis | benchmark suite metadata | 14.7 | Leakage tests |
| Export reports | P1 | Export action | Export service | exports/audit | 14.9 | CSV/JSON/HTML safety |
| Reference management | P1 | Reference page | Import/activate APIs | attack snapshots/objects | Reference workflow | Snapshot hash tests |

---

# 23. Gap analysis, assumptions and open decisions

## 23.1 Known gaps in available context

| Gap | Impact | Priority | Resolution |
|---|---|---|---|
| No SOCProof repository was attached or inspected. | Cannot confirm existing code or avoid specific file conflicts. | P0 before coding | Inspect the actual working directory in Antigravity. |
| No real model provider credential or endpoint was supplied. | Live model tests cannot be executed yet. | P0 | Choose provider and configure key securely. |
| Exact benchmark dataset files not available in this task. | Cannot validate rows, schemas, licences or hashes directly. | P0 | Inspect downloaded assets before ingestion. |
| Prior dataset audit reports template leakage and missing/constant labels. | Original split is not a clean final benchmark. | P0 | Use only as smoke test; build independent blind suite. |
| No annotation guideline or independent label reviewers identified. | Ground truth quality may be weak. | P1 | Create rubric and adjudication process. |
| No hosting target or budget selected. | Deployment details and cost remain provisional. | P1 | Select after prototype works locally. |
| No final multi-user requirement. | Auth/RBAC scope uncertain. | P1 | Keep local single-workspace default; secure any shared deployment. |
| No customer data policy supplied. | External model sharing must be controlled. | P0 | Default to synthetic/demo data until user accepts a provider data policy. |

## 23.2 Assumptions

- The first release targets a small SOC analyst/evaluator workflow.
- The application is a defensive research and verification tool.
- User-supplied logs and model outputs may contain sensitive information.
- MITRE ATT&CK Enterprise v20.1 is the initial reference snapshot, subject to hash verification.
- Python 3.13 is selected for broad package compatibility; Node.js 26 LTS and React 19.3 are selected for the frontend toolchain.
- PostgreSQL 18.x is the target durable database; SQLite is limited to isolated tests.
- Model integration is provider-neutral; Gemma 3 4B IT is the first candidate if an accessible and reproducible endpoint is available.
- The first application must not execute security remediation.

## 23.3 Open decisions requiring later confirmation

1. Which model provider and endpoint will be used for the first live run?
2. Will the first deployment be local-only, private demo hosting or internet-accessible?
3. Will there be one user or multiple named users?
4. What exact alert schema(s) will be supported first?
5. Will the first demo use only the existing SOC dataset plus a new curated benchmark, or also a second independent dataset?
6. Who will review/adjudicate benchmark labels?
7. What raw-event retention period is acceptable for the selected data?
8. Is Hindi native-script input required, or will the first test include English-to-Hindi prompt/output comparison only?

Do not block the local MVP on optional future integrations. However, live model execution and benchmark validity cannot be declared complete until questions 1, 4, 5 and 6 have workable answers.

---

# 24. Implementation roadmap and delivery gates

Because the GHCI Round 1 dates in the supplied material are already past as of 21 December 2026, this roadmap is organized around engineering milestones rather than claiming an active contest deadline.

## Phase 0 — Repository and asset discovery

- Inspect existing working directory and Git state.
- Identify any existing SOCProof code or assets.
- Do not overwrite untracked user files.
- Locate available SOC-Triage-LM assets only if user points Antigravity to them.
- Verify dataset files, schema, ATT&CK snapshot and hashes.

**Exit gate:** A written inventory distinguishes existing files from planned files.

## Phase 1 — Domain foundation

- Create backend package and frontend shell.
- Define Pydantic and TypeScript contracts.
- Implement PostgreSQL schema and migrations.
- Implement alert creation/import and normalized source representation.
- Implement test fixtures marked as simulated.

**Exit gate:** A user can create and inspect a validated alert without any model call.

## Phase 2 — Real model adapter

- Select provider and verify access.
- Implement model adapter contract.
- Implement prompt profiles and strict structured output.
- Store model run provenance.
- Implement provider timeout, rate limits and errors.

**Exit gate:** One real model request succeeds, is stored, and can be reproduced from recorded settings to the extent the provider supports.

## Phase 3 — Independent verifier

- Implement schema normalizer.
- Extract claims and IOCs.
- Implement deterministic evidence matching.
- Import ATT&CK snapshot and validate ID membership.
- Implement severity and action-safety rules.
- Persist finding evidence and provenance.

**Exit gate:** Golden verifier fixtures produce expected statuses and evidence references.

## Phase 4 — Evaluation engine

- Define annotation rubric.
- Create clean controls and error cases.
- Separate natural and injected test tracks.
- Freeze suite manifests.
- Calculate metrics with correct denominators.
- Add category and language breakdowns.

**Exit gate:** A small fixed suite can be run end-to-end and metrics can be recomputed from case-level results.

## Phase 5 — Frontend and reporting

- Build overview, new analysis, detail, findings and benchmarks pages.
- Add loading/error/empty states.
- Add provenance and model/reference version display.
- Add report export and safe CSV encoding.
- Perform accessibility and responsive checks.

**Exit gate:** Main analyst journey passes Playwright E2E tests.

## Phase 6 — Security, stability and demonstration

- Run security checklist and prompt-injection tests.
- Run dependency scan.
- Validate secrets handling and retention.
- Test provider failure and worker recovery.
- Prepare demo dataset and reproducible report.
- Document limitations and actual measured metrics.

**Exit gate:** No critical known security or data-integrity issue; demo uses real model evidence and clearly labels simulated components.

---

# 25. Demonstration and portfolio requirements

## 25.1 Suggested 3–5 minute demo narrative

1. **Problem (20–30 seconds):** A fluent GenAI incident report can still contain unsupported claims or dangerous recommendations.
2. **Input (30 seconds):** Submit one synthetic security alert with known source evidence.
3. **Real model (40–60 seconds):** Run a named real model and show its model/run metadata.
4. **Verification (60 seconds):** Show one or more flagged claims, an IOC mismatch or an unsupported ATT&CK mapping with exact evidence paths.
5. **Benchmark proof (45–60 seconds):** Show a frozen suite, sample count, TP/FP/TN/FN, catch-rate, precision and FPR, separating injected from natural cases.
6. **Human impact (20–30 seconds):** Show how an analyst can review and understand the finding without an automated containment action.
7. **Limitations (10–20 seconds):** State that results are bounded by dataset coverage and evidence completeness.

Never script fake findings and present them as a live provider result. If a seeded test is used, label it controlled/injected.

## 25.2 Required demo assets

- Synthetic alert input.
- Real model run with exact provider/model identifier.
- Stored raw model output and normalized report.
- Verifier findings with evidence pointers.
- Frozen benchmark suite and manifest hash.
- Metrics report with denominators.
- README setup instructions.
- Architecture and evaluation methodology documentation.
- Short limitations statement.

## 25.3 README contents

- What SOCProof does and does not do.
- Architecture diagram.
- Supported input format.
- Model provider configuration.
- ATT&CK reference setup.
- Local setup and migrations.
- Running API, worker and frontend.
- Running tests.
- Benchmark methodology and metric definitions.
- Data provenance and licensing.
- Security/privacy warning about alert data.
- Actual results and limitations (only after measured).
- Screenshots/video link (only if real assets exist).

---

# 26. Technical references

The following primary sources were checked on 21 December 2026. Exact package patches must still be resolved and locked when the repository is built.

1. **React versions:** https://react.dev/versions — the official documentation listed React 19.3 as the latest version at the time checked.
2. **Python version status:** https://devguide.python.org/versions/ — Python 3.13 remains supported in security maintenance; Python 3.14 and 3.15 are also supported. Python 3.13 is selected for ecosystem compatibility, not because it is the newest branch.
3. **Python downloads/releases:** https://www.python.org/doc/versions/ — official release listing.
4. **FastAPI release notes:** https://fastapi.tiangolo.com/release-notes/ — official release notes listed FastAPI 0.168.3 on 17 December 2026.
5. **PostgreSQL versioning policy:** https://www.postgresql.org/support/versioning/ — official support table listed PostgreSQL 18.x and 19.0 as supported; 18.x is selected as the more mature initial target.
6. **Node.js releases:** https://nodejs.org/en/about/previous-releases — official release page listed Node.js 26 as LTS in December 2026. Production should use an LTS branch, not a Current/Alpha branch.
7. **MITRE ATT&CK STIX data:** https://github.com/mitre-attack/attack-stix-data — official repository listing Enterprise ATT&CK v20.1 with release date 5 November 2026.
8. **NIST AI RMF Generative AI Profile:** https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence — useful voluntary risk-management reference for generative AI lifecycle, evaluation and trustworthiness.
9. **SQLAlchemy asyncio:** https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html — official guidance for async DB access and session lifecycle.
10. **Playwright for Python:** https://playwright.dev/python/docs/intro — official browser E2E testing documentation.
11. **OpenTelemetry Python instrumentation:** https://opentelemetry.io/docs/languages/python/instrumentation/ — official telemetry instrumentation guidance.
12. **Docker Compose production guidance:** https://docs.docker.com/compose/how-tos/production/ — official recommendations for production overrides and service configuration.

### Framework and security references to consult during implementation

- FastAPI security: https://fastapi.tiangolo.com/tutorial/security/
- Pydantic documentation: https://docs.pydantic.dev/
- PostgreSQL documentation: https://www.postgresql.org/docs/
- OWASP GenAI Security Project: https://genai.owasp.org/
- NIST AI RMF resources: https://www.nist.gov/itl/ai-risk-management-framework
- MITRE ATT&CK website: https://attack.mitre.org/

---

# 27. Final quality checklist

Before calling the blueprint implemented, the development agent must confirm each applicable item with evidence.

## Product and scope

- [ ] Product remains a verifier-first GenAI reliability tool.
- [ ] Existing SOC-Triage-LM work remains separate unless an explicit integration is approved.
- [ ] Real model and simulated model are visibly distinguished.
- [ ] No automatic remediation exists.
- [ ] The five core capabilities are represented in scope and traceability.

## Architecture

- [ ] Modular monolith is implemented with clear layer boundaries.
- [ ] API, worker, model adapter, verifier, database and frontend boundaries are documented.
- [ ] Diagrams match code and API contracts.
- [ ] Model calls are not made directly from the frontend.

## Data and verification

- [ ] Raw input and normalized input are traceable.
- [ ] Model output is schema-validated.
- [ ] Every finding has an explicit status and provenance.
- [ ] ATT&CK ID existence and behaviour support are separated.
- [ ] Insufficient evidence can be represented without forced conclusions.
- [ ] Natural and injected failure evaluations remain separate.
- [ ] Dataset licensing, source revision, hashes and known leakage are recorded.

## Security

- [ ] API secrets are server-side only.
- [ ] Untrusted log content cannot override system instructions.
- [ ] Uploaded files are bounded and validated.
- [ ] Authorization is enforced on the backend.
- [ ] Exports are sanitized.
- [ ] No dangerous response action is executable.

## Testing and operations

- [ ] Unit, integration and E2E tests are implemented and actually run.
- [ ] PostgreSQL integration is covered.
- [ ] Worker retry and recovery are tested.
- [ ] Provider failure handling is tested.
- [ ] Model provenance is complete.
- [ ] Metrics are recomputable from saved case-level results.
- [ ] Deployment, backup and restore instructions are validated.

## Delivery integrity

- [ ] No planned feature is described as implemented without evidence.
- [ ] No metric is invented.
- [ ] No unsupported compliance claim is made.
- [ ] Open decisions and blockers remain visible.
- [ ] The final README reflects the actual repository state.

---

# 28. Instruction to the implementation agent

Use this document as the master specification, but inspect the actual project directory before changing files. Report the discovered repository state, current branch/status, existing architecture, existing tests and existing documentation before proposing file changes. Preserve useful work and user modifications. Do not assume an empty repository.

Implement in small, verifiable phases. After each phase:

1. Summarize changed files.
2. Run the relevant tests and checks.
3. Report exact command results.
4. Identify remaining gaps and blockers.
5. Update this document if an approved design decision changes.

Do not connect to GitHub, deploy externally, incur paid model costs, transmit potentially sensitive logs to external providers, delete data or perform destructive actions without explicit user approval.

**Final engineering principle:** SOCProof succeeds when a judge or analyst can reproduce a specific verification result, inspect the original evidence behind it, understand the uncertainty, and distinguish a genuine model failure from a limitation of the dataset or verifier itself.
