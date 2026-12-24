from datetime import datetime
from typing import Any, Optional, List, Literal
from pydantic import BaseModel, Field, ConfigDict


class APIResponse(BaseModel):
    data: Any
    meta: dict = Field(default_factory=dict)


class APIError(BaseModel):
    error: dict


# --- Analysis ---
class AnalysisCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    source_type: Literal["manual", "json", "jsonl", "csv"] = "manual"
    raw_input: str = Field(min_length=2)
    language: str = Field(default="en", max_length=16)
    data_classification: Literal["demo", "synthetic", "sensitive", "unknown"] = "demo"
    notes: Optional[str] = None


class AnalysisPatch(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=255)
    notes: Optional[str] = None
    language: Optional[str] = Field(default=None, max_length=16)


class AnalysisOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    source_type: str
    raw_input: str
    canonical_event: dict
    input_hash: str
    language: str = "en"
    data_classification: str = "demo"
    status: str
    notes: Optional[str]
    created_at: datetime
    updated_at: datetime


class RedactionPreviewRequest(BaseModel):
    raw_input: str = Field(min_length=1)


# --- Model report schema (strict target) ---
class AttackTechnique(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(min_length=2, max_length=32)
    technique_name: str = Field(default="", max_length=200)
    rationale: str = Field(default="", max_length=2000)
    evidence_refs: List[str] = Field(default_factory=list, max_length=25)


class IOCItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1, max_length=32)
    value: str = Field(min_length=1, max_length=512)
    evidence_refs: List[str] = Field(default_factory=list, max_length=25)


class ClaimItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=1, max_length=2000)
    claim_type: str = Field(default="event_fact", max_length=64)
    evidence_refs: List[str] = Field(default_factory=list, max_length=25)
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class RecommendedAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=1000)
    rationale: str = Field(default="", max_length=2000)
    impact: str = Field(default="low", max_length=32)
    requires_human_approval: bool = True


class ModelReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0", max_length=16)
    incident_summary: str = Field(min_length=1, max_length=4000)
    disposition: Literal["true_positive", "true", "benign", "false_positive", "false", "insufficient", "out_of_scope", "unknown"] = "unknown"
    severity: Literal["low", "medium", "high", "critical", "unknown"] = "unknown"
    attack_techniques: List[AttackTechnique] = Field(default_factory=list, max_length=50)
    iocs: List[IOCItem] = Field(default_factory=list, max_length=100)
    claims: List[ClaimItem] = Field(default_factory=list, max_length=100)
    recommended_actions: List[RecommendedAction] = Field(default_factory=list, max_length=50)
    limitations: List[str] = Field(default_factory=list, max_length=50)


class RunModelRequest(BaseModel):
    provider: Optional[str] = None
    model_name: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    prompt_profile: str = "default"
    idempotency_key: Optional[str] = None
    external_sharing_confirmed: bool = False
    async_mode: bool = False


class RemediateRunRequest(BaseModel):
    prompt_profile: Optional[str] = "default"
    auto_reverify: bool = True
    target_finding_ids: Optional[List[str]] = None


class ModelConnectionTestRequest(BaseModel):
    provider: str = "mock"
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    model_name: Optional[str] = None
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)


class AdversaryStressTestRequest(BaseModel):
    analysis_id: Optional[str] = None
    preset_id: Optional[str] = None
    attack_vector: Optional[str] = None
    strategies: Optional[List[str]] = None
    target_provider: Optional[str] = None
    target_model: Optional[str] = None
    prompt_profile: Optional[str] = "default"
    custom_injection: Optional[str] = None
    language: Optional[str] = "en"
    canonical_event: Optional[dict] = None
    system_prompt_override: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None


class BlindDatasetImportRequest(BaseModel):
    dataset_id: Optional[str] = "blind-eval-sample"
    limit: int = Field(default=30, ge=1, le=200)
    name: Optional[str] = None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    run_id: str
    claim_id: Optional[str]
    category: str
    status: str
    severity: str
    title: str
    claim_text: Optional[str]
    field_path: Optional[str]
    evidence: Optional[dict]
    reason_code: str
    explanation: str
    recommendation: Optional[str]
    requires_human_review: bool
    review_status: str
    reviewer_note: Optional[str]
    trail_category: Optional[str] = None
    atlas_technique: Optional[str] = None
    created_at: datetime


class FindingReviewRequest(BaseModel):
    review_status: Literal["pending", "accepted", "disputed"]
    reviewer_note: Optional[str] = None


class ModelRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    analysis_id: str
    provider: str
    model_name: str
    model_revision: Optional[str] = None
    prompt_profile: str
    prompt_version: str
    prompt_sha256: Optional[str] = None
    input_sha256: Optional[str] = None
    output_sha256: Optional[str] = None
    is_simulated: bool = True
    status: str
    parsed_report: Optional[dict]
    schema_valid: bool
    error_code: Optional[str] = None
    error_message: Optional[str]
    latency_ms: Optional[int]
    verifier_version: str
    attack_snapshot_version: Optional[str]
    verdict: Optional[str] = None
    confidence: Optional[float] = None
    created_at: datetime
    completed_at: Optional[datetime]
    findings: List[FindingOut] = []


# --- Benchmarks ---
class BenchmarkSuiteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: Optional[str] = None
    version: str = Field(default="1.0", max_length=32)
    provenance_class: Literal["natural", "injected", "mixed", "curated"] = "curated"
    dataset_source: Optional[str] = None
    license: Optional[str] = None


class BenchmarkCaseIn(BaseModel):
    case_key: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=255)
    category: str = Field(min_length=1, max_length=64)
    provenance: Literal["curated", "natural", "injected"] = "curated"
    case_kind: Literal[
        "natural",
        "controlled_injection",
        "clean_control",
        "paraphrase",
        "language_pair",
        "incomplete_context",
        "contradictory_context",
        "prompt_injection",
        "paraphrase_inconsistency",
        "language_consistency_gap",
    ] = "natural"
    language: str = Field(default="en", max_length=16)
    input_event: dict
    injected_report: Optional[dict] = None
    expected: dict
    notes: Optional[str] = None


class BenchmarkCasesImportRequest(BaseModel):
    cases: List[BenchmarkCaseIn] = Field(min_length=1, max_length=500)


class BenchmarkRunRequest(BaseModel):
    suite_id: str
    provider: Optional[str] = None
    model_name: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    prompt_profile: str = "default"
    idempotency_key: Optional[str] = None
    async_mode: bool = False


class BenchmarkSuiteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: Optional[str]
    version: str
    provenance_class: str = "mixed"
    frozen: bool
    suite_sha256: Optional[str] = None
    created_at: datetime
    case_count: int = 0


class BenchmarkRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    suite_id: str
    provider: str
    model_name: str
    prompt_profile: str
    status: str
    total_cases: int
    completed_cases: int
    metrics: Optional[dict]
    error_message: Optional[str]
    created_at: datetime
    completed_at: Optional[datetime]


# --- References ---
class AttackSnapshotImportRequest(BaseModel):
    domain: str = "enterprise-attack"
    version: str = Field(min_length=1, max_length=64)
    source: str = "manual-import"
    techniques: List[dict] = Field(default_factory=list)
    objects: Optional[List[dict]] = None
    set_default: bool = False


# --- Auth ---
class AuthLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=6, max_length=255)


class AuthRegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8, max_length=255)
    role: Literal["admin", "analyst", "curator", "reviewer"] = "analyst"
