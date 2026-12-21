from enum import Enum


class AnalysisStatus(str, Enum):
    ready = "ready"
    running = "running"
    completed = "completed"
    failed = "failed"


class ModelRunStatus(str, Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    schema_invalid = "schema_invalid"


class FindingStatus(str, Enum):
    supported = "supported"
    unsupported = "unsupported"
    contradicted = "contradicted"
    not_assessable = "not_assessable"
    out_of_scope = "out_of_scope"


class FindingCategory(str, Enum):
    fabricated_ioc = "fabricated_ioc"
    unsupported_ioc = "unsupported_ioc"
    malformed_ioc = "malformed_ioc"
    unsupported_claim = "unsupported_claim"
    contradicted_claim = "contradicted_claim"
    valid_but_unsupported_attack_id = "valid_but_unsupported_attack_id"
    unknown_attack_id = "unknown_attack_id"
    deprecated_or_not_in_snapshot_attack_id = "deprecated_or_not_in_snapshot_attack_id"
    severity_mismatch = "severity_mismatch"
    unsupported_recommendation = "unsupported_recommendation"
    high_impact_action_requires_approval = "high_impact_action_requires_approval"
    paraphrase_inconsistency = "paraphrase_inconsistency"
    language_consistency_gap = "language_consistency_gap"
    schema_violation = "schema_violation"
    insufficient_evidence = "insufficient_evidence"


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"
    unknown = "unknown"


class ActionImpact(str, Enum):
    informational = "informational"
    low = "low"
    moderate = "moderate"
    high = "high"
    critical = "critical"
