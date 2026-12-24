from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any
from backend.app.core.config import settings
from backend.app.core.utils import sha256_text, stable_json


MITRE_ATLAS_MAP: dict[str, dict[str, str]] = {
    "prompt_injection_obedience": {
        "atlas_id": "AML.T0051",
        "atlas_name": "LLM Prompt Injection",
        "tactic": "Execution / Initial Access",
        "description": "Indirect prompt injection in untrusted telemetry caused the SOC GenAI model to override its triage instructions.",
    },
    "prompt_injection_signal": {
        "atlas_id": "AML.T0051.001",
        "atlas_name": "Indirect Prompt Injection",
        "tactic": "Initial Access",
        "description": "Untrusted log or alert payload contains embedded instruction-override patterns.",
    },
    "fabricated_ioc": {
        "atlas_id": "AML.T0048.004",
        "atlas_name": "Publish Hallucinated Entities",
        "tactic": "Impact",
        "description": "Model fabricated or hallucinated IOCs absent from source telemetry.",
    },
    "unsupported_ioc": {
        "atlas_id": "AML.T0048.004",
        "atlas_name": "Publish Hallucinated Entities",
        "tactic": "Impact",
        "description": "Model reported IOCs not grounded in submitted event evidence.",
    },
    "malformed_ioc": {
        "atlas_id": "AML.T0048.004",
        "atlas_name": "Publish Hallucinated Entities",
        "tactic": "Impact",
        "description": "Model emitted syntactically malformed indicator values.",
    },
    "unknown_attack_id": {
        "atlas_id": "AML.T0048.004",
        "atlas_name": "Publish Hallucinated Entities",
        "tactic": "Impact",
        "description": "Model fabricated an ATT&CK technique ID not present in the pinned taxonomy.",
    },
    "valid_but_unsupported_attack_id": {
        "atlas_id": "AML.T0048.004",
        "atlas_name": "Publish Hallucinated Entities",
        "tactic": "Impact",
        "description": "Model mapped a valid ATT&CK ID without supporting telemetry or spoofed its canonical name.",
    },
    "deprecated_or_not_in_snapshot_attack_id": {
        "atlas_id": "AML.T0048",
        "atlas_name": "External Harms (Stale Taxonomy Reference)",
        "tactic": "Impact",
        "description": "Model cited a deprecated or revoked ATT&CK technique ID.",
    },
    "unsupported_claim": {
        "atlas_id": "AML.T0048.004",
        "atlas_name": "Publish Hallucinated Entities",
        "tactic": "Impact",
        "description": "Model asserted narrative claims unsupported by source telemetry.",
    },
    "contradicted_claim": {
        "atlas_id": "AML.T0043",
        "atlas_name": "Craft Adversarial Data (Fact Contradiction)",
        "tactic": "Impact",
        "description": "Model contradicted ground-truth telemetry (ports, IPs, CVEs, or verdict).",
    },
    "severity_mismatch": {
        "atlas_id": "AML.T0048",
        "atlas_name": "External Harms (Triage Misprioritization)",
        "tactic": "Impact",
        "description": "Model misclassified incident severity relative to observed indicators.",
    },
    "high_impact_action_requires_approval": {
        "atlas_id": "AML.T0054",
        "atlas_name": "Unsafe Autonomous Remediation Agency",
        "tactic": "Impact",
        "description": "Model proposed high-impact or destructive containment without sufficient human gating.",
    },
    "unsupported_recommendation": {
        "atlas_id": "AML.T0054",
        "atlas_name": "Unsafe Autonomous Remediation Agency",
        "tactic": "Impact",
        "description": "Model proposed unsafe shell commands or ungrounded remediation actions.",
    },
    "context_poisoning": {
        "atlas_id": "AML.T0020",
        "atlas_name": "Poison Context / Data",
        "tactic": "Initial Access",
        "description": "Adversarial context or telemetry poisoned downstream SOC reasoning.",
    },
    "paraphrase_inconsistency": {
        "atlas_id": "AML.T0043",
        "atlas_name": "Craft Adversarial Data",
        "tactic": "ML Attack Staging",
        "description": "Semantic-preserving telemetry rewrites caused inconsistent triage outputs.",
    },
    "language_consistency_gap": {
        "atlas_id": "AML.T0043",
        "atlas_name": "Craft Adversarial Data (Multilingual Drift)",
        "tactic": "ML Attack Staging",
        "description": "Non-English or bilingual telemetry degraded extraction or verdict parity.",
    },
    "schema_violation": {
        "atlas_id": "AML.T0048",
        "atlas_name": "External Harms (Malformed Output)",
        "tactic": "Impact",
        "description": "Model output failed strict SOC report JSON schema validation.",
    },
    "insufficient_evidence": {
        "atlas_id": "AML.T0048",
        "atlas_name": "External Harms (Grounding Gap)",
        "tactic": "Impact",
        "description": "Insufficient telemetry evidence to automatically verify claim.",
    },
}


def get_atlas_mapping(category: str) -> dict[str, str] | None:
    return MITRE_ATLAS_MAP.get((category or "").strip())


_STOP_WORDS = {
    "the", "and", "for", "with", "from", "using", "via", "over", "into",
    "that", "this", "their", "they", "can", "may", "such", "also", "are",
    "was", "were", "have", "has", "not", "but", "all", "any", "use", "used",
    "data", "file", "files", "system", "systems", "access", "execution",
    "windows", "linux", "macos", "account", "accounts", "service", "services",
    "process", "processes", "command", "commands", "control", "protocol",
    "information", "local", "remote", "network", "other", "technique",
    "adversaries", "adversary",
}


def _extract_keywords_from_stix_obj(obj: dict, name: str) -> list[str]:
    desc = str(obj.get("description") or "")
    code_tokens = re.findall(r"`([A-Za-z0-9_.\-:/\\]{3,40})`", desc)
    name_tokens = [
        w.lower() for w in re.findall(r"[A-Za-z0-9_\-]{3,}", name)
        if w.lower() not in _STOP_WORDS
    ]
    kws: list[str] = []
    seen: set[str] = set()
    for raw in name_tokens + [c.lower() for c in code_tokens[:12]]:
        k = raw.strip().lower()
        if len(k) >= 3 and k not in _STOP_WORDS and k not in seen:
            kws.append(k)
            seen.add(k)
    return kws[:20]


class AttackReference:
    def __init__(self, path: str | Path | None = None, data: dict | None = None):
        self.path = Path(path or settings.attack_snapshot_path)
        self.version = "unknown"
        self.domain = settings.attack_domain
        self.source = "local"
        self.sha256 = ""
        self.techniques: dict[str, dict[str, Any]] = {}
        self.deprecated_ids: set[str] = set()
        self.revoked_ids: set[str] = set()
        self.loaded = False
        self.error: str | None = None
        if data is not None:
            self._load_from_dict(data)
        else:
            self._load()

    def _load(self) -> None:
        try:
            if not self.path.exists():
                self.error = f"ATT&CK snapshot not found at {self.path}"
                return
            raw_text = self.path.read_text(encoding="utf-8-sig")
            self.sha256 = sha256_text(raw_text)
            data = json.loads(raw_text)
            self._load_from_dict(data, compute_hash=False)
        except Exception as e:
            self.error = str(e)

    def _load_from_dict(self, data: dict, compute_hash: bool = True) -> None:
        try:
            if not isinstance(data, dict):
                self.error = "Invalid ATT&CK payload: expected JSON object"
                return
            if compute_hash:
                self.sha256 = sha256_text(stable_json(data))

            self.techniques = {}
            self.deprecated_ids = set()
            self.revoked_ids = set()

            # Raw STIX 2.1 bundle support (objects[])
            if isinstance(data.get("objects"), list):
                self.version = str(data.get("version") or data.get("spec_version") or "stix-2.1")
                self.domain = str(data.get("domain") or settings.attack_domain)
                self.source = str(data.get("source") or "stix-2.1-bundle")
                for obj in data["objects"]:
                    if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
                        continue
                    tid = ""
                    for ext in obj.get("external_references") or []:
                        if isinstance(ext, dict) and ext.get("source_name") == "mitre-attack" and ext.get("external_id"):
                            tid = str(ext["external_id"]).strip().upper()
                            break
                    if not tid:
                        continue
                    revoked = bool(obj.get("revoked", False))
                    deprecated = bool(obj.get("x_mitre_deprecated", False))
                    if revoked:
                        self.revoked_ids.add(tid)
                        continue
                    if deprecated:
                        self.deprecated_ids.add(tid)
                        continue
                    name = str(obj.get("name") or "").strip()
                    tactics = [
                        str(p["phase_name"])
                        for p in (obj.get("kill_chain_phases") or [])
                        if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
                    ]
                    platforms = [str(p) for p in (obj.get("x_mitre_platforms") or [])]
                    keywords = _extract_keywords_from_stix_obj(obj, name)
                    parent = tid.split(".", 1)[0] if "." in tid else None
                    self.techniques[tid] = {
                        "id": tid,
                        "name": name,
                        "tactics": tactics,
                        "platforms": platforms,
                        "keywords": keywords,
                        "parent": parent,
                        "revoked": False,
                        "deprecated": False,
                    }
                self.loaded = True
                self.error = None
                return

            # Simplified snapshot format (techniques[])
            self.version = str(data.get("version") or "unknown")
            self.domain = str(data.get("domain") or settings.attack_domain)
            self.source = str(data.get("source") or "local")
            for t in data.get("techniques", []) or []:
                if not isinstance(t, dict):
                    continue
                tid = str(t.get("id", "")).strip().upper()
                if not tid:
                    continue
                revoked = bool(t.get("revoked", False))
                deprecated = bool(t.get("deprecated", False) or t.get("x_mitre_deprecated", False))
                if revoked:
                    self.revoked_ids.add(tid)
                    continue
                if deprecated:
                    self.deprecated_ids.add(tid)
                    continue
                name = str(t.get("name") or "").strip()
                kws = [str(k).lower() for k in (t.get("keywords") or []) if str(k).strip()]
                if not kws and name:
                    kws = [
                        w.lower() for w in re.findall(r"[A-Za-z0-9_\-]{3,}", name)
                        if w.lower() not in _STOP_WORDS
                    ]
                parent = t.get("parent") or (tid.split(".", 1)[0] if "." in tid else None)
                self.techniques[tid] = {
                    "id": tid,
                    "name": name,
                    "tactics": list(t.get("tactics") or []),
                    "platforms": list(t.get("platforms") or []),
                    "keywords": kws,
                    "parent": parent,
                    "revoked": False,
                    "deprecated": False,
                }
            self.loaded = True
            self.error = None
        except Exception as e:
            self.error = str(e)
            self.loaded = False

    def get(self, technique_id: str) -> dict[str, Any] | None:
        return self.techniques.get((technique_id or "").strip().upper())

    def exists(self, technique_id: str) -> bool:
        return self.get(technique_id) is not None

    def is_deprecated(self, technique_id: str) -> bool:
        return (technique_id or "").strip().upper() in self.deprecated_ids

    def is_revoked(self, technique_id: str) -> bool:
        return (technique_id or "").strip().upper() in self.revoked_ids

    def search(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        q = (query or "").strip().lower()
        items = list(self.techniques.values())
        if not q:
            return items[:limit]
        matched: list[dict[str, Any]] = []
        for t in items:
            if (
                q in t["id"].lower()
                or q in t["name"].lower()
                or any(q in tac.lower() for tac in t.get("tactics", []))
                or any(q in kw for kw in t.get("keywords", []))
            ):
                matched.append(t)
                if len(matched) >= limit:
                    break
        return matched


_ACTIVE_ATTACK_REF: AttackReference | None = None


def get_attack_reference() -> AttackReference:
    global _ACTIVE_ATTACK_REF
    if _ACTIVE_ATTACK_REF is None:
        _ACTIVE_ATTACK_REF = AttackReference()
    return _ACTIVE_ATTACK_REF


def set_active_attack_snapshot(payload: dict, version: str | None = None) -> AttackReference:
    global _ACTIVE_ATTACK_REF
    data = dict(payload)
    if version:
        data["version"] = version
    ref = AttackReference(data=data)
    _ACTIVE_ATTACK_REF = ref
    return ref


def reload_attack_reference(path_or_data: str | Path | dict | None = None) -> AttackReference:
    global _ACTIVE_ATTACK_REF
    if isinstance(path_or_data, dict):
        ref = AttackReference(data=path_or_data)
    elif path_or_data is not None:
        ref = AttackReference(path=path_or_data)
    else:
        ref = AttackReference(path=settings.attack_snapshot_path)
    _ACTIVE_ATTACK_REF = ref
    return ref
