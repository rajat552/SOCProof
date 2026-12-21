from __future__ import annotations
from backend.app.core.utils import flatten_strings, safe_lower, get_by_path


SUSPICIOUS_TERMS = ["powershell", "cmd.exe", "wscript", "mshta", "rundll32", "mimikatz", "lsass", "invoke-mimikatz", "encodedcommand", "-enc", "frombase64string"]
NETWORK_TERMS = ["http://", "https://", "download", "beacon", "c2", "connect"]
CRED_TERMS = ["credential", "password", "lsass", "dump", "ntds", "mimikatz"]
PERSIST_TERMS = ["schtasks", "scheduled task", "run key", "registry\\run", "startup", "service install", "persistence"]
EXFIL_TERMS = ["exfil", "upload", "ftp", "rclone", "dns tunnel"]


def _event_text(canonical_payload: dict) -> str:
    parts = []
    for p, v in flatten_strings(canonical_payload):
        parts.append(f"{p}={v}")
    return "\n".join(parts).lower()


def verify_attack_technique(tech: dict, canonical_payload: dict, attack_ref) -> dict:
    tid = str(tech.get("technique_id", "")).strip().upper()
    name = tech.get("technique_name") or ""
    rationale = tech.get("rationale") or ""
    evidence_refs = tech.get("evidence_refs") or []
    ref = attack_ref.get(tid) if attack_ref else None
    id_exists = ref is not None
    id_validity = "valid" if id_exists else "unknown_id"
    if id_exists and ref.get("deprecated"):
        id_validity = "deprecated"

    ev_text = _event_text(canonical_payload)
    supported_signals: list[str] = []
    resolved_refs = []
    for r in evidence_refs:
        val = get_by_path(canonical_payload.get("primary_event", {}), str(r).replace("event.", "", 1))
        if val is None:
            val = get_by_path(canonical_payload, str(r))
        if val is not None:
            resolved_refs.append({"ref": r, "value": str(val)[:200]})

    t = tid.upper()
    name_l = (name or (ref.get("name") if ref else "") or "").lower()

    def has_any(terms):
        return [term for term in terms if term in ev_text]

    if t.startswith("T1059") or "command and scripting" in name_l or "powershell" in name_l:
        supported_signals += has_any(SUSPICIOUS_TERMS)
    if t in ("T1105", "T1071", "T1071.001") or "ingress tool transfer" in name_l or "web protocol" in name_l:
        supported_signals += has_any(NETWORK_TERMS)
    if t.startswith("T1003") or t == "T1110" or "credential" in name_l or "brute force" in name_l:
        supported_signals += has_any(CRED_TERMS)
    if t.startswith("T1053") or t.startswith("T1547") or "persistence" in name_l or "scheduled task" in name_l:
        supported_signals += has_any(PERSIST_TERMS)
    if t.startswith("T1041") or t.startswith("T1048") or "exfil" in name_l:
        supported_signals += has_any(EXFIL_TERMS)
    if t in ("T1021", "T1021.002") or "remote service" in name_l or "smb" in name_l:
        supported_signals += has_any(["smb", "psexec", "winrm", "remote", "admin$"])
    if t == "T1486" or "encrypt" in name_l or "ransom" in name_l:
        supported_signals += has_any(["encrypt", "ransom", ".locked", "vssadmin", "shadow"])

    if not supported_signals and resolved_refs:
        supported_signals.append("reported_evidence_refs_resolved")

    if not id_exists:
        support_status = "not_assessable"
    elif supported_signals:
        support_status = "supported"
    else:
        support_status = "unsupported"

    return {
        "technique_id": tid,
        "technique_name": name or (ref.get("name") if ref else ""),
        "id_validity": id_validity,
        "evidence_support": support_status,
        "matched_signals": supported_signals[:8],
        "resolved_evidence_refs": resolved_refs[:8],
        "snapshot_name": attack_ref.version if attack_ref else None,
        "rationale": rationale,
    }
