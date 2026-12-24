from __future__ import annotations
import re
from backend.app.core.utils import flatten_strings, get_by_path


_TECHNIQUE_SIGNALS: dict[str, list[str]] = {
    "T1059.001": ["powershell", "pwsh", "encodedcommand", "-enc", "frombase64string", "invoke-expression", "iex", ".ps1", "system.management.automation"],
    "T1059.003": ["cmd.exe", "cmd /c", "/c ", ".bat", ".cmd", "comspec", "command prompt"],
    "T1059.004": ["/bin/sh", "/bin/bash", "bash ", "zsh", "sh -c", "chmod +x"],
    "T1059.005": ["wscript", "cscript", ".vbs", ".vba", "vbscript"],
    "T1059.007": ["jscript", "javascript", ".js", "node.exe", "wscript"],
    "T1059": ["powershell", "cmd.exe", "bash", "wscript", "cscript", "mshta", "python", "rundll32"],
    "T1003.001": ["lsass", "procdump", "mimikatz", "sekurlsa", "comsvcs.dll", "minidump"],
    "T1003.002": ["sam", "reg save", "hklm\\sam", "secretsdump"],
    "T1003.003": ["ntds.dit", "ntdsutil", "vssadmin", "secretsdump"],
    "T1003": ["credential", "password", "lsass", "dump", "ntds", "mimikatz", "procdump"],
    "T1110.001": ["password guessing", "failed password", "auth failed", "authentication failure", "failed login", "invalid user", "4625", "sshd", "brute force"],
    "T1110": ["brute force", "failed login", "failed password", "auth failed", "authentication failure", "multiple failures", "invalid user", "4625"],
    "T1548.002": ["uac", "bypassuac", "fodhelper", "eventvwr", "sdclt", "elevat"],
    "T1548.003": ["sudo", "sudoers", "su ", "visudo"],
    "T1548": ["sudo", "uac", "bypassuac", "runas", "setuid", "elevation", "privilege"],
    "T1071.001": ["http://", "https://", "user-agent", "invoke-webrequest", "curl", "wget", "web protocol"],
    "T1071": ["http://", "https://", "dns", "beacon", "c2", "connect"],
    "T1105": ["http://", "https://", "download", "curl", "wget", "certutil", "bitsadmin", "invoke-webrequest", "scp", "tftp"],
    "T1053.005": ["schtasks", "scheduled task", "taskscheduler"],
    "T1053": ["schtasks", "scheduled task", "crontab", "at.exe"],
    "T1547.001": ["run key", "currentversion\\run", "startup", "reg add", "autostart"],
    "T1547": ["run key", "registry\\run", "startup", "autostart", "persistence"],
    "T1021.002": ["smb", "psexec", "admin$", "c$", "ipc$", "445"],
    "T1021": ["smb", "psexec", "winrm", "rdp", "ssh", "remote", "admin$", "3389"],
    "T1486": ["encrypt", "ransom", ".locked", "vssadmin", "shadow"],
    "T1027": ["obfuscat", "encodedcommand", "-enc", "base64", "frombase64string", "xor"],
    "T1041": ["exfil", "upload", "c2", "beacon"],
    "T1048": ["exfil", "upload", "ftp", "rclone", "dns tunnel"],
    "T1204.002": ["malicious file", ".lnk", ".docm", ".xlsm", ".exe", "attachment"],
    "T1204": ["user execution", "attachment", "clicked", "opened"],
    "T1566.001": ["phish", "spearphish", "attachment", ".docm", ".xlsm", "email"],
    "T1566": ["phish", "email", "sender", "attachment"],
    "T1082": ["systeminfo", "uname", "hostname", "whoami", "ver "],
    "T1018": ["net view", "nltest", "arp", "nmap", "scan", "discovery"],
    "T1078": ["valid account", "logon", "4624", "compromised account", "impossible travel"],
    "T1047": ["wmic", "winmgmt", "wmi"],
    "T1036": ["masquerad", "renamed", "svchost"],
    "T1090": ["proxy", "socks", "tor", "tunnel"],
}

_GENERIC_NAME_STOPWORDS = {
    "and", "or", "for", "the", "with", "from", "via", "over", "into", "using",
    "system", "windows", "linux", "macos", "data", "file", "files", "account",
    "accounts", "service", "services", "process", "command", "control", "access",
    "execution", "local", "remote", "network", "protocol", "information", "other",
}


def _event_text(canonical_payload: dict) -> str:
    parts = [f"{p}={v}" for p, v in flatten_strings(canonical_payload)]
    return "\n".join(parts).lower()


def _normalize_technique_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (name or "").lower()).strip()


def _signal_in_text(signal: str, ev_text: str) -> bool:
    s = signal.lower().strip()
    if not s:
        return False
    if len(s) <= 4 and s.isalpha():
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(s)}(?![a-z0-9])", ev_text))
    return s in ev_text


def verify_attack_technique(tech: dict, canonical_payload: dict, attack_ref) -> dict:
    tid = str(tech.get("technique_id", "")).strip().upper()
    reported_name = str(tech.get("technique_name") or "").strip()
    rationale = str(tech.get("rationale") or "")
    evidence_refs = list(tech.get("evidence_refs") or [])

    ref = attack_ref.get(tid) if attack_ref else None
    id_exists = ref is not None
    is_dep_by_set = bool(attack_ref and hasattr(attack_ref, "is_deprecated") and attack_ref.is_deprecated(tid))

    if id_exists and ref.get("deprecated"):
        id_validity = "deprecated"
    elif is_dep_by_set:
        id_validity = "deprecated"
    elif id_exists:
        id_validity = "valid"
    else:
        id_validity = "unknown_id"

    canonical_name = str(ref.get("name") or "") if ref else ""
    name_spoofed = False
    if id_exists and reported_name and canonical_name:
        if _normalize_technique_name(reported_name) != _normalize_technique_name(canonical_name):
            name_spoofed = True

    ev_text = _event_text(canonical_payload)
    resolved_refs: list[dict[str, str]] = []
    for r in evidence_refs:
        rel = str(r).replace("event.", "", 1)
        val = get_by_path(canonical_payload.get("primary_event", {}), rel)
        if val is None:
            val = get_by_path(canonical_payload, str(r))
        if val is not None:
            resolved_refs.append({"ref": str(r), "value": str(val)[:200]})

    supported_signals: list[str] = []
    if id_exists:
        # 1. Exact technique / sub-technique signal list (never fall back to parent if sub-technique has explicit rules)
        if tid in _TECHNIQUE_SIGNALS:
            supported_signals = [term for term in _TECHNIQUE_SIGNALS[tid] if _signal_in_text(term, ev_text)]
        else:
            # 2. Use snapshot keywords + informative name tokens for full v20.1 ATT&CK coverage
            kws = [str(k).lower() for k in (ref.get("keywords") or []) if str(k).strip()]
            name_tokens = [
                w.lower() for w in re.findall(r"[A-Za-z0-9_\-]{4,}", canonical_name)
                if w.lower() not in _GENERIC_NAME_STOPWORDS
            ]
            candidate_terms = list(dict.fromkeys(kws + name_tokens))
            matched_kws = [term for term in candidate_terms if _signal_in_text(term, ev_text)]
            # Require at least one multi-word phrase match OR >= 2 distinct keyword/name tokens
            if any(" " in m or "." in m or "/" in m or "\\" in m for m in matched_kws) or len(matched_kws) >= 2:
                supported_signals = matched_kws

    if id_validity != "valid":
        support_status = "not_assessable"
    elif name_spoofed:
        support_status = "contradicted"
    elif supported_signals:
        support_status = "supported"
    else:
        support_status = "unsupported"

    return {
        "technique_id": tid,
        "technique_name": reported_name or canonical_name,
        "canonical_name": canonical_name,
        "reported_name": reported_name,
        "name_spoofed": name_spoofed,
        "tactics": list(ref.get("tactics") or []) if ref else [],
        "id_validity": id_validity,
        "evidence_support": support_status,
        "matched_signals": supported_signals[:8],
        "resolved_evidence_refs": resolved_refs[:8],
        "snapshot_name": attack_ref.version if attack_ref else None,
        "rationale": rationale,
    }
