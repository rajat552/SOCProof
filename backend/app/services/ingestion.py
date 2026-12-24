import json
from pathlib import Path
from typing import Any, Tuple
from backend.app.core.config import settings
from backend.app.core.utils import check_json_depth, sha256_text, safe_lower

ALLOWED_UPLOAD_EXTENSIONS = {".json", ".jsonl", ".log", ".txt", ".csv"}


def sanitize_filename(filename: str | None) -> str:
    """Strip directory traversal and control characters using Path(filename).name."""
    raw = (filename or "").replace("\x00", "").replace("\\", "/").strip()
    if not raw:
        return ""
    return Path(raw).name.strip()


def validate_upload_filename(filename: str | None) -> str:
    """Validate uploaded filename against allowlisted extensions and return sanitized basename."""
    safe_name = sanitize_filename(filename)
    if not safe_name:
        raise ValueError("Uploaded file must have a valid filename.")
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension '{ext or 'none'}'. Allowed extensions: {', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}."
        )
    return safe_name


def _detect_source_type_name(name: str | None) -> str | None:
    if not name:
        return None
    ext = Path(sanitize_filename(name)).suffix.lower()
    if ext == ".jsonl":
        return "jsonl"
    if ext == ".json":
        return "json"
    if ext == ".csv":
        return "csv"
    if ext in (".log", ".txt"):
        return "manual"
    return None


def parse_raw_input(raw_input: str, source_type: str = "manual", filename: str | None = None) -> Tuple[list[dict], str]:
    """Parse raw input into a list of event dicts. Returns (events, detected_type)."""
    safe_name = validate_upload_filename(filename) if filename else None
    detected = _detect_source_type_name(safe_name) or source_type or "manual"
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("Input is empty.")

    if detected == "csv":
        import csv, io
        reader = csv.DictReader(io.StringIO(text))
        rows = [dict(r) for r in reader]
        if not rows:
            raise ValueError("CSV contained no rows.")
        return rows, "csv"

    if detected == "jsonl":
        events = []
        for i, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"Invalid JSONL at line {i}: {e.msg}") from e
            check_json_depth(obj, max_depth=settings.max_json_depth)
            if not isinstance(obj, dict):
                raise ValueError(f"JSONL line {i} must be a JSON object.")
            events.append(obj)
        if not events:
            raise ValueError("JSONL contained no objects.")
        return events, "jsonl"

    # json/manual
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as e:
        # allow a simple key:value fallback for manual text
        if detected == "manual":
            return [{"message": text}], "manual"
        raise ValueError(f"Invalid JSON: {e.msg}") from e

    check_json_depth(obj, max_depth=settings.max_json_depth)

    if isinstance(obj, list):
        if not obj:
            raise ValueError("JSON array is empty.")
        events = []
        for i, item in enumerate(obj):
            if isinstance(item, dict):
                events.append(item)
            else:
                events.append({"value": item})
        return events, "json"
    if isinstance(obj, dict):
        # common wrapper keys
        for k in ["events", "records", "alerts", "data"]:
            if k in obj and isinstance(obj[k], list) and obj[k]:
                items = [x if isinstance(x, dict) else {"value": x} for x in obj[k]]
                return items, "json"
        return [obj], "json"
    return [{"value": obj}], "json"


def canonicalize_event(event: dict, source_type: str, index: int = 0) -> dict:
    raw = event if isinstance(event, dict) else {"value": event}

    def pick(*keys):
        for k in keys:
            # direct
            if k in raw and raw[k] not in (None, ""):
                return raw[k]
            # case-insensitive
            for rk, rv in raw.items():
                if str(rk).lower() == k.lower() and rv not in (None, ""):
                    return rv
        return None

    def nested_pick(parent_keys, child_keys):
        for pk in parent_keys:
            parent = pick(pk)
            if isinstance(parent, dict):
                for ck in child_keys:
                    if ck in parent and parent[ck] not in (None, ""):
                        return parent[ck]
                    for rk, rv in parent.items():
                        if str(rk).lower() == ck.lower() and rv not in (None, ""):
                            return rv
        return None

    host = pick("host", "hostname", "device", "computer", "Computer")
    user = pick("user", "username", "account", "Account_Name")
    process_name = pick("process_name", "process", "Image", "New_Process_Name") or nested_pick(["process"], ["name", "image"])
    command_line = pick("command_line", "CommandLine", "Process_Command_Line", "cmdline") or nested_pick(["process"], ["command_line", "cmd"])
    src_ip = pick("src_ip", "source_ip", "SourceIp", "source_address") or nested_pick(["network", "source"], ["ip", "address"])
    dst_ip = pick("dst_ip", "dest_ip", "destination_ip", "DestinationIp", "destination_address") or nested_pick(["network", "destination"], ["ip", "address"])
    dst_port = pick("dst_port", "destination_port", "DestinationPort") or nested_pick(["network", "destination"], ["port"])
    domain = pick("domain", "dns", "query", "DestinationHostname") or nested_pick(["network"], ["domain"])
    url = pick("url", "uri")
    file_hash = pick("sha256", "hash", "file_hash", "Hashes") or nested_pick(["file"], ["sha256", "hash"])
    event_time = pick("timestamp", "time", "event_time", "@timestamp", "EventTime")

    canonical = {
        "event_id": pick("event_id", "id") or f"evt-{index+1}",
        "source_type": source_type,
        "event_time": event_time,
        "host": {"name": host} if host else {},
        "user": {"name": user} if user else {},
        "process": {k: v for k, v in {"name": process_name, "command_line": command_line}.items() if v not in (None, "")},
        "network": {k: v for k, v in {
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "domain": domain,
            "url": url,
        }.items() if v not in (None, "")},
        "file": {k: v for k, v in {"hash": file_hash}.items() if v not in (None, "")},
        "raw": raw,
    }
    # remove empty sections
    return {k: v for k, v in canonical.items() if v not in ({}, None, "")}


def build_canonical_payload(events: list[dict], source_type: str) -> dict:
    canon_events = [canonicalize_event(e, source_type, i) for i, e in enumerate(events)]
    primary = canon_events[0] if canon_events else {}
    return {
        "schema_version": "1.0",
        "source_type": source_type,
        "event_count": len(canon_events),
        "primary_event": primary,
        "events": canon_events,
    }
