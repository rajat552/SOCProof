from __future__ import annotations
import json
import re
from pydantic import ValidationError
from backend.app.schemas.common import ModelReport


def extract_json_object(text: str) -> dict:
    if not isinstance(text, str):
        raise ValueError("Model returned non-string output.")
    text = text.strip()
    if not text:
        raise ValueError("Model returned empty output.")
    # direct parse
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    # fenced or embedded
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL | re.IGNORECASE)
    if m:
        try:
            obj = json.loads(m.group(1))
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    # first { ... } block
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        obj = json.loads(text[start:end + 1])
        if isinstance(obj, dict):
            return obj
    raise ValueError("No JSON object found in model output.")


def validate_model_report(raw_text: str) -> tuple[dict | None, list[str]]:
    errors: list[str] = []
    try:
        obj = extract_json_object(raw_text)
    except Exception as e:
        return None, [f"json_parse_error: {e}"]
    try:
        report = ModelReport.model_validate(obj)
        return report.model_dump(), []
    except ValidationError as e:
        for err in e.errors()[:20]:
            loc = ".".join(str(x) for x in err.get("loc", []))
            errors.append(f"{loc}: {err.get('msg')}")
        return obj if isinstance(obj, dict) else None, errors
