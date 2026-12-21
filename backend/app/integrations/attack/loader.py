import json
from pathlib import Path
from functools import lru_cache
from backend.app.core.config import settings
from backend.app.core.utils import sha256_text


class AttackReference:
    def __init__(self, path: str | None = None):
        self.path = Path(path or settings.attack_snapshot_path)
        self.version = "unknown"
        self.domain = settings.attack_domain
        self.source = "local"
        self.sha256 = ""
        self.techniques: dict[str, dict] = {}
        self.loaded = False
        self.error: str | None = None
        self._load()

    def _load(self):
        try:
            if not self.path.exists():
                self.error = f"ATT&CK snapshot not found at {self.path}"
                return
            raw_text = self.path.read_text(encoding="utf-8-sig")
            self.sha256 = sha256_text(raw_text)
            data = json.loads(raw_text)
            self.version = data.get("version", "unknown")
            self.domain = data.get("domain", settings.attack_domain)
            self.source = data.get("source", "local")
            for t in data.get("techniques", []):
                tid = str(t.get("id", "")).strip().upper()
                if tid:
                    self.techniques[tid] = {
                        "id": tid,
                        "name": t.get("name", ""),
                        "tactics": t.get("tactics", []),
                        "parent": t.get("parent"),
                        "deprecated": bool(t.get("deprecated", False)),
                    }
            self.loaded = True
        except Exception as e:
            self.error = str(e)

    def get(self, technique_id: str) -> dict | None:
        return self.techniques.get((technique_id or "").strip().upper())

    def exists(self, technique_id: str) -> bool:
        return self.get(technique_id) is not None


@lru_cache(maxsize=1)
def get_attack_reference() -> AttackReference:
    return AttackReference()
