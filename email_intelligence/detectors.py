import json
from pathlib import Path


class DomainList:
    def __init__(self, path: Path, key: str) -> None:
        self.path = path
        self.key = key

    def contains(self, domain: str) -> bool:
        entries = json.loads(self.path.read_text(encoding="utf-8"))[self.key]
        normalized = domain.lower().rstrip(".")
        return any(normalized == entry or normalized.endswith("." + entry) for entry in entries)


class DisposableDomainDetector(DomainList):
    def __init__(self, path: Path) -> None:
        super().__init__(path, "disposable")


class FreeEmailDetector(DomainList):
    def __init__(self, path: Path) -> None:
        super().__init__(path, "free")


class RoleAddressDetector:
    def __init__(self, path: Path) -> None:
        self.path = path

    def detect(self, local_part: str) -> bool:
        entries = json.loads(self.path.read_text(encoding="utf-8"))["roles"]
        return local_part.strip('"').split("+", 1)[0].lower() in entries