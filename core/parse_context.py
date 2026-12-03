from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ParseContext:
    item: dict[str, Any]
    acquired_root: Path
    hashes: dict[str, str]
    carved_root: Path | None = None

    @property
    def app(self) -> str:
        return self.item["app"]

    @property
    def main_rel(self) -> str:
        return self.item["relative_path"]

    @property
    def main_path(self) -> Path:
        return self.acquired_root / self.main_rel

    def sha_of(self, rel: str) -> str:
        return self.hashes.get(rel, "")

    def rel_of(self, absolute: Path | str) -> str:
        return Path(absolute).resolve().relative_to(self.acquired_root.resolve()).as_posix()


@dataclass(frozen=True)
class ParseOutput:
    records: list[dict[str, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    audit: list[dict[str, Any]] = field(default_factory=list)


def merge_outputs(outputs: list[ParseOutput]) -> ParseOutput:
    records = [r for o in outputs for r in o.records]
    problems = [p for o in outputs for p in o.problems]
    audit = [a for o in outputs for a in o.audit]
    return ParseOutput(records, problems, audit)
