"""Extensible parser registry and automatic log format detector."""

from pathlib import Path

from app.parsers.base import BaseLogParser
from app.parsers.distributed_parsers import (
    BGLParser,
    HadoopParser,
    HDFSParser,
    OpenStackParser,
    SparkParser,
    ZookeeperParser,
)
from app.parsers.structured_and_generic import (
    GenericParser,
    StructuredCSVParser,
    StructuredJSONParser,
)
from app.parsers.system_parsers import (
    ApacheParser,
    LinuxParser,
    OpenSSHParser,
    WindowsParser,
)


class ParserRegistry:
    """Central registry mapping format names to parser classes."""

    def __init__(self) -> None:
        self._parsers: list[type[BaseLogParser]] = [
            StructuredJSONParser,
            StructuredCSVParser,
            OpenSSHParser,
            ApacheParser,
            WindowsParser,
            HDFSParser,
            BGLParser,
            HadoopParser,
            SparkParser,
            ZookeeperParser,
            OpenStackParser,
            LinuxParser,
            GenericParser,
        ]

    def register(self, parser_cls: type[BaseLogParser], prepend: bool = True) -> None:
        """Register an additional custom parser dynamically."""
        if prepend:
            self._parsers.insert(0, parser_cls)
        else:
            self._parsers.append(parser_cls)

    def list_parsers(self) -> list[str]:
        """Return registered parser identifiers."""
        return [p.name for p in self._parsers]

    def get_by_name(self, parser_name: str) -> BaseLogParser:
        """Instantiate parser by exact registry name or raise ValueError."""
        target = parser_name.strip().lower()
        for cls in self._parsers:
            if cls.name == target:
                return cls()
        raise ValueError(f"Unknown parser '{parser_name}'. Available: {self.list_parsers()}")

    def detect_parser(
        self,
        file_path: Path,
        hint_dataset: str | None = None,
        sample_size: int = 25,
    ) -> BaseLogParser:
        """Inspect file extension, optional dataset hint, and sample lines to pick best parser."""
        filename = file_path.name
        lower_name = filename.lower()
        if lower_name.endswith(".csv"):
            return StructuredCSVParser()
        if lower_name.endswith((".json", ".jsonl")):
            return StructuredJSONParser()

        sample_lines: list[str] = []
        with file_path.open("r", encoding="utf-8", errors="replace") as fh:
            for _ in range(sample_size):
                line = fh.readline()
                if not line:
                    break
                if line.strip():
                    sample_lines.append(line)

        if not sample_lines:
            return GenericParser()

        if hint_dataset:
            hint_lower = hint_dataset.lower()
            for cls in self._parsers:
                if cls.name in hint_lower and cls.can_parse(sample_lines, filename):
                    return cls()

        for cls in self._parsers:
            if cls is GenericParser:
                continue
            if cls.can_parse(sample_lines, filename):
                return cls()

        return GenericParser()


default_registry = ParserRegistry()
