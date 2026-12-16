"""Sanitized errors shared by transport, identity, and lifecycle modules."""

from dataclasses import dataclass, field


@dataclass
class Problem(Exception):
    status: int
    code: str
    details: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        Exception.__init__(self, self.code)
