"""A package and its candidate versions in verification priority order."""

from dataclasses import dataclass, field

@dataclass
class VerificationBundle:
    group: str
    severity: str
    severity_number: int
    ranked_packages: list["RankedPackage"]


@dataclass
class RankedPackage:
    number: int
    package: str
    versions: list[str]
    qualifying_versions: list[str] = field(default_factory=list)
    current_version: str = ""
    recommendation_numbers: list[int] = field(default_factory=list)
