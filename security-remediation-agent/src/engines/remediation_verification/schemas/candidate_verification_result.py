"""Result of verifying a remediation candidate."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Literal, NotRequired, TypedDict

from .ranked_package import RankedPackage
from .verification_conflict import VerificationConflict

class VerificationOutcome(str, Enum):
    VERIFIED = "verified"
    PARTIAL = "partial"
    FAILED = "failed"
    NOT_VERIFIED = "not_verified"
    NOT_ATTEMPTED = "not_attempted"

class VerificationReason(str, Enum):
    """Why verification could not fully establish a fix.

    BASELINE_FAILED: The original manifest failed verification.
    DEPENDENCY_CONFLICT: Proposed versions cannot resolve together.
    ENVIRONMENT_ERROR: Runtime or package manager provisioning failed.
    EXECUTION_ERROR: Registry, network, timeout, or command execution failed.
    INSUFFICIENT_FIX: The candidate does not fix all targeted vulnerabilities.
    UNSUPPORTED: The ecosystem or project configuration is unsupported.
    """
    BASELINE_FAILED = "baseline_failed"
    DEPENDENCY_CONFLICT = "dependency_conflict"
    ENVIRONMENT_ERROR = "environment_error"
    EXECUTION_ERROR = "execution_error"
    INSUFFICIENT_FIX = "insufficient_fix"
    UNSUPPORTED = "unsupported"


class VersionAttempt(TypedDict):
    version: str
    status: Literal["verified", "failed", "failed_in_set", "timeout", "incompatible_node",
                    "compatible_not_qualifying", "existing_declaration_retained"]
    message: NotRequired[str | None]

@dataclass
class CandidateVerificationResult(RankedPackage):
    """Carry the result of a candidate verification."""

    verification_result: VerificationOutcome | None = None
    verification_reason: VerificationReason | None = None
    verification_notes: str | None = None
    verified_version: str | None = None
    candidate_metadata: dict[str, dict] = field(default_factory=dict)
    version_attempts: list[VersionAttempt] = field(default_factory=list)
    conflicts: list[VerificationConflict] = field(default_factory=list)
