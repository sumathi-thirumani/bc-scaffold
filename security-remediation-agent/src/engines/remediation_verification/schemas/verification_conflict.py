"""Structured compatibility conflict and its verification note."""

from pydantic import BaseModel


class VerificationConflict(BaseModel):
    package: str
    candidate_version: str
    constraint: str
    required: str
    actual: str | None = None


def summarize(conflict: VerificationConflict) -> str:
    actual = conflict.actual or "not available"
    return (f"{conflict.package}@{conflict.candidate_version} "
            f"requires {conflict.constraint} {conflict.required}, but found {actual}.")
