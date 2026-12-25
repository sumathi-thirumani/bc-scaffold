"""Output contract and text normalization for verification runs."""

from typing import Literal, TypedDict


class VerificationOutput(TypedDict):
    status: Literal["passed", "failed", "timeout", "execution_error", "provisioning_error"]
    exit_code: int | None
    stdout: str
    stderr: str


def as_text(value: str | bytes | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""
