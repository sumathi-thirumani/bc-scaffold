"""Contract and helpers for resolution-only verification engines."""
import shutil
import subprocess
import time
from contextvars import ContextVar
from dataclasses import dataclass, field

VERIFICATION_DEADLINE = ContextVar("verification_deadline", default=None)


class UnsupportedVerification(ValueError):
    """The available inputs, runtime or remaining budget cannot support verification."""
    pass


class VerificationTimeout(UnsupportedVerification):
    """The manifest's verification budget ran out."""
    pass


class ResolutionConflict(ValueError):
    """The resolver ran but did not honour these (normalized) package pins."""

    def __init__(self, packages, message):
        super().__init__(message)
        self.packages = set(packages)


@dataclass
class ManifestFile:
    """Carry original manifest/lockfile text and manifest-level verification diagnostics.

    Core idea: retain repository paths separately from temporary resolver outputs.
    Peer policy and baseline notes accompany the manifest so failures are reported
    once rather than repeated for every recommendation."""
    path: str
    content: str
    lock_path: str | None = None
    lock_content: str | None = None
    legacy_peer_deps: bool = False
    verification_note: str | None = None
    baseline_failed: bool = False
    unsupported_reason: str | None = None
    comparison_candidates: dict[str, list[str]] = field(default_factory=dict)
    comparison_results: dict[str, list[dict]] = field(default_factory=dict)
    support_files: dict[str, str] = field(default_factory=dict)


def run(args, cwd, extra_env=None):
    from ...utils.subprocess_env import minimal_subprocess_env
    executable = shutil.which(args[0])
    if executable is None:
        raise UnsupportedVerification(f"Required command is unavailable: {args[0]}")
    deadline = VERIFICATION_DEADLINE.get()
    timeout = min(300, deadline - time.monotonic()) if deadline is not None else 300
    if timeout <= 0:
        raise VerificationTimeout("Verification timed out")
    result = subprocess.run([executable, *args[1:]], cwd=cwd, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout,
                            env=minimal_subprocess_env({"NO_COLOR": "1", **(extra_env or {})}))
    if result.returncode:
        diagnostics = "\n".join(part.strip() for part in (result.stderr, result.stdout) if part and part.strip())
        raise ValueError(
            f"{args[0]} resolution failed (exit {result.returncode})"
            + (f":\n{diagnostics}" if diagnostics else "")
        )


from typing import Any, Protocol


class VerificationEngine(Protocol):
    async def prepare(self, *, manifest, entries, repo, ref, manifest_tool, runner_context) -> dict[str, Any]:
        """Prepare ecosystem-specific tools, files, commands, and bundles."""
        ...

    def verify_baseline(self, environment, prepared) -> dict[str, Any]:
        """Run baseline checks and return the result and candidate command."""
        ...

    def verify(self, bundles, environment, verification_command) -> list:
        """Verify candidate bundles using the baseline's selected policy."""
        ...
