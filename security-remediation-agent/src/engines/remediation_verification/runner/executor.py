"""Coordinate workspace creation, tool provisioning and baseline verification."""

import asyncio
import logging
import math
import os
import time
from contextlib import suppress
from dataclasses import replace
from subprocess import CalledProcessError, TimeoutExpired

from .environment_manager import EnvironmentManager
from .diagnostics import redact_diagnostic as _redact_diagnostic
from .schemas.verifier_output import as_text
from .workspace_manager import WorkspaceManager
from ..adapters.candidate_selection import rank_entries
from ..schemas.candidate_verification_result import CandidateVerificationResult, VerificationOutcome, VerificationReason

logger = logging.getLogger(__name__)


def _unattempted(bundles, reason, detail):
    results = [CandidateVerificationResult(
        number=package.number, package=package.package, versions=package.versions,
        qualifying_versions=package.qualifying_versions, current_version=package.current_version,
        verification_result=VerificationOutcome.NOT_ATTEMPTED,
        verification_reason=reason, verification_notes=_redact_diagnostic(detail),
    ) for bundle in bundles for package in bundle.ranked_packages]
    return _expand_results(bundles, results)


def _expand_results(bundles, results):
    """Map each unique package result back to its source recommendation entries."""
    numbers = {package.number: package.recommendation_numbers or [package.number]
               for bundle in bundles for package in bundle.ranked_packages}
    return [replace(result, number=number)
            for result in results for number in numbers.get(result.number, [result.number])]


def _timeout_setting(name: str, default: float | None = None) -> float | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        budget = float(raw)
        if not math.isfinite(budget) or budget <= 0:
            raise ValueError
    except ValueError as error:
        raise ValueError(f"{name} must be a finite positive number of seconds") from error
    return budget


def verification_budget() -> float:
    budget = _timeout_setting("SECURITY_REMEDIATION_VERIFICATION_TIMEOUT", 1800.0)
    assert budget is not None
    return budget


def _manifest_budget() -> float:
    budget = _timeout_setting("SECURITY_REMEDIATION_MANIFEST_TIMEOUT", 900.0)
    assert budget is not None
    return budget


class VerificationExecutor:
    def __init__(self, engine_factory):
        self.engine_factory = engine_factory

    async def execute(self, *, ecosystem, manifest, entries, repo, ref, manifest_tool, runner_context,
                      deadline: float | None = None) -> dict:
        """Select the engine, prepare its inputs, then execute in a worker thread."""
        now = time.monotonic()
        deadline = deadline if deadline is not None else now + verification_budget()
        deadline = min(deadline, now + _manifest_budget())
        logger.info("Verification executor starting: ecosystem=%s manifest=%s recommendations=%d",
                    ecosystem, manifest, len(entries))

        async def prepare():
            engine = await self.engine_factory.create(ecosystem, manifest=manifest, entries=entries,
                                                      repo=repo, ref=ref, manifest_tool=manifest_tool)
            logger.info("Verification executor selected engine: %s", type(engine).__name__)
            prepared = await engine.prepare(manifest=manifest, entries=entries, repo=repo, ref=ref,
                                            manifest_tool=manifest_tool, runner_context=runner_context)
            return engine, prepared

        task = asyncio.create_task(prepare())
        try:
            done, _ = await asyncio.wait({task}, timeout=max(0.0, deadline - time.monotonic()))
        except BaseException:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            raise
        if not done:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            message = "Verification timed out during manifest preparation."
            logger.warning("%s manifest=%s", message, manifest)
            return {"error": message, "candidate_results": _unattempted(
                rank_entries(entries), VerificationReason.EXECUTION_ERROR, message)}
        engine, prepared = task.result()
        for bundle in prepared["bundles"]:
            logger.info("Ranked verification bundle: group=%s severity=%s rank=%s",
                        bundle.group, bundle.severity, bundle.severity_number)
            for package in bundle.ranked_packages:
                logger.info("Ranked package: number=%s package=%s current=%s versions=%s",
                            package.number, package.package, package.current_version, package.versions)
        return await asyncio.to_thread(self._execute_prepared, engine, prepared, deadline)

    @staticmethod
    def _execute_prepared(engine, prepared, deadline: float | None = None):
        bundles = prepared["bundles"]
        if deadline is None:
            deadline = time.monotonic() + verification_budget()
        with WorkspaceManager() as workspace:
            for name, content in prepared["files"].items():
                if time.monotonic() >= deadline:
                    message = "Verification timed out while staging manifest files."
                    return {"error": message, "candidate_results": _unattempted(
                        bundles, VerificationReason.EXECUTION_ERROR, message)}
                target = (workspace / name).resolve()
                if not target.is_relative_to(workspace.resolve()):
                    raise ValueError("Verification input escapes the temporary workspace")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

            try:
                logger.info("Provisioning verification tools: %s", prepared["tools"])
                environment = EnvironmentManager(
                    tools=prepared["tools"],
                    workspace=workspace,
                    env=prepared.get("env"),
                )
                environment.set_deadline(max(0.0, deadline - time.monotonic()))
                environment.provision(additional_tools=prepared.get("additional_tools", ()))
            except (CalledProcessError, TimeoutExpired, OSError, RuntimeError) as error:
                logger.warning("Verification environment provisioning failed: %s", type(error).__name__)
                if isinstance(error, RuntimeError):
                    detail = str(error)
                    if detail.startswith("mise is not installed") or detail == "MISE_EXECUTABLE does not point to a file":
                        logger.warning("%s", detail)
                if isinstance(error, CalledProcessError):
                    logger.warning("mise tool provisioning exited with code %s", error.returncode)
                detail = as_text(getattr(error, "stderr", None)) or str(error)
                return {"verification_bundles": bundles,
                        "candidate_results": _unattempted(bundles, VerificationReason.ENVIRONMENT_ERROR, detail),
                        "baseline": {
                    "status": "provisioning_error",
                    "exit_code": error.returncode if isinstance(error, CalledProcessError) else None,
                    "stdout": as_text(getattr(error, "stdout", None)),
                    "stderr": as_text(getattr(error, "stderr", None)) or str(error),
                }}

            baseline_output = engine.verify_baseline(environment, prepared)
            result = baseline_output["baseline"]
            logger.info("Baseline verification status: %s", result["status"])
            if result["status"] != "passed":
                diagnostic = result.get("stderr") or result.get("stdout") or "No diagnostic output"
                logger.warning("Baseline verification failed: exit_code=%s diagnostic:\n%s",
                               result.get("exit_code"), _redact_diagnostic(diagnostic))
            output = {"verification_bundles": bundles, **baseline_output}
            if result["status"] != "passed":
                reason = (VerificationReason.UNSUPPORTED if result["status"] == "unsupported" else
                          VerificationReason.EXECUTION_ERROR if result["status"] in {"timeout", "execution_error"} else
                          VerificationReason.BASELINE_FAILED)
                output["candidate_results"] = _unattempted(bundles, reason, diagnostic)
            if result["status"] == "passed":
                try:
                    results = engine.verify(bundles, environment, baseline_output["command"])
                    for candidate in results:
                        logger.info("Candidate verification: number=%s package=%s status=%s verified_version=%s reason=%s",
                                    candidate.number, candidate.package, candidate.verification_result,
                                    candidate.verified_version, candidate.verification_reason)
                        for attempt in candidate.version_attempts:
                            logger.info("Version verification: number=%s package=%s version=%s status=%s",
                                        candidate.number, candidate.package, attempt["version"], attempt["status"])
                    output["candidate_results"] = _expand_results(bundles, results)
                except NotImplementedError as error:
                    logger.warning("Candidate verification is not implemented for %s", type(engine).__name__)
                    output["candidate_results"] = None
                    output["candidate_verification_note"] = str(error)
            return output
