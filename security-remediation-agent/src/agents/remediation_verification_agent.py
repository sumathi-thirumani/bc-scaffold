"""Group remediation recommendations and dispatch them for verification."""

import logging
import time

from ..engines.remediation_verification.adapters.candidate_selection import ordered_entries, rank_entries
from ..engines.remediation_verification.runner.diagnostics import redact_diagnostic
from ..engines.remediation_verification.runner.executor import VerificationExecutor, _unattempted, verification_budget
from ..engines.remediation_verification.runner.environment_manager import shared_verification_tools
from ..engines.remediation_verification.schemas.candidate_verification_result import VerificationOutcome, VerificationReason
from ..engines.remediation_verification.schemas.verification_conflict import summarize
from ..engines.remediation_verification.verification_engine_factory import VerificationEngineFactory
from ..models.security_package_triage import VerificationState
from ..tools.ecosystem_manifest_tool import ManifestTool

logger = logging.getLogger(__name__)


class RemediationVerificationAgent:
    """Dispatch each ecosystem and declaration-manifest group to an executor."""

    def __init__(self, manifest_tool: ManifestTool | None = None,
                 executor: VerificationExecutor | None = None):
        self.manifest_tool = manifest_tool or ManifestTool()
        self.executor = executor or VerificationExecutor(VerificationEngineFactory())

    @staticmethod
    def group_by_ecosystem_and_manifest(remediation_plan):
        groups = {}
        for bundle in remediation_plan.remediation_plan_bundles:
            for triage in bundle.packages:
                if not triage.ecosystem or not triage.manifest_path:
                    continue
                ecosystem = triage.ecosystem.lower()
                manifest = (ManifestTool.declaration_path(ecosystem, triage.manifest_path)
                            or triage.manifest_path)
                for recommendation in triage.package_upgrade_recommendations:
                    groups.setdefault((ecosystem, manifest), []).append(
                        (bundle, triage, recommendation))
        return groups

    async def verify(self, remediation_plan, repo, *, ref=None):
        """Verify each manifest and publish results onto the original plan."""
        with shared_verification_tools():
            return await self._verify(remediation_plan, repo, ref=ref)

    async def _verify(self, remediation_plan, repo, *, ref=None):
        deadline = time.monotonic() + verification_budget()
        logger.info("verification agent invoked: bundles=%d", len(remediation_plan.remediation_plan_bundles))
        for bundle in remediation_plan.remediation_plan_bundles:
            for triage in bundle.packages:
                triage.verification = VerificationState()
                for recommendation in triage.package_upgrade_recommendations:
                    triage.verification.verified_versions[recommendation.package] = None
                    for candidate in recommendation.qualifying_upgrade_versions:
                        candidate.isVerified = False
                        candidate.verification_status = candidate.verification_message = None
        groups = self.group_by_ecosystem_and_manifest(remediation_plan)
        if not groups:
            logger.warning("verification has no groups: recommendations need an ecosystem and manifest path")
        for (ecosystem, manifest), entries in groups.items():
            logger.info("Dispatching verification: ecosystem=%s manifest=%s recommendations=%d",
                        ecosystem, manifest, len(entries))
            if time.monotonic() >= deadline:
                message = "Verification agent timed out before this manifest could be attempted."
                logger.warning("%s manifest=%s", message, manifest)
                self._publish(entries, {"error": message, "candidate_results": _unattempted(
                    rank_entries(entries), VerificationReason.EXECUTION_ERROR, message)})
                continue
            try:
                output = await self.executor.execute(
                    ecosystem=ecosystem, manifest=manifest, entries=entries,
                    repo=repo, ref=ref or repo.get("ref"), manifest_tool=self.manifest_tool,
                    runner_context=repo.get("runner_context") or getattr(
                        getattr(remediation_plan, "summary", None), "runner_context", []),
                    deadline=deadline,
                )
            except Exception as error:  # A failed manifest must not prevent other groups from running.
                logger.warning("Verification failed: ecosystem=%s manifest=%s error_type=%s",
                               ecosystem, manifest, type(error).__name__)
                detail = redact_diagnostic(str(error))
                reason = (VerificationReason.UNSUPPORTED if isinstance(error, ValueError)
                          else VerificationReason.EXECUTION_ERROR)
                output = {"error": detail,
                          "candidate_results": _unattempted(rank_entries(entries), reason, detail)}
            self._publish(entries, output)
        return remediation_plan

    @staticmethod
    def _publish(entries, output):
        baseline = output.get("baseline") or {}
        group_error = output.get("error")
        if not group_error and baseline.get("status") != "passed":
            group_error = baseline.get("stderr") or baseline.get("stdout") or "Baseline verification failed"
        if group_error:
            group_error = redact_diagnostic(group_error)
        candidate_results = {result.number: result for result in (output.get("candidate_results") or [])}
        shared_baseline_failure = bool(baseline) and baseline.get("status") != "passed"
        for number, (_, triage, recommendation) in enumerate(ordered_entries(entries), start=1):
            note = output.get("verification_note")
            if note:
                note = redact_diagnostic(note)
                if note not in triage.verification.notes:
                    triage.verification.notes.append(note)
            result = candidate_results.get(number)
            if result is not None and result.verification_result == VerificationOutcome.VERIFIED:
                triage.verification.verified_versions[recommendation.package] = result.verified_version
            message = group_error or (result.verification_notes if result else output.get("candidate_verification_note"))
            if message:
                message = redact_diagnostic(message)
                note = message if shared_baseline_failure else f"Verification for {recommendation.package}: {message}"
                if note not in triage.verification.notes:
                    triage.verification.notes.append(note)
            if result is not None:
                for candidate in recommendation.qualifying_upgrade_versions:
                    conflict = next((item for item in result.conflicts
                                     if item.candidate_version == candidate.version), None)
                    attempt = next((item for item in reversed(result.version_attempts)
                                    if item.get("version") == candidate.version), None)
                    if (result.verification_result == VerificationOutcome.VERIFIED
                            and candidate.version == result.verified_version):
                        candidate.isVerified = True
                        candidate.verification_status = "SUCCESS"
                    elif conflict is not None:
                        candidate.verification_status = "FAILED"
                        candidate.verification_message = redact_diagnostic(summarize(conflict))
                    elif attempt and attempt.get("status") in {"failed", "incompatible_node"}:
                        candidate.verification_status = "FAILED"
                        candidate.verification_message = redact_diagnostic(attempt.get("message") or message or "")
                    elif attempt and attempt.get("status") in {"failed_in_set", "timeout"}:
                        candidate.verification_status = "NOT VERIFIED"
                        candidate.verification_message = redact_diagnostic(attempt.get("message") or message or "")
                    elif (result.verification_result == VerificationOutcome.FAILED
                          and result.versions and candidate.version == result.versions[0]):
                        candidate.verification_status = "FAILED"
                        candidate.verification_message = message
