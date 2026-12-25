"""Group remediation recommendations and dispatch them for verification."""

import logging

from ..engines.remediation_verification.runner.executor import VerificationExecutor, _unattempted
from ..engines.remediation_verification.verification_engine_factory import VerificationEngineFactory
from ..engines.remediation_verification.adapters.candidate_selection import ordered_entries, rank_entries
from ..engines.remediation_verification.schemas.candidate_verification_result import VerificationOutcome, VerificationReason
from ..tools.ecosystem_manifest_tool import ManifestTool
from ..engines.remediation_verification.schemas.verification_conflict import summarize

logger = logging.getLogger(__name__)


class RemediationVerificationAgent:
    """Dispatch each ecosystem and declaration-manifest group to an executor.

    Each group entry is a (bundle, triage, recommendation) tuple.
    """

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
        logger.info("verification agent invoked: bundles=%d", len(remediation_plan.remediation_plan_bundles))
        for bundle in remediation_plan.remediation_plan_bundles:
            for triage in bundle.packages:
                for recommendation in triage.package_upgrade_recommendations:
                    triage.verified_versions[recommendation.package] = None
                    if not triage.ecosystem or not triage.manifest_path:
                        logger.info("Package verification: package=%s status=not_attempted reason=missing_ecosystem_or_manifest",
                                    recommendation.package)
                    for candidate in recommendation.qualifying_upgrade_versions:
                        candidate.isVerified = False
                        candidate.verification_status = candidate.verification_message = None
        groups = self.group_by_ecosystem_and_manifest(remediation_plan)
        logger.info("verification prepared %d ecosystem/manifest groups", len(groups))
        if not groups:
            logger.warning("verification has no groups: recommendations need an ecosystem and manifest path")
        for (ecosystem, manifest), entries in groups.items():
            logger.info("Dispatching verification: ecosystem=%s manifest=%s recommendations=%d",
                        ecosystem, manifest, len(entries))
            try:
                output = await self.executor.execute(
                    ecosystem=ecosystem, manifest=manifest, entries=entries,
                    repo=repo, ref=ref or repo.get("ref"), manifest_tool=self.manifest_tool,
                    runner_context=repo.get("runner_context") or getattr(remediation_plan.summary, "runner_context", []),
                )
            except Exception as error:  # One manifest must not prevent other groups from running.
                logger.warning("Verification failed: ecosystem=%s manifest=%s error_type=%s",
                               ecosystem, manifest, type(error).__name__)
                if isinstance(error, ValueError) and str(error).startswith((
                    "npm verification requires", "SECURITY_REMEDIATION_PROJECT_NODE must",
                    "verification does not support ecosystem:", "npm verification",
                    "Manifest unavailable:",
                )):
                    logger.warning("Verification configuration: %s", error)
                reason = VerificationReason.UNSUPPORTED if isinstance(error, ValueError) else VerificationReason.EXECUTION_ERROR
                output = {"error": str(error),
                          "candidate_results": _unattempted(rank_entries(entries), reason, str(error))}
            self._publish(entries, output)
        return remediation_plan

    @staticmethod
    def _publish(entries, output):
        baseline = output.get("baseline") or {}
        group_error = output.get("error")
        if not group_error and baseline.get("status") != "passed":
            group_error = baseline.get("stderr") or baseline.get("stdout") or "Baseline verification failed"
        candidate_results = {result.number: result for result in (output.get("candidate_results") or [])}
        for number, (_, triage, recommendation) in enumerate(ordered_entries(entries), start=1):
            note = output.get("verification_note")
            if note and note not in triage.notes:
                triage.notes = f"{triage.notes}\n{note}".strip()
            result = candidate_results.get(number)
            if result is None:
                status = "not_attempted"
                reason = ("preparation_error" if output.get("error") else
                          f"baseline_{baseline.get('status', 'unavailable')}")
                version = None
            else:
                status = result.verification_result.value if result.verification_result else "not_attempted"
                reason = result.verification_reason.value if result.verification_reason else None
                if status == "not_attempted" and reason is None:
                    reason = "not_selected"
                version = result.verified_version
            logger.info("Package verification: package=%s manifest=%s status=%s verified_version=%s reason=%s",
                        recommendation.package, triage.manifest_path, status, version, reason)
            if result is not None and result.verification_result == VerificationOutcome.VERIFIED:
                triage.verified_versions[recommendation.package] = result.verified_version
            message = group_error or (result.verification_notes if result else output.get("candidate_verification_note"))
            if message:
                note = f"Verification for {recommendation.package}: {message}"
                if note not in triage.notes:
                    triage.notes = f"{triage.notes}\n{note}".strip()
            if result is not None:
                for candidate in recommendation.qualifying_upgrade_versions:
                    conflict = next((item for item in result.conflicts
                                     if item.candidate_version == candidate.version), None)
                    attempt = next((item for item in reversed(result.version_attempts)
                                    if item.get("version") == candidate.version), None)
                    if candidate.version == result.verified_version:
                        candidate.isVerified = True
                        candidate.verification_status = "SUCCESS"
                    elif conflict is not None:
                        candidate.verification_status = "FAILED"
                        candidate.verification_message = summarize(conflict)
                    elif attempt and attempt.get("status") in {"failed", "incompatible_node"}:
                        candidate.verification_status = "FAILED"
                        candidate.verification_message = attempt.get("message") or message
                    elif attempt and attempt.get("status") in {"failed_in_set", "timeout"}:
                        candidate.verification_status = "NOT VERIFIED"
                        candidate.verification_message = attempt.get("message") or message
                    elif (result.verification_result == VerificationOutcome.FAILED
                          and result.versions and candidate.version == result.versions[0]):
                        candidate.verification_status = "FAILED"
                        candidate.verification_message = message
