"""Shared phase ordering and retry policy."""

import logging

from ..runner.environment_manager import deadline_expired
from ..schemas.candidate_verification_result import CandidateVerificationResult, VerificationOutcome, VerificationReason
from .candidate_retry import verify_with_retries

logger = logging.getLogger(__name__)


class PhaseVerificationEngine:
    """Run patch, minor, and major phases while retaining accepted candidates."""

    retry_phases = frozenset()

    def verify(self, bundles, environment, verification_command):
        self._commands_used = 0
        accepted = {}
        phases = [self._verify_phase(bundles, environment, verification_command, phase, accepted)
                  for phase in ("patch", "minor", "major")]
        results = [next((result for result in items
                      if result.verification_result != VerificationOutcome.NOT_ATTEMPTED),
                     next((result for result in items if result.verification_reason), items[-1]))
                for items in zip(*phases, strict=True)]
        logger.info("Candidate verification complete: resolution_attempts=%d recommendations=%d",
                    self._commands_used, len(results))
        return results

    def record_verification_attempt(self):
        self._commands_used += 1
        logger.info("Candidate resolution attempt completed: %d", self._commands_used)

    def _verify_phase(self, bundles, environment, verification_command, phase, accepted):
        if deadline_expired(environment):
            return [
                CandidateVerificationResult(
                    number=package.number, package=package.package, versions=package.versions,
                    qualifying_versions=package.qualifying_versions, current_version=package.current_version,
                    verification_result=VerificationOutcome.NOT_ATTEMPTED,
                    verification_reason=VerificationReason.EXECUTION_ERROR,
                    verification_notes="Verification timed out before this phase could be attempted.",
                )
                for bundle in bundles for package in bundle.ranked_packages
            ]
        if phase in self.retry_phases:
            return verify_with_retries(self, bundles, environment, verification_command, phase, accepted)
        return self._verify_phase_base(bundles, environment, verification_command, phase, accepted)
