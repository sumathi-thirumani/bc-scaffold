"""Shared phase ordering and retry policy."""

import logging

from ..schemas.candidate_verification_result import VerificationOutcome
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
        if phase in self.retry_phases:
            return verify_with_retries(self, bundles, environment, verification_command, phase, accepted)
        return self._verify_phase_base(bundles, environment, verification_command, phase, accepted)
