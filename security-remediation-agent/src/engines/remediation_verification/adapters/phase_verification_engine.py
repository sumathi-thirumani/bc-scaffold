"""Shared phase ordering and retry policy."""

import logging
import os

from ..schemas.candidate_verification_result import VerificationOutcome
from .candidate_retry import verify_with_retries

logger = logging.getLogger(__name__)


class VerificationLimitReached(Exception):
    """The manifest's candidate command budget is exhausted."""


class PhaseVerificationEngine:
    """Run patch, minor, and major phases while retaining accepted candidates."""

    retry_phases = frozenset()

    def verify(self, bundles, environment, verification_command):
        raw_limit = os.environ.get("SECURITY_REMEDIATION_MAX_VERIFICATION_COMMANDS", "25")
        try:
            self._command_limit = int(raw_limit)
            if self._command_limit <= 0:
                raise ValueError
        except ValueError as error:
            raise ValueError("SECURITY_REMEDIATION_MAX_VERIFICATION_COMMANDS must be a positive integer") from error
        self._commands_used = 0
        accepted = {}
        phases = [self._verify_phase(bundles, environment, verification_command, phase, accepted)
                  for phase in ("patch", "minor", "major")]
        return [next((result for result in items
                      if result.verification_result != VerificationOutcome.NOT_ATTEMPTED),
                     next((result for result in items if result.verification_notes and
                           "verification command limit" in result.verification_notes),
                          next((result for result in items if result.verification_reason), items[-1])))
                for items in zip(*phases, strict=True)]

    def consume_verification_command(self):
        if self._commands_used >= self._command_limit:
            raise VerificationLimitReached(f"Candidate verification command limit ({self._command_limit}) reached.")
        self._commands_used += 1
        logger.info("Candidate verification command: %d/%d", self._commands_used, self._command_limit)

    def verification_limit_reached(self):
        return self._commands_used >= self._command_limit

    def _verify_phase(self, bundles, environment, verification_command, phase, accepted):
        if phase in self.retry_phases:
            return verify_with_retries(self, bundles, environment, verification_command, phase, accepted)
        return self._verify_phase_base(bundles, environment, verification_command, phase, accepted)
