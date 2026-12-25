"""Redact credentials in verification diagnostics."""

import re

from ..schemas.candidate_verification_result import VerificationReason


def classify_failure(text):
    """Classify recognizable resolution conflicts without guessing on other errors."""
    if re.search(r"(?i)\b(?:ERESOLVE|NU1107|NU1605|NU1608|ResolutionImpossible)\b|"
                 r"version solving failed|cannot resolve (?:the )?dependencies|"
                 r"dependencies could not be resolved", text or ""):
        return VerificationReason.DEPENDENCY_CONFLICT
    return VerificationReason.EXECUTION_ERROR


def redact_diagnostic(text):
    text = re.sub(r"(?i)(https?://)[^\s/@]+:[^\s/@]+@", r"\1[REDACTED]@", text)
    text = re.sub(r"(?i)([?&](?:token|access_token|auth|api[_-]?key)=)[^\s&]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?im)(authorization\s*:\s*)[^\r\n]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(\bbearer\s+)[^\s]+", r"\1[REDACTED]", text)
    return re.sub(r"(?i)((?:_authToken|_password|token|password)\s*[:=]\s*)([^\s]+)",
                  r"\1[REDACTED]", text)
