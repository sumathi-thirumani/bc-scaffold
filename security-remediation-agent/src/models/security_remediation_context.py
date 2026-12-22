
from dataclasses import dataclass, field

from .security_remediation_constants import SecurityRemediationConstants

@dataclass
class VulnerabilitySummary:
    """Count normalized vulnerability severities for the run summary."""
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    others: int = 0

@dataclass
class SecurityRemediationContext:
    """Accumulate collection and remediation totals for the pipeline and final report."""
    total_vulnerabilities: int = 0
    total_code_scanning_alerts: int = 0
    total_reviewed_prs: int = 0
    total_ignored_prs: int = 0
    total_remediation_prs: int = 0
    vulnerabilities_summary: VulnerabilitySummary = field(default_factory=VulnerabilitySummary)
    runner_context: list["WorkflowRunnerContext"] = field(default_factory=list)

@dataclass
class WorkflowRunnerContext:
    ecosystem: str = ""
    version_detected: str = ""
    version_locked: str = ""
    version_declared: str = ""


def runner_context_from_environment(env):
    """Record the version used per ecosystem and what the project itself declares (constraint or pin)."""
    result = []
    for ecosystem, key in SecurityRemediationConstants.RUNNER_CONTEXT_ENV_VARS:
        used = env.get(key, '').strip()
        if used:
            result.append(WorkflowRunnerContext(ecosystem=ecosystem, version_detected=used,
                                                version_declared=env.get(f'{key}_DECLARED', '').strip()))
    return result

@dataclass
class RepositoryContext:
    """Carry repository identity, selected ref and discovered security-feature state.

    The ref selects files throughout the run; callers may override the repository
    default branch without changing its ownership or feature metadata."""
    owner: str
    repo: str
    description: str = ""
    ref: str = "main"
    isPrivate: bool = False
    dependabotEnabled: bool = False
    codeScanningEnabled: bool = False
    renovateIntegrationEnabled: bool = False
    security_remediation_context: SecurityRemediationContext = field(default_factory=SecurityRemediationContext)
    runner_context: list[WorkflowRunnerContext] = field(default_factory=list)
