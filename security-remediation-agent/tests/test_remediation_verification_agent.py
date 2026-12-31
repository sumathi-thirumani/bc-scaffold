import asyncio
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import src.agents.remediation_verification_agent as verification_agent
from src.agents.remediation_verification_agent import RemediationVerificationAgent
from src.engines.remediation_verification.runner.executor import VerificationExecutor
from src.engines.remediation_verification.schemas.candidate_verification_result import (
    CandidateVerificationResult, VerificationOutcome, VerificationReason,
)
from src.models.remediation_plan import RemediationPlan, RemediationPackageBundle
from src.models.security_package_triage import PackageUpgradeRecommendation, SecurityPackageTriage, VerificationState
from src.models.security_remediation_context import WorkflowRunnerContext


def make_plan(*triages):
    return RemediationPlan([RemediationPackageBundle("npm", "default", "high", list(triages))])


def entry(package, path="package.json", ecosystem="npm"):
    recommendation = PackageUpgradeRecommendation(
        package=package, from_version="1.0.0", qualifying_upgrade_versions=["2.0.0"])
    triage = SecurityPackageTriage(
        package=package, ecosystem=ecosystem, manifest_path=path,
        vulnerability_version_range="", vulnerability_fixed_version="",
        package_upgrade_recommendations=[recommendation], verification=VerificationState(verified_versions={package: "stale"}))
    return recommendation, triage


def result(number, package, status, *, version=None, note=None):
    return CandidateVerificationResult(
        number=number, package=package, versions=["2.0.0"], qualifying_versions=["2.0.0"],
        current_version="1.0.0", verification_result=status, verified_version=version,
        verification_notes=note,
    )


def test_agent_dispatches_one_manifest_and_publishes_only_verified_results():
    first, triage = entry("a")
    second = PackageUpgradeRecommendation(
        package="b", from_version="1.0.0", qualifying_upgrade_versions=["2.0.0"])
    triage.package_upgrade_recommendations.append(second)
    triage.verified_versions["b"] = "stale"
    executor = NS(execute=AsyncMock(return_value={
        "baseline": {"status": "passed"},
        "candidate_results": [
            result(1, "a", VerificationOutcome.VERIFIED, version="2.0.0"),
            result(2, "b", VerificationOutcome.FAILED, note="resolution failed"),
        ],
    }))
    agent = RemediationVerificationAgent(manifest_tool=NS(), executor=executor)
    plan = make_plan(triage)

    assert asyncio.run(agent.verify(plan, {"owner": "o", "name": "r"}, ref="feature")) is plan
    assert executor.execute.await_count == 1
    assert len(executor.execute.await_args.kwargs["entries"]) == 2
    assert executor.execute.await_args.kwargs["ref"] == "feature"
    assert triage.verified_versions == {"a": "2.0.0", "b": None}
    assert first.qualifying_upgrade_versions[0].isVerified
    assert second.qualifying_upgrade_versions[0].verification_status == "FAILED"
    assert "resolution failed" in triage.combined_notes


def test_default_agent_uses_environment_managed_executor():
    assert isinstance(RemediationVerificationAgent(manifest_tool=NS()).executor, VerificationExecutor)


def test_manifest_fetch_failure_isolated_from_other_manifests():
    bad_rec, bad = entry("a", "bad/package.json")
    good_rec, good = entry("b", "good/package.json")

    async def execute(**kwargs):
        if kwargs["manifest"].startswith("bad"):
            raise RuntimeError("GitHub 502")
        return {"baseline": {"status": "passed"},
                "candidate_results": [result(1, "b", VerificationOutcome.VERIFIED, version="2.0.0")]}

    agent = RemediationVerificationAgent(manifest_tool=NS(), executor=NS(execute=execute))
    asyncio.run(agent.verify(make_plan(bad, good), {"owner": "o", "name": "r"}))
    assert bad.verified_versions["a"] is None
    assert not bad_rec.qualifying_upgrade_versions[0].isVerified
    assert "GitHub 502" in bad.combined_notes
    assert good.verified_versions["b"] == "2.0.0"
    assert good_rec.qualifying_upgrade_versions[0].isVerified


def test_project_python_is_passed_to_executor():
    _, triage = entry("django", "requirements.txt", "pip")
    context = [WorkflowRunnerContext(ecosystem="python", version_detected="3.10")]
    executor = NS(execute=AsyncMock(return_value={
        "baseline": {"status": "passed"}, "candidate_results": []}))
    asyncio.run(RemediationVerificationAgent(manifest_tool=NS(), executor=executor).verify(
        make_plan(triage), {"owner": "o", "name": "r", "runner_context": context}))
    assert executor.execute.await_args.kwargs["runner_context"] == context


def test_timeout_does_not_verify_candidate_or_retain_stale_result():
    recommendation, triage = entry("a")
    timeout = result(1, "a", VerificationOutcome.NOT_VERIFIED, note="Verification timed out")
    timeout.verification_reason = VerificationReason.EXECUTION_ERROR
    timeout.version_attempts = [{"version": "2.0.0", "status": "timeout"}]
    executor = NS(execute=AsyncMock(return_value={
        "baseline": {"status": "passed"}, "candidate_results": [timeout]}))
    asyncio.run(RemediationVerificationAgent(manifest_tool=NS(), executor=executor).verify(
        make_plan(triage), {"owner": "o", "name": "r"}))
    assert triage.verified_versions["a"] is None
    assert not recommendation.qualifying_upgrade_versions[0].isVerified
    assert recommendation.qualifying_upgrade_versions[0].verification_status == "NOT VERIFIED"


def test_agent_deadline_skips_remaining_manifests_and_keeps_completed_results(monkeypatch):
    first, first_triage = entry("a", "first/package.json")
    second, second_triage = entry("b", "second/package.json")
    clock = iter([0.0, 1.0, 1801.0])
    monkeypatch.setattr(verification_agent, "time", NS(monotonic=lambda: next(clock)))
    monkeypatch.delenv("SECURITY_REMEDIATION_VERIFICATION_TIMEOUT", raising=False)
    executor = NS(execute=AsyncMock(return_value={
        "baseline": {"status": "passed"},
        "candidate_results": [result(1, "a", VerificationOutcome.VERIFIED, version="2.0.0")],
    }))
    asyncio.run(RemediationVerificationAgent(manifest_tool=NS(), executor=executor).verify(
        make_plan(first_triage, second_triage), {"owner": "o", "name": "r"}))
    assert executor.execute.await_count == 1
    assert executor.execute.await_args.kwargs["deadline"] == 1800.0
    assert first.qualifying_upgrade_versions[0].isVerified
    assert first_triage.verified_versions["a"] == "2.0.0"
    assert not second.qualifying_upgrade_versions[0].isVerified
    assert second_triage.verified_versions["b"] is None
    assert "timed out before this manifest" in second_triage.combined_notes
