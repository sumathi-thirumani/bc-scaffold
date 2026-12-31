import asyncio

from src.agents.remediation_verification_agent import RemediationVerificationAgent
from types import SimpleNamespace

from src.engines.remediation_verification.manifest_snapshot import collect_manifest_file
from src.engines.remediation_verification.verification_engine_factory import VerificationEngineFactory
from src.models.security_package_triage import PackageUpgradeRecommendation, SecurityPackageTriage


def _triage():
    recommendation = PackageUpgradeRecommendation(
        package="shared", from_version="1.0.0", qualifying_upgrade_versions=["1.2.0"]
    )
    return SecurityPackageTriage(
        package="leaf", ecosystem="npm", istransitive=True, manifest_path="package.json",
        vulnerability_version_range="<1.2.0", vulnerability_fixed_version="1.2.0",
        package_upgrade_recommendations=[recommendation],
    )


def test_agent_records_shared_baseline_note_once():
    triage = _triage()
    recommendation = triage.package_upgrade_recommendations[0]
    entries = [(SimpleNamespace(severity="high"), triage, recommendation)] * 2
    RemediationVerificationAgent._publish(
        entries, {"baseline": {"status": "failed", "stderr": "existing conflict"}})
    assert triage.combined_notes.count("existing conflict") == 1


def test_shared_baseline_note_is_available_on_each_package():
    first, second = _triage(), _triage()
    bundle = SimpleNamespace(severity="high")
    entries = [(bundle, triage, triage.package_upgrade_recommendations[0])
               for triage in (first, second)]
    RemediationVerificationAgent._publish(
        entries, {"baseline": {"status": "timeout", "stderr": "baseline timed out"}})
    assert "baseline timed out" in first.combined_notes
    assert "baseline timed out" in second.combined_notes


def test_npm_aliases_use_same_adapter():
    class Tool:
        async def get(self, owner, name, path, branch):
            return '{"dependencies": {}}' if path == "package.json" else None

    for ecosystem in ("npm", "npm_and_yarn"):
        engine = asyncio.run(VerificationEngineFactory().create(
            ecosystem, manifest="package.json", entries=[], repo={}, ref="main", manifest_tool=Tool()))
        assert type(engine).__name__ == "NpmVerificationEngine"


def test_workspace_lock_collection_prefers_yarn_when_declared():
    class Tool:
        async def get(self, owner, name, path, branch):
            return {"package.json": '{"packageManager":"yarn@1.22.22"}',
                    "package-lock.json": "{}", "yarn.lock": "# yarn lockfile v1"}.get(path)

    manifest = asyncio.run(collect_manifest_file(Tool(), "owner", "repo", "main", "npm", "package.json"))
    assert manifest.lock_path == "yarn.lock"
