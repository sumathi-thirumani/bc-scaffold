import pytest
import asyncio
from types import SimpleNamespace
from src.engines.package_recommendation_resolver import PackageRecommendationResolver
from src.engines.resolvers.recommendation_resolver_factory import (
    NuGetParentResolution,
    NuGetParentVersionResolver,
)
from src.models.security_package_triage import SecurityPackageTriage, TransistiveSourcePackage


class _Resolver(NuGetParentVersionResolver):
    def __init__(self, resolution):
        self._resolution = resolution

    async def resolve(self, *args, **kwargs):
        return self._resolution


def _triage():
    return SecurityPackageTriage(
        package="Vuln", vulnerablility_version_range="<2.0.0",
        vulnerablility_fixed_version="2.0.0", ecosystem="nuget",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["manual_remediation", "metadata_unavailable"])
async def test_unresolved_parent_yields_no_recommendation_but_records_action(action):
    introducer = TransistiveSourcePackage(package="App.Lib", version="1.0.0")
    resolution = NuGetParentResolution(candidate_version=None, action=action, reason="why")

    recommendation = await PackageRecommendationResolver._resolve_parent_recommendation(
        _triage(), "App.Lib", "1.0.0", _Resolver(resolution), introducer=introducer,
    )

    assert recommendation is None
    assert introducer.recommendation_action == action
    assert introducer.recommended_version is None


@pytest.mark.asyncio
async def test_direct_package_without_pr_uses_registry_versions_in_current_major():
    class Npm:
        async def get(self, package):
            return {"versions": {v: {} for v in ["0.28.1", "0.33.0", "0.34.0", "0.35.0", "1.20.0"]}}

    alerts = [SimpleNamespace(first_patched="0.34.0", vulnerable_range="<0.34.0"),
              SimpleNamespace(first_patched="1.20.0", vulnerable_range=">=1.0.0, <1.20.0")]
    triage = SecurityPackageTriage(
        package="axios", vulnerablility_version_range="<1.20.0", vulnerablility_fixed_version="1.20.0",
        current_version="0.28.1", ecosystem="npm", vulnerabilities=alerts,
    )
    resolver = PackageRecommendationResolver(SimpleNamespace(npm_metadata=Npm()))

    await resolver.populate_remediation_version(triage, {})

    [recommendation] = triage.package_upgrade_recommendations
    assert recommendation.requires_verification
    assert [c.version for c in recommendation.qualifying_upgrade_versions] == ["0.34.0", "0.35.0", "1.20.0"]
    assert triage.compatible_version("axios") == "0.34.0"


@pytest.mark.asyncio
async def test_direct_package_with_pr_is_widened_with_registry_versions():
    from src.models.security_package_triage import PackageUpgradeRecommendation

    class Npm:
        async def get(self, package):
            return {"versions": {v: {} for v in ["0.28.1", "0.34.0", "0.35.0", "1.20.0"]}}

    triage = SecurityPackageTriage(
        package="axios", vulnerablility_version_range="<1.20.0", vulnerablility_fixed_version="1.20.0",
        current_version="0.28.1", ecosystem="npm",
        vulnerabilities=[SimpleNamespace(first_patched="0.34.0", vulnerable_range="<0.34.0"),
                         SimpleNamespace(first_patched="1.20.0", vulnerable_range=">=1.0.0, <1.20.0")],
        package_upgrade_recommendations=[PackageUpgradeRecommendation(
            package="axios", from_version="0.28.1", qualifying_upgrade_versions=["1.20.0"],
            source="dependabot_pr", pr_number=7)],
    )
    await PackageRecommendationResolver(SimpleNamespace(npm_metadata=Npm()))._populate_registry_recommendation(triage)

    [recommendation] = triage.package_upgrade_recommendations
    assert recommendation.pr_number == 7
    assert [c.version for c in recommendation.qualifying_upgrade_versions] == ["0.34.0", "0.35.0", "1.20.0"]
    assert triage.compatible_version("axios") == "0.34.0"


def test_direct_django_candidate_must_avoid_all_reported_ranges():
    class PyPI:
        async def list_versions_descending(self, name):
            return ["6.1.4", "5.2.17", "5.2.16", "4.2.26"]

    triage = SecurityPackageTriage(
        package="Django", ecosystem="pip", current_version="4.1.13",
        vulnerablility_version_range="<5.2.17 || <4.2.26", vulnerablility_fixed_version="5.2.17",
        vulnerabilities=[SimpleNamespace(first_patched="5.2.17", vulnerable_range="<5.2.17"),
                         SimpleNamespace(first_patched="4.2.26", vulnerable_range="<4.2.26")],
    )
    resolver = PackageRecommendationResolver(SimpleNamespace(pypi_metadata=PyPI()))
    asyncio.run(resolver._populate_registry_recommendation(triage))
    assert [c.version for c in triage.package_upgrade_recommendations[0].qualifying_upgrade_versions] == ["5.2.17", "6.1.4"]


def test_candidate_can_be_safe_on_older_backported_release():
    triage = SecurityPackageTriage(
        package="example", ecosystem="npm", vulnerablility_version_range="",
        vulnerablility_fixed_version="3.2.0", vulnerabilities=[
            SimpleNamespace(vulnerable_range=">=1.0.0, <1.5.0", first_patched="1.5.0"),
            SimpleNamespace(vulnerable_range=">=3.0.0, <3.2.0", first_patched="3.2.0"),
        ])
    assert PackageRecommendationResolver._outside_all_advisories(triage, "1.5.0")
    assert not PackageRecommendationResolver._outside_all_advisories(triage, "3.1.0")


def test_direct_package_also_checks_nested_parent(monkeypatch):
    from src.models.security_package_triage import PackageUpgradeRecommendation, TransistiveOccurances

    class Factory:
        async def load(self, *args, **kwargs):
            return object()

    resolver = PackageRecommendationResolver(Factory())
    direct = PackageUpgradeRecommendation(package="axios", from_version="0.27.2", qualifying_upgrade_versions=["0.34.0"])
    parent = PackageUpgradeRecommendation(package="vue-axios", from_version="1.0.0", qualifying_upgrade_versions=["2.0.0"])
    monkeypatch.setattr(resolver, "_populate_direct_recommendations", lambda triage, _: setattr(triage, "package_upgrade_recommendations", [direct]))
    async def registry(_):
        pass
    async def resolve_parent(triage, name, current, version_resolver, **kwargs):
        assert name == "vue-axios"
        return parent
    monkeypatch.setattr(resolver, "_populate_registry_recommendation", registry)
    monkeypatch.setattr(resolver, "_resolve_parent_recommendation", resolve_parent)
    triage = SecurityPackageTriage(package="axios", ecosystem="npm", current_version="0.27.2", vulnerablility_version_range="<0.34.0",
        vulnerablility_fixed_version="0.34.0", manifest_path="web/package-lock.json",
        transitive_dependency_occurrences=[TransistiveOccurances(package="axios", version="0.27.2",
            introducers=[TransistiveSourcePackage(package="vue-axios", version="1.0.0")])])
    asyncio.run(resolver.populate_remediation_version(triage, {}, owner="o", repo="r", ref="branch"))
    assert [item.package for item in triage.package_upgrade_recommendations] == ["axios", "vue-axios"]


def test_latest_versions_include_direct_and_parent_and_skip_prereleases():
    from src.models.security_package_triage import TransistiveOccurances
    class Npm:
        async def get(self, name):
            return {"versions": {"1.0.0": {}, "2.0.0": {}, "3.0.0-beta.1": {}}}
    triage = SecurityPackageTriage(package="axios", ecosystem="npm", vulnerablility_version_range="<1",
        vulnerablility_fixed_version="1", transitive_dependency_occurrences=[
            TransistiveOccurances(package="axios", version="0.9.0", introducers=[
                TransistiveSourcePackage(package="vue-axios", version="1.0.0")])])
    asyncio.run(PackageRecommendationResolver(SimpleNamespace(npm_metadata=Npm()))._populate_latest_versions(triage))
    assert triage.latest_versions == {"axios": "2.0.0", "vue-axios": "2.0.0"}


@pytest.mark.asyncio
async def test_resolved_parent_records_version_and_derives_compatible_version():
    introducer = TransistiveSourcePackage(package="App.Lib", version="1.0.0")
    resolution = NuGetParentResolution(
        candidate_version="1.2.0", qualifying_upgrade_versions=["1.2.0", "1.3.0"],
    )

    recommendation = await PackageRecommendationResolver._resolve_parent_recommendation(
        _triage(), "App.Lib", "1.0.0", _Resolver(resolution), introducer=introducer,
    )

    assert recommendation.default_compatible_version == "1.2.0"
    assert recommendation.requires_verification
    assert introducer.recommendation_action == "upgrade_parent"
    assert introducer.recommended_version == "1.2.0"
