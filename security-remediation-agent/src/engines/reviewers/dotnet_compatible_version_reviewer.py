"""Review stable same-major NuGet candidates without modifying security fixes."""
import logging

from packaging.version import InvalidVersion, Version
from ...models.remediation_plan import RemediationPlan
from ...tools.ecosystem_manifest_tool import ManifestTool
from .update_triage import add_update_triage
from ..remediation_verification.runner.environment_manager import EnvironmentManager
from ..resolvers.recommendation_resolver.dotnet_recommendation_resolver import (
    DotNetRecommendationResolver,
    NuGetResolutionError,
)

logger = logging.getLogger(__name__)
NUGET_ECOSYSTEMS = frozenset({"nuget", "dotnet"})


class DotNetCompatibleVersionReviewer:
    """Enrich NuGet recommendations with stable same-major candidates.

    Reuse the relationship resolver's outdated report when available, otherwise
    query the registry. Candidate restore verification happens later."""
    def __init__(self, manifest_tool: ManifestTool, resolver=None, additional_updates: bool = False) -> None:
        self.manifest_tool = manifest_tool
        self.resolver = resolver or DotNetRecommendationResolver(manifest_tool=manifest_tool)
        self.additional_updates = additional_updates

    async def review(self, remediation_plan: RemediationPlan, repo: dict[str, str], *,
                     ref: str | None = None) -> RemediationPlan:
        """Find project candidates per manifest and preserve their distinction from restore verification."""
        owner = repo.get("owner")
        repository = repo.get("repo") or repo.get("name")
        nuget_manifest_paths = any(
            package.ecosystem.lower() in NUGET_ECOSYSTEMS
            and bool(package.manifest_path)
            for bundle in remediation_plan.remediation_plan_bundles
            for package in bundle.packages
        )
        if nuget_manifest_paths and (not owner or not repository):
            raise ValueError("Repository owner and name are required for NuGet review")
        nuget_project_paths: set[str] = set()
        nuget_resolver = self.resolver
        for bundle in remediation_plan.remediation_plan_bundles:
            for package in bundle.packages:
                if package.ecosystem.lower() not in NUGET_ECOSYSTEMS:
                    continue
                if package.manifest_path:
                    nuget_project_paths.add(package.manifest_path)
        nuget_notes = []
        for manifest_path in sorted(nuget_project_paths):
            try:
                project_path = await nuget_resolver.resolve_project_path(
                    owner, repository, manifest_path, ref=ref,
                )
                package_names = {
                    recommendation.package
                    for bundle in remediation_plan.remediation_plan_bundles
                    for triage in bundle.packages
                    if triage.ecosystem.lower() in NUGET_ECOSYSTEMS and triage.manifest_path == manifest_path
                    for recommendation in triage.package_upgrade_recommendations
                }
                reports = getattr(self.manifest_tool, "nuget_outdated_reports", {})
                report = reports.get((owner.lower(), repository.lower(), ref, project_path))
                discovered_sdk = EnvironmentManager.runtime_version(repo, "dotnet")
                if report is not None and discovered_sdk:
                    # Cached reports do not record their SDK; do not attribute them
                    # to the discovered runtime. Registry review requires no SDK.
                    logger.info("Ignoring NuGet outdated report without SDK provenance; using registry review (project SDK %s)", discovered_sdk)
                    report = None
                if report is not None:
                    recommendations = self._outdated_candidates(report)
                    if not self.additional_updates:
                        allowed = {name.casefold() for name in package_names}
                        recommendations = {key: value for key, value in recommendations.items()
                                           if key.rsplit(":", 1)[0] in allowed}
                    source = "dotnet outdated"
                else:
                    recommendations = await nuget_resolver.highest_same_major_versions(
                        owner, repository, project_path, ref=ref,
                        package_names=None if self.additional_updates else package_names,
                    )
                    source = "registry fallback"
                self.populate_compatible_versions(
                    remediation_plan, recommendations, manifest_path,
                )
                if self.additional_updates:
                    vulnerable = {name.casefold() for name in package_names}
                    for key, version in sorted(recommendations.items()):
                        name = key.removesuffix(":candidate")
                        if key.endswith(":candidate") and name not in vulnerable:
                            add_update_triage(
                                remediation_plan,
                                lambda t: t.ecosystem.lower() in NUGET_ECOSYSTEMS and t.manifest_path == manifest_path,
                                name, recommendations.get(f"{name}:requested", ""), version,
                            )
                nuget_notes.append(
                    f"{manifest_path}: stable same-major candidates retrieved via {source}; "
                    "not security-verified or restore-tested"
                )
            except (NuGetResolutionError, OSError, ValueError, RuntimeError) as exc:
                logger.warning("NuGet review failed for %s: %s", manifest_path, exc)
                nuget_notes.append(f"{manifest_path}: FAILED: {exc}")
                for bundle in remediation_plan.remediation_plan_bundles:
                    for triage in bundle.packages:
                        if triage.ecosystem.lower() in NUGET_ECOSYSTEMS and triage.manifest_path == manifest_path:
                            for recommendation in triage.package_upgrade_recommendations:
                                recommendation.compatible_review_status = "review_failed"
        for note in nuget_notes:
            logger.info("NuGet reconciliation: %s", note)
        return remediation_plan

    @staticmethod
    def _outdated_candidates(report: dict) -> dict[str, str]:
        """Accept only consistent stable same-major candidates across target frameworks."""
        seen = {}
        for project in report.get("projects", []):
            for framework in project.get("frameworks", []):
                for package in framework.get("topLevelPackages", []):
                    name = package.get("id", "").casefold()
                    current, latest = package.get("resolvedVersion"), package.get("latestVersion")
                    if not name or not current or not latest:
                        continue
                    try:
                        old, new = Version(current), Version(latest)
                    except (InvalidVersion, TypeError):
                        continue
                    if new.is_prerelease or new.is_devrelease or old.major != new.major or new <= old:
                        continue
                    seen.setdefault(name, set()).add((current, latest))
        result = {}
        for name, versions in seen.items():
            if len(versions) == 1:
                current, latest = next(iter(versions))
                result[f"{name}:requested"] = current
                result[f"{name}:candidate"] = latest
        return result

    @staticmethod
    def populate_compatible_versions(
        remediation_plan: RemediationPlan,
        recommendations: dict[str, str],
        manifest_path: str,
    ) -> None:
        logger.info(
            "Resolved %d NuGet candidate(s) for %s", len(recommendations), manifest_path
        )
        for bundle in remediation_plan.remediation_plan_bundles:
            for triage in bundle.packages:
                if triage.ecosystem.lower() not in NUGET_ECOSYSTEMS or triage.manifest_path != manifest_path:
                    continue
                for recommendation in triage.package_upgrade_recommendations:
                    candidate = recommendations.get(f"{recommendation.package.casefold()}:candidate")
                    if candidate:
                        if recommendation.allow_prerelease and candidate not in {
                            c.version for c in recommendation.qualifying_upgrade_versions
                        }:
                            continue  # Preserve the evidence-backed security fallback.
                        triage.compatible_versions[recommendation.package] = candidate
                        recommendation.compatible_review_status = "upgrade_found"
