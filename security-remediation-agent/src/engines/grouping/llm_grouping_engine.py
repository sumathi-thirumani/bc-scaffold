"""LLM-assisted grouping used when a repository has no Renovate configuration."""
import logging

from ...agents.llm.grouping_recommendation_agent import GroupingRecommendationAgent
from ...models.remediation_plan import RemeditionPackageBundle
from ...models.security_package_triage import SecurityPackageTriage
from .default_grouping_engine import DefaultGroupingEngine
from .target_partition import partition_finding

logger = logging.getLogger(__name__)


class LlmGroupingEngine:
    """Group findings by the LLM-recommended groups of their upgrade targets."""

    @staticmethod
    def _targets(package: SecurityPackageTriage) -> list[str]:
        """Upgrade targets as the recommender sees them: direct package plus parent upgrades."""
        names = [] if package.istransitive else [package.package]
        names.extend(rec.package for rec in package.package_upgrade_recommendations)
        if not names and package.istransitive:
            names.extend(parent.package for occurrence in package.transitive_dependency_occurrences
                         for parent in occurrence.introducers)
        return [name for name in names if name]

    @classmethod
    async def group_packages(
        cls, triage_items: list[SecurityPackageTriage], recommender: GroupingRecommendationAgent,
    ) -> list[RemeditionPackageBundle]:
        recommendations = await recommender.recommend(triage_items)
        group_of: dict[str, str] = {}
        for group in recommendations.groups:
            for name in group.packages:
                group_of.setdefault(name, group.name)

        grouped: dict[tuple[str, str], list[SecurityPackageTriage]] = {}
        ungrouped: list[SecurityPackageTriage] = []
        for package in triage_items:
            ecosystem = package.ecosystem.lower() or "unknown"
            names = {recommender.normalize_package_name(ecosystem, name): name for name in cls._targets(package)}
            lookup = {recommender.normalize_package_name(ecosystem, name): group
                      for name, group in group_of.items()}
            groups = {}
            for key, target in names.items():
                groups.setdefault(lookup.get(key), set()).add(target)
            if not groups:
                groups[None] = {package.package}
            for name, targets in groups.items():
                view = package if len(groups) == 1 else partition_finding(package, targets)
                if name is None:
                    ungrouped.append(view)
                else:
                    grouped.setdefault((ecosystem, name), []).append(view)

        bundles = [RemeditionPackageBundle(
            ecosystem=ecosystem, groupName=name,
            severity=DefaultGroupingEngine.bundle_severity(members),
            packages=sorted(members, key=lambda item: (item.package.casefold(), item.manifest_path or "")),
        ) for (ecosystem, name), members in sorted(grouped.items())]
        # Targets the model never grouped get the standard default grouping.
        return bundles + DefaultGroupingEngine.group_packages(ungrouped)
