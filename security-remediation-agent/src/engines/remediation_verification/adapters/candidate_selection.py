"""Select candidate versions for remediation verification."""

import logging

from packaging.version import Version as PythonVersion
from packaging.utils import canonicalize_name
from semantic_version import Version as SemVersion

from ..schemas.ranked_package import RankedPackage, VerificationBundle

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1}
NODE_ECOSYSTEMS = {"npm", "npm_and_yarn", "yarn", "pnpm"}
PYTHON_ECOSYSTEMS = {"pip", "pypi", "python", "poetry", "uv"}
DOTNET_ECOSYSTEMS = {"nuget", "dotnet"}
logger = logging.getLogger(__name__)


def _severity_rank(severity):
    return SEVERITY_ORDER.get((severity or "").lower(), 0)


def _package_key(package, ecosystem):
    """Identify equivalent package names within an ecosystem."""
    kind = ecosystem.lower()
    if kind in PYTHON_ECOSYSTEMS:
        return "python", canonicalize_name(package)
    if kind in NODE_ECOSYSTEMS:
        return "node", package.casefold()
    if kind in DOTNET_ECOSYSTEMS:
        return "dotnet", package.casefold()
    return kind, package.casefold()


def parse_candidate_version(version: str, ecosystem: str):
    """Parse npm/Yarn versions as SemVer and Python versions using PEP 440."""
    if ecosystem.lower() in NODE_ECOSYSTEMS:
        return SemVersion(version.removeprefix("v").removeprefix("V"))
    return PythonVersion(version)


def _sorted_versions(versions, ecosystem, *, reverse=False):
    """Skip invalid values rather than aborting every package in a manifest."""
    valid = []
    for version in versions:
        if not version:
            continue
        try:
            parsed = parse_candidate_version(version, ecosystem)
        except (TypeError, ValueError):
            logger.warning("Skipping invalid %s candidate version: %r", ecosystem, version)
            continue
        valid.append((parsed, version))
    return [version for _, version in sorted(valid, key=lambda item: item[0], reverse=reverse)]


def order_plans_by_severity(plans):
    """Return remediation plan bundles in descending severity order.

    Unknown or missing severities follow recognized severities; ties retain
    their input order.
    """
    return sorted(plans, key=lambda plan: _severity_rank(plan.severity), reverse=True)


def ranked_candidate_versions(recommendation, compatible_version: str, ecosystem: str = "npm") -> list[str]:
    """Return the highest fix, descending minimum/compatible versions, and current version.

    Missing values and duplicate versions are omitted. The recommendation's
    from_version is the current version of the package being upgraded.
    """
    middle = _sorted_versions((recommendation.minimum_patched_version, compatible_version), ecosystem, reverse=True)
    highest = _sorted_versions([recommendation.highest_stable_version], ecosystem)
    current = _sorted_versions([recommendation.from_version], ecosystem)
    versions = [*highest, *middle, *current]
    return list(dict.fromkeys(versions))


def ordered_entries(entries):
    """Order source entries by bundle severity and then package severity."""
    grouped = {}
    for bundle, triage, recommendation in entries:
        key = id(bundle)
        grouped.setdefault(key, (bundle, []))[1].append((triage, recommendation))
    return [(bundle, triage, recommendation)
            for bundle, recommendations in sorted(
                grouped.values(), key=lambda item: _severity_rank(item[0].severity),
                reverse=True)
            for triage, recommendation in sorted(
                recommendations, key=lambda item: _severity_rank(item[0].severity),
                reverse=True)]


def rank_entries(entries) -> list[VerificationBundle]:
    """Consolidate each manifest's recommendations into unique ranked packages."""
    entries = ordered_entries(entries)
    packages = {}
    result = []
    for number, (bundle, triage, recommendation) in enumerate(entries, start=1):
        key = _package_key(recommendation.package, triage.ecosystem)
        versions = ranked_candidate_versions(recommendation, triage.compatible_version(recommendation.package), triage.ecosystem)
        qualifying = {candidate.version for candidate in recommendation.qualifying_upgrade_versions}
        if key not in packages:
            target_bundle = next((item for source, item in result if source is bundle), None)
            if target_bundle is None:
                target_bundle = VerificationBundle(group=bundle.groupName, severity=bundle.severity,
                    severity_number=_severity_rank(bundle.severity), ranked_packages=[])
                result.append((bundle, target_bundle))
            package = RankedPackage(number=number, package=recommendation.package,
                versions=[], current_version=recommendation.from_version, recommendation_numbers=[])
            target_bundle.ranked_packages.append(package)
            packages[key] = (package, triage.ecosystem, qualifying)
        package, ecosystem, common = packages[key]
        package.recommendation_numbers.append(number)
        package.versions.extend(version for version in versions if version not in package.versions)
        if not package.current_version and recommendation.from_version:
            package.current_version = recommendation.from_version
        packages[key] = (package, ecosystem, common & qualifying)

    for package, ecosystem, common in packages.values():
        package.qualifying_versions = _sorted_versions(common, ecosystem)
        candidates = _sorted_versions(set(package.versions), ecosystem, reverse=True)
        qualifying_candidates = [version for version in candidates if version in common]
        if not qualifying_candidates and package.qualifying_versions:
            qualifying_candidates = [package.qualifying_versions[-1]]
        other_candidates = [version for version in candidates if version not in common and version != package.current_version]
        package.versions = qualifying_candidates + other_candidates
        if package.current_version in candidates and package.current_version not in package.versions:
            package.versions.append(package.current_version)
    return [bundle for _, bundle in result]


def rank(plans) -> list[VerificationBundle]:
    """Rank recommendations within bundles in descending severity order."""
    return rank_entries(
        (bundle, triage, recommendation)
        for bundle in plans
        for triage in bundle.packages
        for recommendation in triage.package_upgrade_recommendations
    )
