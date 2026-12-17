"""Partition one finding by its upgrade targets while retaining advisory evidence."""
from copy import copy


def partition_finding(finding, targets):
    """Make a group-local view; recommendation objects remain shared for verification."""
    names = {name.casefold() for name in targets}
    result = copy(finding)
    result.package_upgrade_recommendations = [r for r in finding.package_upgrade_recommendations
                                              if r.package.casefold() in names]
    result.istransitive = finding.istransitive or finding.package.casefold() not in names
    result.transitive_dependency_occurrences = []
    for occurrence in finding.transitive_dependency_occurrences:
        parents = [parent for parent in occurrence.introducers if parent.package.casefold() in names]
        if parents:
            narrowed = copy(occurrence)
            narrowed.introducers = parents
            narrowed.paths = [path for path in getattr(occurrence, "paths", [])
                              if path and path[0].package.casefold() in names]
            result.transitive_dependency_occurrences.append(narrowed)
        elif not occurrence.introducers and finding.package.casefold() in names:
            result.transitive_dependency_occurrences.append(occurrence)
    return result
