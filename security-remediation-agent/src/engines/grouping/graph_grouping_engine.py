"""Group related findings using the dependency evidence already collected."""

from collections import defaultdict

from packaging.utils import canonicalize_name

from ...models.remediation_plan import RemediationPackageBundle
from .default_grouping_engine import DefaultGroupingEngine


class GraphGroupingEngine:
    """Group findings linked by a package or dependency path in one manifest."""

    @staticmethod
    def group_packages(triage_items):
        # Import here so the default grouping remains available if loading fails.
        import networkx as nx

        graph = nx.Graph()
        owners = {}
        for index, item in enumerate(triage_items):
            graph.add_node(index)
            ecosystem = (item.ecosystem or "unknown").lower()
            manifest = item.manifest_path or ""
            normalize = canonicalize_name if ecosystem in {"python", "pypi", "pip", "poetry", "uv"} else str.casefold
            names = {item.package}
            names.update(recommendation.package for recommendation in item.package_upgrade_recommendations)
            for occurrence in item.transitive_dependency_occurrences:
                names.add(occurrence.package)
                names.update(source.package for source in occurrence.introducers)
                for path in occurrence.paths:
                    names.update(source.package for source in path)
            for name in sorted(name for name in names if name):
                key = (ecosystem, manifest, normalize(name))
                if key in owners:
                    graph.add_edge(index, owners[key])
                else:
                    owners[key] = index

        # Optional updates must accompany an existing security group for their
        # manifest. Attach each to one such group without joining unrelated groups.
        security_by_manifest = defaultdict(list)
        for index, item in enumerate(triage_items):
            if not item.is_update:
                security_by_manifest[((item.ecosystem or "unknown").lower(), item.manifest_path or "")].append(index)
        for component in list(nx.connected_components(graph)):
            if all(triage_items[index].is_update for index in component):
                index = min(component)
                item = triage_items[index]
                matches = security_by_manifest[((item.ecosystem or "unknown").lower(), item.manifest_path or "")]
                if matches:
                    graph.add_edge(index, matches[0])

        bundles = []
        singletons_by_manifest = defaultdict(list)
        for component in sorted(nx.connected_components(graph), key=min):
            items = [triage_items[index] for index in sorted(component)]
            ecosystem = (items[0].ecosystem or "unknown").lower()
            if len(items) == 1:
                singletons_by_manifest[(ecosystem, items[0].manifest_path or "")].extend(items)
                continue
            label = min((item.package for item in items if not item.is_update), default=items[0].package, key=str.casefold)
            bundles.append(RemediationPackageBundle(
                ecosystem=ecosystem, groupName=f"{ecosystem}/dependencies/{label}",
                severity=DefaultGroupingEngine.bundle_severity(items), packages=items,
            ))
        for items in singletons_by_manifest.values():
            bundles.extend(DefaultGroupingEngine.group_packages(items))
        return bundles
