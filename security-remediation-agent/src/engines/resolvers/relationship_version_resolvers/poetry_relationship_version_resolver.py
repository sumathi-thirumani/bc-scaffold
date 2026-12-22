"""Resolve Poetry dependency paths from the lockfile alone.

Every locked package lists its own dependencies, so requirers are found by reversing
those edges. Each locked version of a package is its own node: an edge points at the
locked versions its constraint allows (``poetry-core`` constraint matching), and edges
or declarations whose python markers are false for the project Python are skipped.
Edges that cannot be pinned to one version are attached to every candidate and the
occurrence is flagged ``ambiguous``. Non-python markers and extras are not evaluated.
"""

from __future__ import annotations

import logging
import os
import re
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from poetry.core.constraints.version import Version, parse_constraint
from poetry.core.version.markers import parse_marker

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

logger = logging.getLogger(__name__)

# Names are only used for lookups, but invalid ones are still ignored.
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
MAX_PATHS_PER_TARGET = 200
MAX_EXPANSIONS_PER_TARGET = 100_000

Node = tuple[str, str | None]


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _declaration(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        extras = value.get("extras", [])
        return {
            "version": value.get("version", "*"),
            "markers": value.get("markers") or value.get("marker"),
            "python": value.get("python"),
            "extras": sorted(extras) if isinstance(extras, list) else [],
        }
    if isinstance(value, str):
        return {"version": value, "markers": None, "python": None, "extras": []}
    raise ValueError(f"Unsupported dependency declaration: {value!r}")


def direct_declarations(project: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Collect every declared dependency (all groups and extras) by normalized name."""
    roots: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def add_requirements(requirements: Iterable[Any], origin: str) -> None:
        for requirement in requirements:
            if not isinstance(requirement, str):
                continue  # PEP 735 include-group entries; all groups are read anyway
            try:
                parsed = Requirement(requirement)
            except InvalidRequirement as error:
                logger.warning("Skipping requirement in %s: %s", origin, error)
                continue
            roots[normalize(parsed.name)].append({
                "version": str(parsed.specifier) or "*",
                "markers": str(parsed.marker) if parsed.marker else None,
                "python": None,
                "extras": sorted(parsed.extras),
                "origin": origin,
            })

    standard = project.get("project", {})
    if "dependencies" in standard.get("dynamic", []):
        logger.warning("Dynamic project dependencies cannot be read statically")
    add_requirements(standard.get("dependencies", []), "project.dependencies")
    for group, requirements in standard.get("optional-dependencies", {}).items():
        add_requirements(requirements, f"project.optional-dependencies.{group}")

    poetry = project.get("tool", {}).get("poetry", {})
    sections = [
        ("tool.poetry.dependencies", poetry.get("dependencies", {})),
        ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies", {})),
    ]
    for group, data in poetry.get("group", {}).items():
        sections.append((f"tool.poetry.group.{group}", data.get("dependencies", {})))
    for origin, dependencies in sections:
        for name, value in dependencies.items():
            if normalize(name) == "python":
                continue
            # Poetry allows a list of constraint tables for one dependency.
            for item in value if isinstance(value, list) else [value]:
                try:
                    roots[normalize(name)].append({**_declaration(item), "origin": origin})
                except ValueError as error:
                    logger.warning("Skipping %s in %s: %s", name, origin, error)

    for group, requirements in project.get("dependency-groups", {}).items():
        add_requirements(requirements, f"dependency-groups.{group}")
    return dict(roots)


def _allows(constraint: str | None, version: str | None) -> bool | None:
    """Whether the constraint allows the version; None when it cannot be decided."""
    if not version:
        return None
    try:
        return bool(parse_constraint(constraint or "*").allows(Version.parse(version)))
    except Exception:  # noqa: BLE001 - poetry-core raises several unrelated error types
        return None


class PoetryRelationshipVersionResolver:
    """Identify direct/transitive Poetry dependencies from ``poetry.lock``.

    A package absent from the lock is a normal empty result. Results are cached by
    package name and hold one occurrence per locked version.
    """

    def __init__(
        self,
        lock_text: str,
        project_text: str,
        *,
        max_paths: int = MAX_PATHS_PER_TARGET,
        python_version: str | None = None,
    ) -> None:
        if not lock_text or not project_text:
            raise ValueError("pyproject.toml and poetry.lock content are required")
        self.python_version = (python_version if python_version is not None
                               else os.environ.get("SECURITY_REMEDIATION_PROJECT_PYTHON", "")).strip()
        self.lock_text = lock_text
        self.project_text = project_text
        self.max_paths = max_paths
        self._marker_env = self._python_environment(self.python_version)

        self.declarations = direct_declarations(tomllib.loads(project_text))
        self.direct = set(self.declarations)
        self.locked: dict[str, list[str | None]] = defaultdict(list)
        self.names: dict[str, str] = {}
        self._requirers: dict[Node, list[Node]] = defaultdict(list)
        self._edges: dict[tuple[Node, Node], str] = {}
        self._ambiguous_edges: set[tuple[Node, Node]] = set()
        self._results: dict[str, dict[str, Any]] = {}

        entries = tomllib.loads(lock_text).get("package", [])
        for entry in entries:
            key = normalize(entry["name"])
            self.names[key] = entry["name"]
            if entry.get("version") not in self.locked[key]:
                self.locked[key].append(entry.get("version"))
        for entry in entries:
            parent: Node = (normalize(entry["name"]), entry.get("version"))
            for dependency, value in entry.get("dependencies", {}).items():
                child_key = normalize(dependency)
                for item in value if isinstance(value, list) else [value]:
                    self._add_edge(parent, child_key, item)

    @staticmethod
    def _python_environment(python_version: str) -> dict[str, str] | None:
        parts = python_version.split(".")
        if len(parts) < 2 or not all(part.isdigit() for part in parts[:2]):
            return None
        full = ".".join((parts + ["0"] * 3)[:3]) if all(part.isdigit() for part in parts) else f"{parts[0]}.{parts[1]}.0"
        return {"python_version": f"{parts[0]}.{parts[1]}", "python_full_version": full}

    def _python_active(self, markers: str | None, python: str | None) -> bool:
        """False only when a python marker or ``python`` key is known to exclude the project Python."""
        if self._marker_env is None:
            return True
        if python and _allows(python, self._marker_env["python_full_version"]) is False:
            return False
        if markers:
            try:
                return bool(parse_marker(markers).only("python_version", "python_full_version")
                            .validate(self._marker_env))
            except Exception:  # noqa: BLE001 - invalid markers must not drop the edge
                logger.debug("Could not evaluate marker %r", markers)
        return True

    def _add_edge(self, parent: Node, child_key: str, item: Any) -> None:
        if isinstance(item, dict):
            constraint = item.get("version", "*")
            if not self._python_active(item.get("markers"), item.get("python")):
                return
        else:
            constraint = str(item)
        versions = self.locked.get(child_key, [])
        matches = [version for version in versions if _allows(constraint, version)]
        if not matches:
            matches = list(versions)
        for version in matches:
            child: Node = (child_key, version)
            if parent not in self._requirers[child]:
                self._requirers[child].append(parent)
            self._edges.setdefault((parent, child), constraint)
            if len(matches) > 1:
                self._ambiguous_edges.add((parent, child))

    def _direct_versions(self, key: str) -> tuple[set[str | None], bool]:
        """Locked versions of a directly declared package, and whether that was a guess."""
        versions = self.locked.get(key, [])
        declarations = self.declarations.get(key, [])
        if not declarations:
            return set(), False
        active = [item for item in declarations
                  if self._python_active(item.get("markers"), item.get("python"))] or declarations
        matched = {version for version in versions
                   if any(_allows(item["version"], version) for item in active)}
        if matched:
            return matched, False
        return set(versions), len(versions) > 1

    def resolve(self, target: str) -> dict[str, Any]:
        key = normalize(target)
        if key not in self._results:
            self.prefetch([target])
        return self._results.get(key) or {"package": target, "occurrences": []}

    def prefetch(self, names: Iterable[str]) -> None:
        for target in dict.fromkeys(names):
            key = normalize(target)
            if key in self._results:
                continue
            if not _PACKAGE_NAME.match(target):
                logger.warning("Ignoring invalid package name %r", target)
                self._results[key] = {"package": target, "occurrences": []}
            elif key not in self.locked:
                self._results[key] = {"package": target, "occurrences": []}
            else:
                self._results[key] = self._build(key)

    def _node(self, node: Node, constraint: str | None = None) -> dict[str, Any]:
        rendered: dict[str, Any] = {"package": self.names.get(node[0], node[0]), "version": node[1]}
        if constraint is not None:
            rendered["dependency_conditions"] = [{"version": constraint}]
        return rendered

    def _build(self, target_key: str) -> dict[str, Any]:
        direct_versions, direct_guess = self._direct_versions(target_key)
        versions = self.locked[target_key]
        occurrences = [self._occurrence((target_key, version), direct_versions, direct_guess)
                       for version in versions]
        return {
            "package": self.names.get(target_key, target_key),
            "version": versions[0] if len(versions) == 1 else None,
            "occurrences": occurrences,
        }

    def _is_direct(self, node: Node) -> bool:
        return node[1] in self._direct_versions(node[0])[0]

    def _occurrence(self, target: Node, direct_versions: set[str | None], direct_guess: bool) -> dict[str, Any]:
        is_root = target[1] in direct_versions
        paths: list[list[Node]] = []
        truncated = False
        expansions = 0
        pending: list[tuple[Node, ...]] = [(target,)]
        while pending:
            reverse_path = pending.pop()
            current = reverse_path[-1]
            direct = is_root if current == target else self._is_direct(current)
            if direct:
                paths.append(list(reversed(reverse_path)))
                if len(paths) >= self.max_paths:
                    truncated = bool(pending)
                    break
            # A direct ancestor ends its path; only the target also looks upward.
            if direct and current != target:
                continue
            for parent in sorted(self._requirers.get(current, []), key=lambda node: (node[0], node[1] or ""),
                                 reverse=True):
                if parent in reverse_path:
                    continue
                expansions += 1
                if expansions > MAX_EXPANSIONS_PER_TARGET:
                    truncated = True
                    pending = []
                    break
                pending.append((*reverse_path, parent))
        if truncated:
            logger.warning("Dependency paths for %s %s were truncated", self.names.get(target[0], target[0]), target[1])

        rendered_paths = []
        ambiguous = direct_guess
        for path in paths:
            rendered = [self._node(path[0])]
            for parent, child in zip(path, path[1:], strict=False):
                rendered.append(self._node(child, self._edges.get((parent, child))))
                ambiguous = ambiguous or (parent, child) in self._ambiguous_edges
            rendered_paths.append(rendered)
        introducers = {path[0]: self._node(path[0]) for path in paths if path[0] != target}
        occurrence: dict[str, Any] = {
            "package": self.names.get(target[0], target[0]),
            "version": target[1],
            "introducers": [introducers[node] for node in sorted(introducers, key=lambda n: (n[0], n[1] or ""))],
            "is_root": is_root,
            "paths": rendered_paths,
            "paths_truncated": truncated,
            "declared_in": sorted({item["origin"] for item in self.declarations.get(target[0], [])}),
            "resolution_scope": "poetry.lock dependency graph; python markers and constraints evaluated; "
                                "other markers not evaluated",
        }
        if ambiguous:
            occurrence["ambiguous"] = True
            logger.warning("Dependency paths for %s %s include edges that match several locked versions",
                           occurrence["package"], target[1])
        return occurrence
