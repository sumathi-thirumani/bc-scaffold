"""Resolve Yarn Classic and Berry dependency relationships with Yarn's JSON CLI output."""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from ....utils.subprocess_env import find_tool, minimal_subprocess_env

logger = logging.getLogger(__name__)

# Targets become argv (through yarn.cmd on Windows), so only valid npm names are allowed.
_PACKAGE_NAME = re.compile(r"^(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$", re.IGNORECASE)
# Yarn exits non-zero when ``why`` finds no matching package.
_NOT_FOUND = re.compile(r"couldn'?t find a match|could not find a match|couldn'?t find package", re.IGNORECASE)
MAX_PATHS_PER_TARGET = 200


class YarnPackageNotFound(subprocess.SubprocessError):
    """Yarn reported that the target package is not in the project."""


class YarnRelationshipVersionResolver:
    """Identify direct/transitive dependencies from Yarn's JSON CLI output.

    Classic reads the complete ``yarn list --json`` tree once; Berry runs
    ``yarn why --recursive --json`` per target. ``prefetch`` raises ``SubprocessError`` or ``OSError`` when Yarn itself fails. A
    package that Yarn cannot find is a normal empty result and never aborts other
    targets. Results are cached by package name for this resolver instance.
    Inputs are staged as package.json and yarn.lock only; workspace manifests
    and repository-specific Yarn configuration are not reconstructed.
    """

    def __init__(
        self,
        lock_text: str,
        package_text: str,
        *,
        yarn_executable: str | None = None,
        timeout_seconds: int = 60,
    ) -> None:
        """Retain manifest inputs, detect Yarn generation, and locate the CLI executable."""
        if not lock_text or not package_text:
            raise ValueError("package.json and yarn.lock content are required")
        self.lock_text = lock_text
        self.package_text = package_text
        self.yarn_major = self._detect_yarn_major(package_text, lock_text)
        self.direct = self._direct_dependencies(package_text)
        self.yarn = (
            yarn_executable
            or find_tool("yarn")
            or find_tool("yarn.cmd")
        )
        if not self.yarn:
            raise OSError("yarn executable not found")
        self.timeout_seconds = timeout_seconds
        self._results: dict[str, dict[str, Any]] = {}

    def resolve(self, target: str) -> dict[str, Any]:
        """Return cached occurrences, resolving an unseen target on demand."""
        key = target.casefold()
        if key not in self._results:
            self.prefetch([target])
        return self._results.get(key) or {"package": target, "occurrences": []}

    def prefetch(self, names: Iterable[str]) -> None:
        """Stage inputs once per batch and resolve uncached targets independently."""
        targets = list(dict.fromkeys(names))
        targets = [name for name in targets if name.casefold() not in self._results]
        if not targets:
            return

        with tempfile.TemporaryDirectory(prefix="yarn_relationship_") as tmp:
            directory = Path(tmp)
            (directory / "package.json").write_text(self.package_text, encoding="utf-8")
            (directory / "yarn.lock").write_text(self.lock_text, encoding="utf-8")

            if self.yarn_major == 1:
                # A filtered list loses hoisted edges. Read the complete physical
                # tree once, then follow shadow references using nearest-ancestor
                # lookup from declared roots, preserving each installed version.
                output = self._run_yarn(directory, "list", "--json")
                graph_paths = self._classic_graph_paths(output, targets)
                for target in targets:
                    self._results[target.casefold()] = self._build_result(
                        target, graph_paths.get(target.casefold(), []))
                return

            for target in targets:
                if not _PACKAGE_NAME.match(target):
                    logger.warning("Ignoring invalid package name %r", target)
                    paths = []
                else:
                    try:
                        paths = self._why(directory, target)
                    except YarnPackageNotFound:
                        paths = []
                    except (subprocess.SubprocessError, OSError, ValueError) as exc:
                        logger.error("Cannot resolve yarn dependency %s: %s", target, exc)
                        continue
                paths = [path for path in paths if path and path[0][0].casefold() in self.direct]
                self._results[target.casefold()] = self._build_result(target, paths)

    def _classic_graph_paths(self, output, targets):
        """Resolve full Yarn list trees, including hoisted shadow dependency edges."""
        nodes = {}
        roots = []

        def collect(tree, location=()):
            if tree.get("shadow"):
                return
            value = tree.get("name", "")
            if "@" not in value[1:]:
                return
            name, version = value.rsplit("@", 1)
            if not _PACKAGE_NAME.fullmatch(name) or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.+-]+)?", version):
                return
            key = (*location, name.casefold())
            nodes[key] = (name, version, tree.get("children", []))
            if not location and name.casefold() in self.direct:
                roots.append(key)
            for child in tree.get("children", []):
                collect(child, key)

        events = self._json_lines(output)
        tree_events = [event for event in events if event.get("type") == "tree"]
        if not tree_events:
            raise ValueError("Yarn list did not return a dependency tree")
        for event in tree_events:
            for tree in event.get("data", {}).get("trees", []):
                collect(tree)

        wanted = {target.casefold() for target in targets if _PACKAGE_NAME.fullmatch(target)}
        results = {name: [] for name in wanted}
        adjacency = {}
        reverse = {}
        for key, (_, _, children) in nodes.items():
            edges = []
            for child in children:
                child_name = self._package_name(child.get("name", "")).casefold()
                locations = range(len(key), -1, -1) if child.get("shadow") else [len(key)]
                for depth in locations:
                    destination = (*key[:depth], child_name)
                    if destination in nodes:
                        edges.append(destination)
                        reverse.setdefault(destination, set()).add(key)
                        break
            adjacency[key] = edges
        reachable = {key for key, (name, _, _) in nodes.items() if name.casefold() in wanted}
        pending = list(reachable)
        while pending:
            for parent in reverse.get(pending.pop(), ()):
                if parent not in reachable:
                    reachable.add(parent)
                    pending.append(parent)
        queue = deque((root, [], frozenset()) for root in roots if root in reachable)
        visits = {}
        path_groups = {name: {} for name in wanted}
        steps = 0
        while queue:
            key, path, ancestors = queue.popleft()
            if key in ancestors:
                continue
            root = path[0] if path else nodes[key][:2]
            visit_key = (root, key)
            visits[visit_key] = visits.get(visit_key, 0) + 1
            if visits[visit_key] > 8:
                continue  # Bound alternate paths without starving other roots.
            steps += 1
            if steps > 100000 or len(path) >= 200:
                logger.warning("Yarn dependency traversal limit reached; retaining partial paths")
                break
            name, version, children = nodes[key]
            path = [*path, (name, version)]
            if name.casefold() in wanted:
                group = path_groups[name.casefold()].setdefault((root, version), [])
                if path not in group:
                    group.append(path)
            for destination in adjacency[key]:
                if destination in reachable:
                    queue.append((destination, path, ancestors | {key}))
        # Round-robin sampling retains evidence from different roots/versions.
        for name, groups in path_groups.items():
            queues = [deque(paths) for paths in groups.values()]
            while any(queues) and len(results[name]) < MAX_PATHS_PER_TARGET:
                for paths in queues:
                    if paths and len(results[name]) < MAX_PATHS_PER_TARGET:
                        results[name].append(paths.popleft())
        return results

    def _why(self, directory: Path, target: str) -> list[list[tuple[str, str]]]:
        """Collect Berry dependency paths; Classic is resolved from the full list tree."""
        output = self._run_yarn(directory, "why", target, "--recursive", "--json")
        return self._cap(self._parse_berry_why(output, target), target)

    @staticmethod
    def _cap(paths: list[list[tuple[str, str]]], target: str) -> list[list[tuple[str, str]]]:
        """Limit retained dependency paths and warn when parsed paths exceed the limit."""
        if len(paths) > MAX_PATHS_PER_TARGET:
            logger.warning("Truncating dependency paths for %s at %d", target, MAX_PATHS_PER_TARGET)
        return paths[:MAX_PATHS_PER_TARGET]

    @staticmethod
    def _detect_yarn_major(package_text: str, lock_text: str) -> int:
        """Prefer packageManager metadata, then Berry lock metadata, else Classic."""
        try:
            package = json.loads(package_text)
        except json.JSONDecodeError:
            package = {}
        manager = package.get("packageManager", "") if isinstance(package, dict) else ""
        match = re.match(r"yarn@(\d+)", manager)
        if match:
            return int(match.group(1))
        if re.search(r"^__metadata:", lock_text, re.MULTILINE):
            return 2
        return 1

    @staticmethod
    def _direct_dependencies(package_text: str) -> set[str]:
        """Installed direct dependencies; peers are not installed by this project."""
        try:
            package = json.loads(package_text)
        except json.JSONDecodeError:
            return set()
        if not isinstance(package, dict):
            return set()
        names = set()
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            entries = package.get(section, {})
            if isinstance(entries, dict):
                names.update(name.casefold() for name in entries)
        return names

    def _run_yarn(self, directory: Path, *arguments: str) -> str:
        """Run Yarn with a timeout, distinguishing absent targets from command failures."""
        result = subprocess.run(
            [self.yarn, *arguments],
            cwd=directory,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=self.timeout_seconds,
            env=minimal_subprocess_env({"NO_COLOR": "1"}),
        )
        if result.returncode != 0:
            message = (
                f"yarn {' '.join(arguments)} failed with exit code "
                f"{result.returncode}: {result.stderr.strip()[:500]}"
            )
            if _NOT_FOUND.search(f"{result.stderr}\n{result.stdout}"):
                raise YarnPackageNotFound(message)
            raise subprocess.SubprocessError(message)
        return result.stdout

    @staticmethod
    def _json_lines(output: str) -> list[dict[str, Any]]:
        """Read JSON object events from CLI output, ignoring non-JSON lines."""
        events = []
        for line in output.splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                events.append(event)
        return events

    @classmethod
    def _parse_berry_why(
        cls, output: str, target: str
    ) -> list[list[tuple[str, str]]]:
        """Traverse Berry JSON trees and omit workspace locators from returned paths."""
        paths: list[list[tuple[str, str]]] = []

        def visit(node: Any, path: list[tuple[str, str]]) -> None:
            """Walk nested tree values and children until the target path limit is reached."""
            if len(paths) >= MAX_PATHS_PER_TARGET:
                return
            if isinstance(node, list):
                for child in node:
                    visit(child, path)
                return
            if not isinstance(node, dict):
                return

            value = node.get("value", node)
            locator = value if isinstance(value, str) else (
                value.get("locator") if isinstance(value, dict) else None
            )
            next_path = path
            if isinstance(locator, str):
                name, version, reference = cls._parse_locator(locator)
                if name and not reference.startswith("workspace:"):
                    next_path = [*path, (name, version)]
                    if name.casefold() == target.casefold() and next_path not in paths:
                        paths.append(next_path)

            children = node.get("children")
            if isinstance(children, dict):
                for child in children.values():
                    visit(child, next_path)
            elif isinstance(children, list):
                visit(children, next_path)

        for event in cls._json_lines(output):
            visit(event, [])
        return paths

    @staticmethod
    def _parse_locator(locator: str) -> tuple[str, str, str]:
        """Extract a package name, npm version when available, and original reference."""
        match = re.match(r"(?P<name>@[^/]+/[^@]+|[^@]+)@(?P<reference>.+)$", locator)
        if not match:
            return "", "", ""
        name = match.group("name")
        reference = match.group("reference")
        decoded = unquote(reference)
        npm_match = re.search(r"(?:^|[@#])npm:(\d[^#]*)", decoded)
        version = npm_match.group(1).split("&", 1)[0] if npm_match else ""
        return name, version, reference

    @staticmethod
    def _package_name(value: str) -> str:
        """Remove a Yarn ``@version`` suffix while preserving scoped names."""
        if value.startswith("@"):
            separator = value.find("@", 1)
            return value if separator < 0 else value[:separator]
        return value.rsplit("@", 1)[0] if "@" in value else value

    @staticmethod
    def _build_result(
        target: str,
        paths: list[list[tuple[str, str]]],
    ) -> dict[str, Any]:
        """Group paths by target version, retaining introducers and direct-root evidence."""
        by_version: dict[str, dict[str, Any]] = {}
        for path in paths:
            version = path[-1][1]
            occurrence = by_version.setdefault(
                version,
                {
                    "package": target,
                    "version": version or None,
                    "introducers": [],
                    "is_root": False,
                    "paths": [],
                },
            )
            if len(path) == 1:
                occurrence["is_root"] = True
            else:
                introducer_name = path[0][0]
                introducer = {
                    "package": introducer_name,
                    "version": path[0][1],
                }
                if introducer not in occurrence["introducers"]:
                    occurrence["introducers"].append(introducer)
            rendered = [
                f"{name}@{path_version}"
                for name, path_version in path
            ]
            if rendered not in occurrence["paths"]:
                occurrence["paths"].append(rendered)
        return {
            "package": target,
            "occurrences": list(by_version.values()),
        }
