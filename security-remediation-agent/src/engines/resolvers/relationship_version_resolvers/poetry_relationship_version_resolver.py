"""Resolve Poetry dependency paths using Poetry with a lockfile fallback.

Every locked package lists its own dependencies, so the requirers of a package are
found by reversing those edges when Poetry is unavailable or its output cannot be
used. Full fallback paths are built by walking requirers upward until a directly
declared package is reached. Fallback markers and extras are not evaluated.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from ....utils.subprocess_env import minimal_subprocess_env

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

logger = logging.getLogger(__name__)

# Names are only used for lookups, but invalid ones are still ignored.
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
MAX_PATHS_PER_TARGET = 200
SETUP_TIMEOUT_SECONDS = 300


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _declaration(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        extras = value.get("extras", [])
        return {
            "version": value.get("version", "*"),
            "markers": value.get("markers") or value.get("marker"),
            "extras": sorted(extras) if isinstance(extras, list) else [],
        }
    if isinstance(value, str):
        return {"version": value, "markers": None, "extras": []}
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


class PoetryRelationshipVersionResolver:
    """Identify direct/transitive Poetry dependencies from ``poetry.lock``.

    A package absent from the lock is a normal empty result. Results are cached by
    package name. A package locked at several versions yields ``version=None``.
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
        self._environment: tuple[Path, str, dict[str, str]] | None = None
        self._setup_error = ""
        self._workdir: tempfile.TemporaryDirectory | None = None
        self.lock_text = lock_text
        self.project_text = project_text
        self.max_paths = max_paths

        self.declarations = direct_declarations(tomllib.loads(project_text))
        self.direct = set(self.declarations)
        self.locked: dict[str, list[str | None]] = defaultdict(list)
        self.names: dict[str, str] = {}
        self._requirers: dict[str, list[tuple[str, str, str | None]]] = defaultdict(list)
        self._edges: dict[tuple[str, str], str | None] = {}
        self._results: dict[str, dict[str, Any]] = {}

        entries = tomllib.loads(lock_text).get("package", [])
        for entry in entries:
            key = normalize(entry["name"])
            self.names[key] = entry["name"]
            if entry.get("version") not in self.locked[key]:
                self.locked[key].append(entry.get("version"))
        for entry in entries:
            parent_key = normalize(entry["name"])
            for dependency, value in entry.get("dependencies", {}).items():
                key = normalize(dependency)
                for item in value if isinstance(value, list) else [value]:
                    constraint = item.get("version", "*") if isinstance(item, dict) else str(item)
                    requirer = (entry["name"], entry.get("version"), constraint)
                    if requirer not in self._requirers[key]:
                        self._requirers[key].append(requirer)
                    self._edges.setdefault((parent_key, key), constraint)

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
                result = self._build(key)
                try:
                    paths = self._poetry_paths(target, key)
                    if paths is not None:
                        occurrence = result['occurrences'][0]
                        occurrence['paths'] = paths
                        occurrence['introducers'] = list({normalize(path[0]['package']): path[0]
                                                          for path in paths if len(path) > 1}.values())
                        occurrence['paths_truncated'] = False
                        occurrence['resolution_scope'] = 'poetry show --tree --why; locked versions from poetry.lock'
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    logger.warning('Poetry relationship lookup failed for %s; using lockfile: %s', target, exc)
                self._results[key] = result

    def _setup_environment(self) -> tuple[Path, str, dict[str, str]]:
        """Create one venv at the project Python with Poetry installed, reused for every lookup."""
        if self._environment:
            return self._environment
        if self._setup_error:
            raise ValueError(self._setup_error)
        try:
            uv = shutil.which('uv')
            if not uv:
                raise ValueError('uv is required to create the Poetry environment')
            self._workdir = tempfile.TemporaryDirectory(prefix='poetry_relationship_')
            root = Path(self._workdir.name)
            (root / 'pyproject.toml').write_text(self.project_text, encoding='utf-8')
            (root / 'poetry.lock').write_text(self.lock_text, encoding='utf-8')
            venv = root / '.venv'
            bin_dir = venv / ('Scripts' if os.name == 'nt' else 'bin')
            env = minimal_subprocess_env({'VIRTUAL_ENV': str(venv),
                                          'PATH': f'{bin_dir}{os.pathsep}{os.environ.get("PATH", "")}',
                                          'POETRY_NO_INTERACTION': '1'})
            create = [uv, 'venv', str(venv)] + (['--python', self.python_version] if self.python_version else [])
            python = bin_dir / ('python.exe' if os.name == 'nt' else 'python')
            for command in (create, [uv, 'pip', 'install', '--python', str(python), 'poetry']):
                done = subprocess.run(command, cwd=root, capture_output=True, text=True, encoding='utf-8',
                                      errors='replace', timeout=SETUP_TIMEOUT_SECONDS, env=env)
                if done.returncode:
                    raise ValueError(f'{" ".join(command[:3])} exited {done.returncode}: {done.stderr.strip()[:500]}')
            exe = bin_dir / ('poetry.exe' if os.name == 'nt' else 'poetry')
            self._environment = (root, str(exe), env)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self._setup_error = f'Poetry environment setup failed: {exc}'
            raise ValueError(self._setup_error) from exc
        return self._environment

    def _poetry_paths(self, target: str, target_key: str) -> list[list[dict[str, Any]]] | None:
        root, executable, env = self._setup_environment()
        result = subprocess.run(
            [executable, 'show', target, '--tree', '--why', '--no-ansi', '--no-interaction'],
            cwd=root, capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=60, env=env,
        )
        if result.returncode:
            raise ValueError(f'poetry show exited {result.returncode}: {result.stderr.strip()[:500]}')
        lines = result.stdout.strip().splitlines()
        if not lines or normalize(lines[0].split()[0]) != target_key:
            raise ValueError('unrecognized poetry show output')
        stack = [target_key]
        reverse_paths = [(target_key,)] if target_key in self.direct else []
        for line in lines[1:]:
            match = re.match(r'^([│ |]*)(?:├──|└──|\|--|\+--|`--)\s*([A-Za-z0-9][A-Za-z0-9._-]*)\b', line)
            if not match or len(match.group(1)) % 4:
                raise ValueError('unrecognized poetry dependency tree')
            depth = len(match.group(1)) // 4 + 1
            parent = normalize(match.group(2))
            if depth > len(stack) or (parent, stack[depth - 1]) not in self._edges:
                raise ValueError('poetry tree does not match the lockfile')
            stack = stack[:depth] + [parent]
            if parent in self.direct:
                reverse_paths.append(tuple(stack))
            if len(reverse_paths) > self.max_paths:
                raise ValueError('poetry tree exceeds path limit')
        if not reverse_paths:
            raise ValueError('poetry tree has no direct dependency path')
        paths = []
        for reverse_path in reverse_paths:
            keys = list(reversed(reverse_path))
            nodes = [self._node(keys[0])]
            nodes.extend(self._node(child, self._edges.get((parent, child)))
                         for parent, child in zip(keys, keys[1:], strict=False))
            paths.append(nodes)
        return paths

    def _version(self, key: str) -> str | None:
        versions = self.locked.get(key, [])
        return versions[0] if len(versions) == 1 else None

    def _node(self, key: str, constraint: str | None = None) -> dict[str, Any]:
        node: dict[str, Any] = {"package": self.names.get(key, key), "version": self._version(key)}
        if constraint is not None:
            node["dependency_conditions"] = [{"version": constraint}]
        return node

    def _build(self, target_key: str) -> dict[str, Any]:
        paths: list[list[str]] = []
        truncated = False
        pending: list[tuple[str, ...]] = [(target_key,)]
        while pending:
            reverse_path = pending.pop()
            current = reverse_path[-1]
            is_direct = current in self.direct
            if is_direct:
                paths.append(list(reversed(reverse_path)))
                if len(paths) >= self.max_paths:
                    truncated = bool(pending)
                    break
            # A direct ancestor ends its path; only the target also looks upward.
            if is_direct and current != target_key:
                continue
            for name, _, _ in sorted(self._requirers.get(current, []), key=lambda parent: parent[0], reverse=True):
                parent_key = normalize(name)
                if parent_key not in reverse_path:
                    pending.append((*reverse_path, parent_key))

        path_details = []
        for path in paths:
            rendered = [self._node(path[0])]
            for parent, child in zip(path, path[1:], strict=False):
                rendered.append(self._node(child, self._edges.get((parent, child))))
            path_details.append(rendered)
        introducers = {
            path[0]: self._node(path[0]) for path in paths if path[0] != target_key
        }
        target_name = self.names.get(target_key, target_key)
        version = self._version(target_key)
        occurrence = {
            "package": target_name,
            "version": version,
            "introducers": [introducers[key] for key in sorted(introducers)],
            "is_root": target_key in self.direct,
            "paths": path_details,
            "paths_truncated": truncated,
            "declared_in": sorted({
                declaration["origin"] for declaration in self.declarations.get(target_key, [])
            }),
            "resolution_scope": "poetry.lock dependency graph; markers not evaluated",
        }
        return {"package": target_name, "version": version, "occurrences": [occurrence]}
