"""Resolve Poetry dependency paths from the lockfile, with Poetry as a fallback.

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
                occurrence = result['occurrences'][0]
                if result['version'] is None or not occurrence['paths']:
                    try:
                        version, _ = self._poetry_details(target, key)
                        if result['version'] is None:
                            occurrence['version'] = result['version'] = version
                            for path in occurrence['paths']:
                                path[-1]['version'] = version
                            occurrence['resolution_scope'] = 'poetry show version; poetry.lock dependency graph; markers not evaluated'
                    except (OSError, ValueError, subprocess.SubprocessError) as exc:
                        logger.warning('Poetry fallback lookup failed for %s; retaining lockfile results: %s', target, exc)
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

    def _poetry_details(self, target: str, target_key: str) -> tuple[str, set[str]]:
        root, executable, env = self._setup_environment()
        result = subprocess.run(
            [executable, 'show', target, '--no-ansi', '--no-interaction'],
            cwd=root, capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=60, env=env,
        )
        if result.returncode:
            raise ValueError(f'poetry show exited {result.returncode}: {result.stderr.strip()[:500]}')
        lines = result.stdout.splitlines()
        fields = {}
        for line in lines:
            match = re.match(r'^\s*(name|version)\s*:\s*(\S+)', line, re.IGNORECASE)
            if match:
                fields[match.group(1).lower()] = match.group(2)
        version = fields.get('version')
        if normalize(fields.get('name', '')) != target_key or not version or version not in self.locked[target_key]:
            raise ValueError('unrecognized poetry show output')
        parents = set()
        in_required_by = False
        for line in lines:
            if line.strip().lower() == 'required by':
                in_required_by = True
            elif in_required_by:
                match = re.match(r'^\s*-\s+([A-Za-z0-9][A-Za-z0-9._-]*)\s+', line)
                if match:
                    parent = normalize(match.group(1))
                    if (parent, target_key) not in self._edges:
                        raise ValueError('poetry parent does not match the lockfile')
                    parents.add(parent)
                elif line.strip():
                    raise ValueError('unrecognized poetry required-by output')
        if not in_required_by and target_key not in self.direct and self._requirers.get(target_key):
            raise ValueError('poetry output has no required-by section for a transitive package')
        return version, parents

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
