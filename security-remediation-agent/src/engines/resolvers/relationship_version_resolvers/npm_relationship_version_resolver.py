"""Resolve npm direct and transitive dependency versions with the npm CLI."""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ....utils.subprocess_env import minimal_subprocess_env

logger = logging.getLogger(__name__)

# Targets are passed as argv (through npm.cmd on Windows), so only valid npm names are allowed.
NPM_PACKAGE_NAME = re.compile(r"^(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$", re.IGNORECASE)
MAX_PATHS_PER_TARGET = 200


class NpmRelationshipVersionResolver:
    """Resolve every target path by traversing npm's full dependency tree.

    The resolver leverages ``npm ls <target> --all
    --package-lock-only --json`` to interpret the lockfile and return a tree
    without installing packages or changing repository files.

    ``prefetch`` should receive every target up front and never raises: a target npm
    cannot resolve is recorded as failed without affecting the others. ``resolve``
    raises ``SubprocessError`` for a failed target, so callers can tell "npm failed"
    from "package absent" (empty ``occurrences``).
    """

    def __init__(
        self,
        lock_text: str,
        package_text: str,
        *,
        npm_executable: str | None = None,
        timeout_seconds: int = 60,
    ) -> None:
        if not lock_text or not package_text:
            raise ValueError("package.json and package-lock.json content are required")
        self.lock_text = lock_text
        self.package_text = package_text
        self.npm = npm_executable or shutil.which("npm") or shutil.which("npm.cmd")
        if not self.npm:
            raise OSError("npm executable not found")
        self.timeout_seconds = timeout_seconds
        self._results: dict[str, dict[str, Any]] = {}
        self._errors: dict[str, str] = {}

    def resolve(self, target: str) -> dict[str, Any]:
        if target not in self._results and target not in self._errors:
            self.prefetch([target])
        if target in self._errors:
            raise subprocess.SubprocessError(f"Cannot resolve npm dependency {target}: {self._errors[target]}")
        return self._results[target]

    def prefetch(self, names: Iterable[str]) -> None:
        targets = [
            name for name in dict.fromkeys(names)
            if name not in self._results and name not in self._errors
        ]
        valid = []
        for name in targets:
            if NPM_PACKAGE_NAME.match(name):
                valid.append(name)
            else:
                logger.warning("Ignoring invalid npm package name %r", name)
                self._results[name] = self._build_result(name, [])
        if not valid:
            return
        # Let npm interpret its lockfile, then walk the full tree to retain every dependency path.
        with tempfile.TemporaryDirectory(prefix="npm_relationship_") as tmp:
            directory = Path(tmp)
            (directory / "package.json").write_text(self.package_text, encoding="utf-8")
            (directory / "package-lock.json").write_text(self.lock_text, encoding="utf-8")
            for name in valid:
                try:
                    tree = self._run_npm_ls(directory, [name])
                except (subprocess.SubprocessError, OSError) as exc:
                    logger.error("Cannot resolve npm dependency %s: %s", name, exc)
                    self._errors[name] = str(exc)
                    continue
                matches = self._collect(tree, {name})
                self._results[name] = self._build_result(name, matches.get(name, []))

    def _run_npm_ls(self, directory: Path, names: list[str]) -> dict[str, Any]:
        result = subprocess.run(
            [
                self.npm, "ls", *names, "--all", "--package-lock-only", "--json",
                "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
            ],
            cwd=directory,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=self.timeout_seconds,
            env=minimal_subprocess_env({"NO_COLOR": "1"}),
        )
        try:
            tree = json.loads(result.stdout or "")
        except json.JSONDecodeError as exc:
            raise subprocess.SubprocessError(
                f"npm ls returned no JSON: {result.stderr.strip()[:500]}"
            ) from exc
        if not isinstance(tree, dict):
            raise subprocess.SubprocessError("npm ls returned unexpected JSON")
        if tree.get("error"):
            error = tree["error"]
            # ELSPROBLEMS can accompany a partial tree; other errors and missing
            # trees must not be cached as a package being absent.
            if not (isinstance(error, dict) and error.get("code") == "ELSPROBLEMS"
                    and isinstance(tree.get("dependencies"), dict) and tree["dependencies"]):
                raise subprocess.SubprocessError(f"npm ls failed: {json.dumps(error)[:500]}")
            logger.error("npm ls reported ELSPROBLEMS for %s; using available tree, but paths may be incomplete: %s",
                         ", ".join(names), error.get("summary", ""))
        if result.returncode != 0:
            logger.warning(
                "npm ls exited %s (problems: %s): %s",
                result.returncode, str(tree.get("problems", ""))[:300], result.stderr.strip()[:300],
            )
        return tree

    def _collect(
        self,
        tree: dict[str, Any],
        targets: set[str],
    ) -> dict[str, list[list[tuple[str, str]]]]:
        matches: dict[str, list[list[tuple[str, str]]]] = {}
        truncated: set[str] = set()
        stack: list[tuple[dict[str, Any], list[tuple[str, str]]]] = [(tree, [])]
        while stack:
            node, path = stack.pop()
            for key, child in (node.get("dependencies") or {}).items():
                if not isinstance(child, dict) or child.get("missing"):
                    continue
                version = child.get("version") or ""
                child_path = path + [(key, version)]
                if key in targets:
                    found = matches.setdefault(key, [])
                    if len(found) < MAX_PATHS_PER_TARGET:
                        found.append(child_path)
                    elif key not in truncated:
                        truncated.add(key)
                        logger.warning("Truncating dependency paths for %s at %d", key, MAX_PATHS_PER_TARGET)
                if (key, version) in path:
                    continue
                stack.append((child, child_path))
        return matches

    @staticmethod
    def _build_result(
        target: str,
        paths: list[list[tuple[str, str]]],
    ) -> dict[str, Any]:
        by_version: dict[str, dict[str, Any]] = {}
        for path in paths:
            version = path[-1][1]
            occurrence = by_version.setdefault(version, {
                "package": target,
                "version": version or None,
                "introducers": [],
                "is_root": False,
                "paths": [],
            })
            occurrence["is_root"] = occurrence["is_root"] or len(path) == 1
            if len(path) > 1:
                introducer = {"package": path[0][0], "version": path[0][1]}
                if introducer not in occurrence["introducers"]:
                    occurrence["introducers"].append(introducer)
            rendered = [f"{name}@{version}" for name, version in path]
            if rendered not in occurrence["paths"]:
                occurrence["paths"].append(rendered)
        return {
            "package": target,
            "occurrences": list(by_version.values()),
        }

