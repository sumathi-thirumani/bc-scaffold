"""Lockfile-only pnpm screening for standalone Node projects."""

import json
import logging
import re
from pathlib import PurePosixPath
from subprocess import TimeoutExpired

import yaml

from .candidate_selection import rank_entries
from ..runner.baseline_verifier import BaselineVerifier
from ..runner.schemas.verifier_output import as_text
from .yarn_verification_engine import YarnVerificationEngine

logger = logging.getLogger(__name__)


class PnpmVerificationEngine(YarnVerificationEngine):
    """Screen dependencies with pnpm, without materializing node_modules."""

    manager_name = "pnpm"
    lockfile_names = ("pnpm-lock.yaml",)
    dependency_fields = ("dependencies", "devDependencies", "optionalDependencies")
    success_note = ("pnpm lockfile-only resolution confirmed the requested versions. "
                    "The original package manager was not checked; scripts and application tests "
                    "were not run, and transitive Node engine compatibility is not established.")
    pnpm_version = "10.33.4"

    async def prepare(self, *, manifest, entries, repo, ref, manifest_tool, runner_context):
        versions = {item.version_detected for item in (runner_context or [])
                    if item.ecosystem.lower() in {"npm", "npm_and_yarn", "yarn", "pnpm", "node", "nodejs"}
                    and item.version_detected}
        if len(versions) != 1 or not re.fullmatch(r"\d+(?:\.\d+){0,2}", next(iter(versions), "")):
            raise ValueError("pnpm verification requires exactly one numeric project Node version")
        node_version = versions.pop()
        owner, name = repo.get("owner"), repo.get("repo") or repo.get("name")
        content = await manifest_tool.get(owner, name, manifest, ref)
        if content is None:
            raise ValueError(f"Manifest unavailable: {manifest}")
        data = json.loads(content)
        if not isinstance(data, dict) or data.get("workspaces"):
            raise ValueError("pnpm screening requires a standalone package.json")
        if any(data.get(field) for field in ("resolutions", "pnpm", "overrides")):
            raise ValueError("pnpm screening does not support project resolution overrides")
        for field in self.dependency_fields:
            for spec in data.get(field, {}).values():
                if isinstance(spec, str) and spec.startswith(("file:", "link:", "workspace:", "portal:", "patch:", "./", "../", "/")):
                    raise ValueError("pnpm screening does not support local or patched dependencies")

        parent = PurePosixPath(manifest).parent
        for directory in (parent, *parent.parents):
            for config in (".yarnrc", ".yarnrc.yml", ".npmrc", "pnpm-workspace.yaml", ".pnpmfile.cjs"):
                if await manifest_tool.get(owner, name, (directory / config).as_posix(), ref) is not None:
                    raise ValueError(f"pnpm screening does not support repository configuration: {config}")
            if directory != parent:
                ancestor = await manifest_tool.get(owner, name, (directory / "package.json").as_posix(), ref)
                if ancestor and json.loads(ancestor).get("workspaces"):
                    raise ValueError("pnpm screening does not support workspaces")

        original_manager = str(data.get("packageManager") or "")
        yarn_lock = await manifest_tool.get(owner, name, (parent / "yarn.lock").as_posix(), ref)
        pnpm_lock = await manifest_tool.get(owner, name, (parent / "pnpm-lock.yaml").as_posix(), ref)
        if yarn_lock and pnpm_lock:
            raise ValueError("pnpm screening cannot choose between Yarn and pnpm lockfiles")
        if not yarn_lock and not pnpm_lock:
            raise ValueError("pnpm screening requires a Yarn or pnpm lockfile")
        self.import_yarn = bool(yarn_lock)
        self.source_manager = original_manager or ("yarn" if self.import_yarn else "pnpm")
        data["packageManager"] = f"pnpm@{self.pnpm_version}"
        files = {"package.json": json.dumps(data)}
        files["yarn.lock" if self.import_yarn else "pnpm-lock.yaml"] = yarn_lock or pnpm_lock
        return {"tools": [f"node@{node_version}"], "additional_tools": ["node@20"],
                "command": ["corepack", "pnpm", "install", "--lockfile-only", "--ignore-scripts",
                            "--no-frozen-lockfile", "--strict-peer-dependencies"],
                "env": {"COREPACK_ENABLE_AUTO_PIN": "0"}, "files": files,
                "bundles": rank_entries(entries)}

    def verify_baseline(self, environment, prepared):
        prefix = [environment.mise, "exec", "node@20", "--", "corepack", "pnpm"]
        command = [*prefix, *prepared["command"][2:]]
        if self.import_yarn:
            try:
                logger.info("Importing Yarn lockfile into pnpm for verification")
                imported = environment.execute([*prefix, "import"])
            except (OSError, TimeoutExpired) as error:
                return {"baseline": {"status": "timeout" if isinstance(error, TimeoutExpired) else "execution_error",
                                     "exit_code": None, "stdout": as_text(getattr(error, "stdout", None)),
                                     "stderr": as_text(getattr(error, "stderr", None)) or str(error)},
                        "command": command, "verification_note": self.success_note}
            if imported.returncode:
                return {"baseline": {"status": "failed", "exit_code": imported.returncode,
                                     "stdout": imported.stdout, "stderr": imported.stderr},
                        "command": command, "verification_note": self.success_note}
        baseline = BaselineVerifier(environment).verify(command)
        return {"baseline": baseline, "command": command,
                "verification_note": f"{self.success_note} Source manager: {self.source_manager}."}

    def diagnose_failure(self, environment, selected):
        for package, (version, _, metadata) in selected.items():
            logger.info("pnpm candidate metadata: package=%s version=%s result=%s", package, version, metadata)

    def check_candidate_versions(self, environment, selected):
        try:
            lock = yaml.safe_load((environment.workspace / "pnpm-lock.yaml").read_text(encoding="utf-8"))
            importer = lock["importers"]["."]
            for name, (version, _, _) in selected.items():
                entries = [entry for field in self.dependency_fields
                           for key, entry in (importer.get(field) or {}).items() if key.casefold() == name]
                if not entries or any(not isinstance(entry, dict) or
                                      str(entry.get("version", "")).split("(", 1)[0] != version
                                      for entry in entries):
                    return f"pnpm lockfile did not resolve the requested {name}@{version}"
        except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
            return f"Cannot inspect pnpm lockfile: {type(error).__name__}: {error}"
        return None
