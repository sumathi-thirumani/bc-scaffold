"""npm candidate verification engine."""

import json
import logging
import re
from pathlib import PurePosixPath
from subprocess import TimeoutExpired
from semantic_version import Version as SemVersion

from .candidate_selection import rank_entries
from ..runner.diagnostics import redact_diagnostic
from .node_verification_engine import NodeVerificationEngine

logger = logging.getLogger(__name__)


class NpmVerificationEngine(NodeVerificationEngine):
    """Prepare and verify npm projects with strict peer checks."""

    lockfile_names = ("package-lock.json", "npm-shrinkwrap.json")
    dependency_fields = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    success_note = "npm dry-run resolved the candidates with strict peer and engine checks."
    manager_name = "npm"
    retry_phases = frozenset({"patch", "minor", "major"})

    def verify_baseline(self, environment, prepared):
        """Verify the unmodified manifest using the candidate resolution policy."""
        command = prepared["command"]
        try:
            result = environment.execute(["npm", "--version"])
            version = SemVersion(result.stdout.strip()) if result.returncode == 0 else None
        except (OSError, TimeoutExpired, ValueError) as error:
            return {"baseline": {"status": "execution_error", "exit_code": None, "stdout": "",
                                 "stderr": redact_diagnostic(f"Unable to determine npm version: {error}")},
                    "command": command}
        if version is not None and version.major < 7:
            # npm 7 supports Node 12 and strict peer checks. Install it only as
            # an isolated verification tool, never in the project manifest.
            tool_dir = environment.workspace / ".verification-tools"
            try:
                install = environment.execute(["npm", "install", "--prefix", str(tool_dir),
                    "--no-save", "--ignore-scripts", "--no-audit", "--no-fund", "npm@7.24.2"])
                if install.returncode:
                    return {"baseline": {"status": "execution_error", "exit_code": install.returncode,
                        "stdout": "", "stderr": redact_diagnostic(install.stderr or install.stdout or "npm tool installation failed")},
                        "command": command}
                npm_cli = tool_dir / "node_modules" / "npm" / "bin" / "npm-cli.js"
                command = ["node", str(npm_cli), *command[1:]]
                result = environment.execute(["node", str(npm_cli), "--version"])
                version = SemVersion(result.stdout.strip()) if result.returncode == 0 else None
            except (OSError, TimeoutExpired, ValueError) as error:
                return {"baseline": {"status": "execution_error", "exit_code": None, "stdout": "",
                    "stderr": redact_diagnostic(f"Unable to provision npm 7 for strict verification: {error}")},
                    "command": command}
        if version is None or version.major < 7:
            found = str(version) if version else "unavailable"
            return {"baseline": {"status": "unsupported", "exit_code": None,
                                 "stdout": "", "stderr": f"npm 7 or later is required for strict peer verification; found {found}."},
                    "command": command}
        logger.info("npm strict peer verification using npm %s", version)
        return super().verify_baseline(environment, {**prepared, "command": command})

    async def prepare(self, *, manifest, entries, repo, ref, manifest_tool, runner_context):
        """Prepare the npm inputs for one declaration manifest."""
        versions = {item.version_detected for item in (runner_context or [])
                    if item.ecosystem.lower() in {"npm", "npm_and_yarn", "node", "nodejs"}
                    and item.version_detected}
        if not versions:
            raise ValueError("npm verification requires a Node version; set SECURITY_REMEDIATION_PROJECT_NODE")
        if len(versions) != 1:
            raise ValueError("npm verification requires exactly one detected Node version")
        node_version = versions.pop()
        if not re.fullmatch(r"\d+(?:\.\d+){0,2}", node_version):
            raise ValueError("SECURITY_REMEDIATION_PROJECT_NODE must be a numeric Node version")

        owner, name = repo.get("owner"), repo.get("repo") or repo.get("name")
        content = await manifest_tool.get(owner, name, manifest, ref)
        if content is None:
            raise ValueError(f"Manifest unavailable: {manifest}")
        data = json.loads(content)
        if not isinstance(data, dict) or data.get("packageManager", "npm").split("@", 1)[0] != "npm":
            raise ValueError("npm verification requires an npm package.json")
        if data.get("workspaces"):
            raise ValueError("npm verification does not yet support npm workspaces")

        explicit_locks = {manifest_tool.lockfile_path("npm", triage.manifest_path)
                          for _, triage, _ in entries
                          if PurePosixPath(triage.manifest_path.replace("\\", "/")).name in self.lockfile_names}
        if len(explicit_locks) > 1:
            raise ValueError("Multiple npm lockfiles identified for the same manifest")
        lock_path = next(iter(explicit_locks), None) or manifest_tool.lockfile_path("npm", entries[0][1].manifest_path)
        if lock_path and PurePosixPath(lock_path).name not in {"package-lock.json", "npm-shrinkwrap.json"}:
            raise ValueError(f"npm verification does not support lockfile: {lock_path}")
        lock_content = await manifest_tool.get(owner, name, lock_path, ref) if lock_path else None
        if explicit_locks and lock_content is None:
            raise ValueError(f"Required npm lockfile unavailable: {lock_path}")
        return {
            "tools": [f"node@{node_version}"],
            "command": ["npm", "install", "--dry-run", "--package-lock-only", "--ignore-scripts",
                        "--no-audit", "--no-fund", "--legacy-peer-deps=false",
                        "--strict-peer-deps", "--engine-strict"],
            "files": {"package.json": content, **({PurePosixPath(lock_path).name: lock_content}
                      if lock_path and lock_content is not None else {})},
            "bundles": rank_entries(entries),
        }

