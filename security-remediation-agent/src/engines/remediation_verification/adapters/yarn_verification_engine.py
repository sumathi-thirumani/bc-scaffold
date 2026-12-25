"""verification for standalone Yarn Classic and Yarn 4 projects."""

import json
import logging
import re
import time
from pathlib import PurePosixPath
from subprocess import TimeoutExpired
from semantic_version import NpmSpec, Version as SemVersion

from .candidate_selection import rank_entries
from ..schemas.verification_conflict import VerificationConflict
from ..runner.diagnostics import redact_diagnostic
from .node_verification_engine import NodeVerificationEngine

logger = logging.getLogger(__name__)

class YarnVerificationEngine(NodeVerificationEngine):
    """Resolve ranked upgrades using Yarn's lockfile or installed package tree."""

    manager_name = "yarn"
    retry_phases = frozenset({"patch", "minor", "major"})
    lockfile_names = ("yarn.lock",)
    dependency_fields = ("dependencies", "devDependencies", "optionalDependencies")

    def inspect_candidate(self, environment, package, version):
        metadata = self.candidate_metadata(environment, package, version)
        engines = metadata.get("metadata", {}).get("engines", {})
        node_range = engines.get("node") if isinstance(engines, dict) else None
        if isinstance(node_range, str) and node_range.strip():
            try:
                if "_node_version" not in self.__dict__:
                    outcome = environment.execute(["node", "--version"])
                    if outcome.returncode:
                        return metadata, None
                    self._node_version = SemVersion(outcome.stdout.strip().lstrip("v"))
                if not NpmSpec(node_range).match(self._node_version):
                    return metadata, VerificationConflict(package=package, candidate_version=version,
                                                          constraint="Node", required=node_range,
                                                          actual=str(self._node_version))
            except (OSError, TimeoutExpired, TypeError, ValueError):
                pass
        return metadata, None

    def record_candidate_evidence(self, result, version, evidence):
        result.candidate_metadata[version] = evidence

    def candidate_metadata(self, environment, package, version):
        """Collect registry metadata for Yarn diagnostics and Node checks."""
        cache = self.__dict__.setdefault("_metadata_cache", {})
        key = (package.casefold(), version)
        if key in cache:
            return cache[key]
        started = time.monotonic()
        try:
            response = environment.execute([
                "npm", "view", f"{package}@{version}", "peerDependencies", "engines", "--json",
            ])
        except (OSError, TimeoutExpired) as error:
            return {"status": "error", "message": redact_diagnostic(str(error))}
        finally:
            logger.info("%s metadata lookup duration: package=%s version=%s seconds=%.2f",
                        self.manager_name, package, version, time.monotonic() - started)
        if response.returncode != 0:
            return {"status": "error", "message": redact_diagnostic((response.stderr or response.stdout or "npm view failed").strip())}
        try:
            metadata = json.loads(response.stdout) if response.stdout.strip() else {}
        except ValueError:
            return {"status": "error", "message": "npm view returned invalid JSON"}
        result = {"status": "available", "metadata": metadata}
        cache[key] = result
        return result

    def diagnose_failure(self, environment, selected):
        if self.berry:
            try:
                diagnostic = environment.execute(["corepack", "yarn", "explain", "peer-requirements"])
                logger.info("Yarn peer requirements diagnostic: returncode=%s\nstdout:\n%s\nstderr:\n%s",
                            diagnostic.returncode, redact_diagnostic(diagnostic.stdout or "(empty)"),
                            redact_diagnostic(diagnostic.stderr or "(empty)"))
            except (OSError, TimeoutExpired):
                logger.exception("Yarn peer requirements diagnostic could not complete")
        else:
            logger.info("Yarn Classic peer diagnostics from npm view (declared metadata):")
            for package, (version, _, metadata) in selected.items():
                logger.info("Yarn Classic npm view: package=%s version=%s result=%s",
                            package, version, redact_diagnostic(str(metadata)))

    async def prepare(self, *, manifest, entries, repo, ref, manifest_tool, runner_context):
        node_versions = {item.version_detected for item in (runner_context or [])
                         if item.ecosystem.lower() in {"npm", "npm_and_yarn", "node", "nodejs"}
                         and item.version_detected}
        if len(node_versions) != 1:
            raise ValueError("Yarn verification requires one detected Node version; set SECURITY_REMEDIATION_PROJECT_NODE")
        node_version = node_versions.pop()
        if not re.fullmatch(r"\d+(?:\.\d+){0,2}", node_version):
            raise ValueError("SECURITY_REMEDIATION_PROJECT_NODE must be a numeric Node version")

        owner, name = repo.get("owner"), repo.get("repo") or repo.get("name")
        content = await manifest_tool.get(owner, name, manifest, ref)
        if content is None:
            raise ValueError(f"Manifest unavailable: {manifest}")
        data = json.loads(content)
        if not isinstance(data, dict):
            raise ValueError("Yarn verification requires a package.json object")
        if data.get("workspaces") or data.get("installConfig", {}).get("pnp"):
            raise ValueError("Yarn workspaces and Plug'n'Play verification are unsupported")
        for field in (*self.dependency_fields, "resolutions"):
            for spec in data.get(field, {}).values():
                if isinstance(spec, str) and spec.startswith(("file:", "link:", "workspace:", "portal:", "patch:", "./", "../", "/")):
                    raise ValueError("Yarn local dependencies require additional workspace files")

        parent = PurePosixPath(manifest).parent
        for directory in (parent, *parent.parents):
            for config in (".yarnrc", ".yarnrc.yml", ".npmrc"):
                if await manifest_tool.get(owner, name, (directory / config).as_posix(), ref) is not None:
                    raise ValueError("Yarn verification with repository configuration is unsupported")
            if directory != parent:
                ancestor = await manifest_tool.get(owner, name, (directory / "package.json").as_posix(), ref)
                if ancestor and json.loads(ancestor).get("workspaces"):
                    raise ValueError("Yarn workspace verification is unsupported")

        lock_path = (parent / "yarn.lock").as_posix()
        lock_content = await manifest_tool.get(owner, name, lock_path, ref)
        if not lock_content:
            raise ValueError(f"Yarn verification requires yarn.lock: {lock_path}")
        content, additional_tools, source_note = self.prepare_source(data, content, lock_content)
        self.berry = True
        command = ["corepack", "yarn", "install", "--mode=update-lockfile", "--json"]
        env = {"YARN_ENABLE_SCRIPTS": "false", "YARN_ENABLE_IMMUTABLE_INSTALLS": "false"}
        self.success_note = ("Yarn 4 lockfile-only resolution confirmed the candidate versions; "
                             "peer warnings do not fail verification, transitive Node engine compatibility "
                             "is not established, and scripts were skipped.")
        self.success_note += source_note
        return {"tools": [f"node@{node_version}"],
                "additional_tools": additional_tools,
                "command": command, "env": env,
                "files": {"package.json": content, "yarn.lock": lock_content},
                "bundles": rank_entries(entries)}

    def verify_baseline(self, environment, prepared):
        cache = environment.workspace / ".yarn-cache"
        environment.env["YARN_CACHE_FOLDER"] = str(cache)
        logger.info("Yarn verification cache reused within workspace: %s", cache)
        prepared = {**prepared, "command": self.baseline_command(environment, prepared["command"])}
        result = super().verify_baseline(environment, prepared)
        result["verification_note"] = self.success_note
        return result

    def prepare_source(self, data, content, lock_content):
        raise NotImplementedError("Select a Yarn Classic or Yarn Berry engine")

    def baseline_command(self, environment, command):
        return command

    def check_candidate_versions(self, environment, selected):
        versions = {name: item[0] for name, item in selected.items()}
        if self.berry:
            try:
                _check_berry_lock(environment.workspace / "yarn.lock", versions)
            except (OSError, ValueError) as error:
                return str(error)
        else:
            root = (environment.workspace / "node_modules").resolve()
            for name, version in versions.items():
                path = (root / name / "package.json").resolve()
                if not path.is_relative_to(root) or not path.is_file():
                    return f"Yarn did not install the requested {name}@{version}"
                try:
                    installed = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as error:
                    return f"Cannot inspect installed {name}: {type(error).__name__}"
                if installed.get("name", "").casefold() != name or installed.get("version") != version:
                    return f"Yarn did not resolve the requested {name}@{version}"
        return None


class YarnClassicVerificationEngine(YarnVerificationEngine):
    """Screen a Classic project with Yarn 4 in a temporary workspace."""

    def prepare_source(self, data, content, lock_content):
        if not re.search(r"^# yarn lockfile v1\s*$", lock_content, re.MULTILINE):
            raise ValueError("Yarn Classic verification requires a Yarn Classic lockfile")
        manager = data.get("packageManager") or "yarn@1.22.22"
        if not re.fullmatch(r"yarn@1\.\d+\.\d+(?:\+sha(?:224|256|384|512)\.[0-9a-f]+)?", manager):
            raise ValueError("Yarn Classic requires a matching exact Yarn 1.x packageManager version")
        data["packageManager"] = "yarn@4.6.0"
        return (json.dumps(data), ["node@20"],
                " The original project uses Yarn Classic; its resolver was not checked.")

    def baseline_command(self, environment, command):
        return [environment.mise, "exec", "node@20", "--", *command]


class YarnBerryVerificationEngine(YarnVerificationEngine):
    """Verify supported Yarn 4 projects using their declared Yarn version."""

    def prepare_source(self, data, content, lock_content):
        if not re.search(r"^__metadata:\s*$", lock_content, re.MULTILINE):
            raise ValueError("Yarn Berry verification requires a Berry lockfile")
        manager = data.get("packageManager") or ""
        if not re.fullmatch(r"yarn@4\.\d+\.\d+(?:\+sha(?:224|256|384|512)\.[0-9a-f]+)?", manager):
            raise ValueError("Yarn Berry verification requires an exact Yarn 4.x packageManager version")
        return content, [], ""


def _check_berry_lock(path, upgrades):
    if not path.is_file():
        raise ValueError("Yarn did not produce yarn.lock")
    text = path.read_text(encoding="utf-8")
    entries = {}
    current = None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            key = line[:-1]
            try:
                current = json.loads(key) if key.startswith('"') else key
            except json.JSONDecodeError:
                current = None
        elif current and line.startswith("  resolution: "):
            value = line.split(": ", 1)[1].strip()
            try:
                resolution = json.loads(value) if value.startswith('"') else value
            except json.JSONDecodeError:
                continue
            for descriptor in current.split(", "):
                entries[descriptor.casefold()] = resolution
    for name, version in upgrades.items():
        descriptor = f"{name}@npm:{version}".casefold()
        resolution = entries.get(descriptor, "")
        if resolution.casefold() != descriptor:
            raise ValueError(f"Yarn lockfile does not resolve the requested {name}=={version}")
