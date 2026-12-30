"""verification for standalone Yarn Classic and Yarn 4 projects."""

import json
import asyncio
import fnmatch
import logging
import re
import shutil
import time
from pathlib import PurePosixPath
from subprocess import TimeoutExpired
from semantic_version import NpmSpec, Version as SemVersion

from .candidate_selection import rank_entries
from ..schemas.verification_conflict import VerificationConflict
from ..runner.diagnostics import redact_diagnostic
from .node_verification_engine import NodeVerificationEngine

logger = logging.getLogger(__name__)


def _workspace_member(path, patterns):
    """Match Yarn workspace globs without letting '*' cross path segments."""
    if isinstance(patterns, dict):
        patterns = patterns.get("packages", [])
    if not isinstance(patterns, list) or any(not isinstance(p, str) for p in patterns):
        raise ValueError("Unsupported Yarn workspace patterns")
    parts = tuple(part for part in PurePosixPath(path).parts if part != ".")

    def matches(pattern, remaining):
        if not pattern:
            return not remaining
        if pattern[0] == "**":
            return matches(pattern[1:], remaining) or bool(remaining and matches(pattern, remaining[1:]))
        return bool(remaining and fnmatch.fnmatchcase(remaining[0], pattern[0]) and matches(pattern[1:], remaining[1:]))

    included = False
    excluded = False
    for raw in patterns:
        negative = raw.startswith("!")
        pattern = raw[1:] if negative else raw
        if any(char in pattern for char in "{}()") or pattern.startswith("/"):
            raise ValueError(f"Unsupported Yarn workspace pattern: {raw}")
        if matches(tuple(part for part in PurePosixPath(pattern).parts if part != "."), parts):
            if negative:
                excluded = True
            else:
                included = True
    return included and not excluded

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
                    outcome = environment.execute(["node", "--version"], timeout=30)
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
            ], timeout=60)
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
                diagnostic = environment.execute(["corepack", "yarn", "explain", "peer-requirements"], timeout=60)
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

        yarn_versions = {item.version_detected for item in (runner_context or [])
                         if item.ecosystem.lower() == "yarn" and item.version_detected}
        if len(yarn_versions) > 1:
            raise ValueError("Yarn verification requires one detected Yarn version")
        self.yarn_version = next(iter(yarn_versions), None)
        if self.yarn_version and not re.fullmatch(r"\d+\.\d+\.\d+", self.yarn_version):
            raise ValueError("SECURITY_REMEDIATION_PROJECT_YARN must be an exact Yarn version")

        owner, name = repo.get("owner"), repo.get("repo") or repo.get("name")
        content = await manifest_tool.get(owner, name, manifest, ref)
        if content is None:
            raise ValueError(f"Manifest unavailable: {manifest}")
        data = json.loads(content)
        if not isinstance(data, dict):
            raise ValueError("Yarn verification requires a package.json object")
        parent = PurePosixPath(manifest).parent
        workspace_root = parent if data.get("workspaces") else None
        workspace_data = data if workspace_root is not None else None
        workspace_content = content if workspace_root is not None else None
        if data.get("installConfig", {}).get("pnp"):
            raise ValueError("Yarn Plug'n'Play verification is unsupported")
        for directory in (parent, *parent.parents):
            for config in (".yarnrc", ".yarnrc.yml", ".npmrc"):
                if await manifest_tool.get(owner, name, (directory / config).as_posix(), ref) is not None:
                    raise ValueError("Yarn verification with repository configuration is unsupported")
            if directory != parent:
                ancestor = await manifest_tool.get(owner, name, (directory / "package.json").as_posix(), ref)
                if ancestor:
                    ancestor_data = json.loads(ancestor)
                    if (ancestor_data.get("workspaces") and workspace_root is None and
                            _workspace_member(parent.relative_to(directory).as_posix(), ancestor_data["workspaces"])):
                        workspace_root, workspace_data, workspace_content = directory, ancestor_data, ancestor

        root = workspace_root if workspace_root is not None else parent
        staged = {"package.json": workspace_content if workspace_root is not None else content}
        self.manifest_relative_path = ((parent.relative_to(root) / "package.json").as_posix()
                                       if workspace_root is not None else "package.json")
        if workspace_root is not None:
            if not isinstance(self, YarnClassicVerificationEngine):
                raise ValueError("Yarn Berry workspace verification is unsupported")
            tree = await manifest_tool.repository_tree(owner, name, ref)
            root_prefix = "" if str(root) == "." else root.as_posix() + "/"
            paths = []
            for entry in tree:
                path = entry["path"]
                if not path.startswith(root_prefix) or not path.endswith("/package.json"):
                    continue
                relative = PurePosixPath(path[len(root_prefix):])
                if _workspace_member(relative.parent.as_posix(), workspace_data["workspaces"]):
                    paths.append(path)
            workspace_dirs = {PurePosixPath(path).parent for path in paths}
            for entry in tree:
                path = PurePosixPath(entry["path"])
                if path.name in {".yarnrc", ".yarnrc.yml", ".npmrc"} and any(
                        path.parent == member or path.parent in member.parents for member in workspace_dirs):
                    raise ValueError(f"Yarn verification with repository configuration is unsupported: {path}")
            semaphore = asyncio.Semaphore(8)
            async def fetch(path):
                async with semaphore:
                    return path, await manifest_tool.get(owner, name, path, ref)
            for path, text in await asyncio.gather(*(fetch(path) for path in paths)):
                if text is None:
                    raise ValueError(f"Yarn workspace manifest unavailable: {path}")
                staged[path[len(root_prefix):]] = text
            if self.manifest_relative_path not in staged:
                raise ValueError(f"Yarn workspace member manifest unavailable: {manifest}")
        for file_content in staged.values():
            document = json.loads(file_content)
            if document.get("installConfig", {}).get("pnp"):
                raise ValueError("Yarn Plug'n'Play verification is unsupported")
            for field in (*self.dependency_fields, "resolutions"):
                for spec in document.get(field, {}).values():
                    if isinstance(spec, str) and spec.startswith(("file:", "link:", "workspace:", "portal:", "patch:", "./", "../", "/")):
                        raise ValueError("Yarn local dependencies require additional workspace files")

        lock_path = (root / "yarn.lock").as_posix()
        lock_content = await manifest_tool.get(owner, name, lock_path, ref)
        if not lock_content:
            raise ValueError(f"Yarn verification requires yarn.lock: {lock_path}")
        root_data = json.loads(staged["package.json"])
        self.workspace_manifest_directories = tuple({PurePosixPath(path).parent for path in staged})
        content, additional_tools, source_note = self.prepare_source(root_data, staged["package.json"], lock_content)
        staged["package.json"] = content
        logger.info("Yarn verification runtimes: node=%s yarn=%s workspace=%s",
                    node_version, self.yarn_version, root.as_posix())
        self.berry = isinstance(self, YarnBerryVerificationEngine)
        command = (["corepack", "yarn", "install", "--mode=update-lockfile", "--json"] if self.berry
                   else ["yarn", "install", "--ignore-scripts", "--non-interactive", "--json"])
        env = {"YARN_ENABLE_SCRIPTS": "false", "YARN_ENABLE_IMMUTABLE_INSTALLS": "false"} if self.berry else {}
        self.success_note = (("Yarn 4 lockfile-only resolution confirmed the candidate versions; "
                              "transitive Node engine compatibility is not established. ") if self.berry else
                             (f"Yarn Classic {self.yarn_version} installed and resolved the candidate versions "
                              "in an isolated workspace. "))
        self.success_note += "Peer warnings do not fail verification; lifecycle scripts and application tests were not run."
        self.success_note += source_note
        return {"tools": [f"node@{node_version}"],
                "additional_tools": additional_tools,
                "command": command, "env": env,
                "files": {**staged, "yarn.lock": lock_content},
                "bundles": rank_entries(entries)}

    def verify_baseline(self, environment, prepared):
        cache = environment.workspace / ".yarn-cache"
        environment.env["YARN_CACHE_FOLDER"] = str(cache)
        logger.info("Yarn verification cache reused within workspace: %s", cache)
        if not self.berry:
            tool_dir = environment.workspace / ".verification-tools"
            try:
                tool_dir.mkdir(parents=True, exist_ok=True)
                install = environment.execute_at(["npm", "install", "--prefix", str(tool_dir), "--no-save",
                    "--ignore-scripts", "--no-audit", "--no-fund", "--no-package-lock",
                    f"yarn@{self.yarn_version}"], tool_dir, timeout=600)
                if install.returncode:
                    return {"baseline": {"status": "execution_error", "exit_code": install.returncode,
                        "stdout": "", "stderr": redact_diagnostic(install.stderr or install.stdout or "Yarn provisioning failed")},
                        "command": prepared["command"]}
                yarn_cli = tool_dir / "node_modules" / "yarn" / "bin" / "yarn.js"
                prepared = {**prepared, "command": ["node", str(yarn_cli), *prepared["command"][1:]]}
            except (OSError, TimeoutExpired) as error:
                return {"baseline": {"status": "timeout" if isinstance(error, TimeoutExpired) else "execution_error",
                    "exit_code": None, "stdout": "", "stderr": redact_diagnostic(str(error))}, "command": prepared["command"]}
        prepared = {**prepared, "command": self.baseline_command(environment, prepared["command"])}
        result = super().verify_baseline(environment, prepared)
        self.baseline_peer_warnings = self._peer_warnings(result["baseline"].get("stdout", ""))
        for warning in self.baseline_peer_warnings:
            logger.warning("Yarn baseline peer warning: %s", warning)
        result["verification_note"] = self.success_note
        return result

    @staticmethod
    def _peer_warnings(output):
        warnings = set()
        for line in (output or "").splitlines():
            try:
                item = json.loads(line)
            except (TypeError, ValueError):
                continue
            if not isinstance(item, dict):
                continue
            message = str(item.get("data", ""))
            if item.get("type") == "warning" and "peer" in message.casefold():
                warnings.add(redact_diagnostic(message))
        return warnings

    def candidate_success_note(self, outcome):
        if self.berry:
            return self.success_note
        warnings = self._peer_warnings(outcome.stdout) - getattr(self, "baseline_peer_warnings", set())
        if not warnings:
            return self.success_note
        for warning in sorted(warnings):
            logger.warning("Yarn candidate peer warning absent from baseline: %s", warning)
        return f"{self.success_note} Peer warnings not present in the baseline: {'; '.join(sorted(warnings))}"

    def _clear_classic_installs(self, root):
        if self.berry:
            return
        for directory in self.workspace_manifest_directories:
            path = root / str(directory) / "node_modules"
            if path.is_symlink():
                path.unlink()
            elif path.is_dir():
                shutil.rmtree(path)

    def after_failed_resolution(self, environment):
        self._clear_classic_installs(environment.workspace)

    def restore_retry_state(self, state):
        super().restore_retry_state(state)
        _, _, locks = state
        self._clear_classic_installs(next(iter(locks)).parent)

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
            root = environment.workspace.resolve()
            target_dir = (root / getattr(self, "manifest_relative_path", "package.json")).parent
            for name, version in versions.items():
                path = None
                for directory in (target_dir, *target_dir.parents):
                    if not directory.is_relative_to(root):
                        break
                    candidate = (directory / "node_modules" / name / "package.json").resolve()
                    if candidate.is_relative_to(root) and candidate.is_file():
                        path = candidate
                        break
                if path is None:
                    return f"Yarn did not install the requested {name}@{version}"
                try:
                    installed = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as error:
                    return f"Cannot inspect installed {name}: {type(error).__name__}"
                if installed.get("name", "").casefold() != name or installed.get("version") != version:
                    return f"Yarn did not resolve the requested {name}@{version}"
        return None


class YarnClassicVerificationEngine(YarnVerificationEngine):
    """Verify a Classic project using its selected Yarn 1 version."""

    def prepare_source(self, data, content, lock_content):
        if not re.search(r"^# yarn lockfile v1\s*$", lock_content, re.MULTILINE):
            raise ValueError("Yarn Classic verification requires a Yarn Classic lockfile")
        manager = data.get("packageManager") or (f"yarn@{self.yarn_version}" if self.yarn_version else "")
        if manager and not re.fullmatch(r"yarn@1\.\d+\.\d+(?:\+sha(?:224|256|384|512)\.[0-9a-f]+)?", manager):
            raise ValueError("Yarn Classic requires a matching exact Yarn 1.x packageManager version")
        self.yarn_version = self.yarn_version or (manager.split("@", 1)[1].split("+", 1)[0] if manager else None)
        if not self.yarn_version or not self.yarn_version.startswith("1."):
            raise ValueError("Yarn Classic verification requires a selected Yarn 1.x version")
        return content, [], ""


class YarnBerryVerificationEngine(YarnVerificationEngine):
    """Verify supported Yarn 4 projects using their declared Yarn version."""

    def prepare_source(self, data, content, lock_content):
        if not re.search(r"^__metadata:\s*$", lock_content, re.MULTILINE):
            raise ValueError("Yarn Berry verification requires a Berry lockfile")
        manager = data.get("packageManager") or (f"yarn@{self.yarn_version}" if self.yarn_version else "")
        if not re.fullmatch(r"yarn@4\.\d+\.\d+(?:\+sha(?:224|256|384|512)\.[0-9a-f]+)?", manager):
            raise ValueError("Yarn Berry verification requires an exact Yarn 4.x packageManager version")
        if self.yarn_version:
            if not self.yarn_version.startswith("4."):
                raise ValueError("Yarn Berry verification requires a selected Yarn 4.x version")
            data["packageManager"] = f"yarn@{self.yarn_version}"
            return json.dumps(data), [], ""
        self.yarn_version = manager.split("@", 1)[1].split("+", 1)[0]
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
