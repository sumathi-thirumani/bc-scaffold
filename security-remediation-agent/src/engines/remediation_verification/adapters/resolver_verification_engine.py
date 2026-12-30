"""phase orchestration for Python, Poetry, uv and NuGet resolvers."""

import logging
import re
import shutil
import tempfile
import time
from pathlib import Path, PurePosixPath
from subprocess import TimeoutExpired

import tomlkit
from packaging.utils import canonicalize_name
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import Version

from .candidate_selection import rank_entries
from .dotnet_resolver import DotNetResolver
from ..manifest_snapshot import collect_manifest_file
from ..schemas.candidate_verification_result import CandidateVerificationResult, VerificationOutcome, VerificationReason
from .python_resolver import PipResolver, PoetryResolver
from ..runner.diagnostics import classify_failure, redact_diagnostic
from ..verification_engine import ResolutionConflict, UnsupportedVerification
from .phase_verification_engine import PhaseVerificationEngine

logger = logging.getLogger(__name__)


class ResolverVerificationEngine(PhaseVerificationEngine):
    """Apply phases to isolated resolver attempts with cumulative accepted pins."""

    retry_phases = frozenset({"patch", "minor", "major"})

    def __init__(self, ecosystem):
        self.ecosystem = ecosystem
        self.is_dotnet = ecosystem in {"nuget", "dotnet"}
        self.manager_name = "dotnet" if self.is_dotnet else "python"

    def normalize_candidate_name(self, name):
        return name.casefold() if self.is_dotnet else canonicalize_name(name)

    @staticmethod
    def classify_candidate_update(current, candidate):
        candidate = Version(candidate)
        if not current:
            return "major"
        current = Version(current)
        if candidate <= current:
            return "other"
        old = (current.release + (0, 0, 0))[:3]
        new = (candidate.release + (0, 0, 0))[:3]
        if new[0] != old[0]:
            return "major"
        return "minor" if new[1] != old[1] else "patch"

    @staticmethod
    def snapshot_retry_state(environment):
        # Each attempt starts with a fresh copy of the staged source files.
        return None

    @staticmethod
    def restore_retry_state(state):
        pass

    async def prepare(self, *, manifest, entries, repo, ref, manifest_tool, runner_context):
        # Reuse repository snapshot collection for candidate orchestration.
        owner, name = repo.get("owner"), repo.get("repo") or repo.get("name")
        kind = "nuget" if self.is_dotnet else self.ecosystem
        snapshot = await collect_manifest_file(
            manifest_tool, owner, name, ref, kind, entries[0][1].manifest_path)
        if snapshot is None:
            raise ValueError(f"Manifest unavailable: {manifest}")
        if snapshot.unsupported_reason:
            raise ValueError(snapshot.unsupported_reason)

        runtime_kind = "dotnet" if self.is_dotnet else "python"
        versions = {item.version_detected for item in (runner_context or [])
                    if item.ecosystem.lower() == runtime_kind and item.version_detected}
        if len(versions) > 1 or (versions and not re.fullmatch(r"\d+(?:\.\d+){0,2}", next(iter(versions)))):
            raise ValueError(f"{runtime_kind} verification requires one numeric runtime version")
        runtime_version = next(iter(versions), None)
        self.manifest_path = PurePosixPath(snapshot.path)
        self.files = {snapshot.path: snapshot.content, **snapshot.support_files}
        if snapshot.lock_path and snapshot.lock_content is not None:
            self.files[snapshot.lock_path] = snapshot.lock_content

        if self.is_dotnet:
            if not runtime_version:
                raise ValueError(".NET verification requires SECURITY_REMEDIATION_PROJECT_DOTNET")
            await self._check_dotnet_inputs(owner, name, ref, manifest_tool)
            self.resolver = DotNetResolver()
            tools = [f"dotnet@{runtime_version}"]
            self.success_note = ("dotnet restore resolved the exact candidate versions in an isolated snapshot; "
                                 "application builds and tests were not run.")
        else:
            data = tomlkit.parse(snapshot.content) if snapshot.path.endswith("pyproject.toml") else {}
            poetry = bool(data.get("tool", {}).get("poetry", {}).get("dependencies"))
            native_uv = bool(snapshot.lock_path and snapshot.lock_path.endswith("uv.lock"))
            if self.ecosystem == "poetry" and not poetry:
                raise ValueError("Poetry verification requires explicit tool.poetry dependencies")
            if poetry and not native_uv and snapshot.lock_content is None:
                raise ValueError("Poetry verification requires poetry.lock")
            if native_uv and snapshot.lock_content is None:
                raise ValueError("Native uv verification requires uv.lock")
            if poetry and not native_uv and not runtime_version:
                raise ValueError("Poetry verification requires SECURITY_REMEDIATION_PROJECT_PYTHON")
            self.resolver = PoetryResolver() if poetry and not native_uv else PipResolver()
            self.resolver._python_version = runtime_version
            self.resolver._native_uv = native_uv
            self.resolver._uv_lock_path = snapshot.lock_path
            self.resolver._poetry_project = poetry
            self.declared_packages = self._python_declarations()
            if poetry and not native_uv:
                # Poetry resolves the provisioned interpreter on PATH within mise exec.
                self.resolver._find_interpreter = lambda version, cwd: "python"
                match = re.search(r"(?m)^\s*#\s*This file is automatically @generated by Poetry\s+(\d+\.\d+\.\d+)\b", snapshot.lock_content)
                if not match:
                    raise ValueError("Cannot determine Poetry version: poetry.lock has no Poetry generator version")
                poetry_version = match.group(1)
                self.resolver._poetry_version = poetry_version
                logger.info("Poetry lockfile generator version: %s", poetry_version)
                tools = [f"python@{runtime_version}", f"poetry@{poetry_version}"]
                self.success_note = (f"Poetry lock resolved the candidate pins for Python {runtime_version} "
                                     "in an isolated snapshot; other Python versions, application builds and tests were not verified.")
            else:
                tools = ["uv@latest"]
                scope = f"for Python {runtime_version}" if runtime_version else "using uv's default Python scope"
                self.success_note = (f"uv resolution completed {scope} with candidate constraints in an isolated snapshot; "
                                     "application builds and tests were not run.")
        return {"tools": tools, "files": self.files, "command": [], "bundles": rank_entries(entries)}

    def _python_declarations(self):
        declared = set()
        for name, content in self.files.items():
            path = PurePosixPath(name)
            if path.name == "pyproject.toml":
                data = tomlkit.parse(content)
                project = data.get("project", {})
                requirements = list(project.get("dependencies", []))
                for values in project.get("optional-dependencies", {}).values():
                    requirements.extend(values)
                poetry = data.get("tool", {}).get("poetry", {})
                for section in (poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})):
                    declared.update(canonicalize_name(key) for key in section if key.lower() != "python")
                for group in poetry.get("group", {}).values():
                    declared.update(canonicalize_name(key) for key in group.get("dependencies", {}))
            elif path == self.manifest_path and path.suffix in {".txt", ".in"}:
                requirements = content.splitlines()
            else:
                continue
            for raw in requirements:
                try:
                    requirement = Requirement(str(raw).split(" #", 1)[0].strip())
                    if not requirement.url:
                        declared.add(canonicalize_name(requirement.name))
                except InvalidRequirement:
                    continue
        return declared

    async def _check_dotnet_inputs(self, owner, name, ref, manifest_tool):
        parent = self.manifest_path.parent
        for directory in (parent, *parent.parents):
            for filename in ("Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "NuGet.Config", "nuget.config", "global.json"):
                path = (directory / filename).as_posix()
                if await manifest_tool.get(owner, name, path, ref) is not None:
                    raise ValueError(f".NET verification requires additional project configuration: {path}")
        if self.manifest_path.suffix.lower() not in {".csproj", ".fsproj", ".vbproj"}:
            raise ValueError(".NET verification requires a project file")
        import xml.etree.ElementTree as ET
        project = ET.fromstring(self.files[self.manifest_path.as_posix()])
        for node in project.iter():
            tag = node.tag.rsplit("}", 1)[-1]
            if tag in {"ProjectReference", "Import"}:
                raise ValueError(f".NET verification does not support {tag} without additional project files")
            if tag == "PackageReference":
                children = [child for child in node if child.tag.rsplit("}", 1)[-1] in {"Version", "VersionOverride"}]
                version = node.get("VersionOverride") or node.get("Version") or (children[0].text if children else None)
                if not version or "$" in version:
                    raise ValueError(".NET verification requires inline literal package versions")

    def _resolve(self, environment, pins, *, candidate=False):
        def run_command(command, cwd, extra_env=None):
            # Do not let a host DOTNET_ROOT override the runtime provisioned by mise.
            safe_env = {key: value for key, value in (extra_env or {}).items() if key != "DOTNET_ROOT"}
            is_resolution = candidate and not (command[0] == 'poetry' and command[1:3] == ['env', 'use'])
            try:
                outcome = environment.execute_at(command, cwd, extra_env=safe_env)
            finally:
                if is_resolution:
                    self.record_verification_attempt()
            if outcome.returncode:
                detail = "\n".join(part.strip() for part in (outcome.stderr, outcome.stdout) if part and part.strip())
                raise ValueError(redact_diagnostic(f"{command[0]} exited {outcome.returncode}: {detail}"))

        self.resolver._run_command = run_command
        with tempfile.TemporaryDirectory(prefix="resolver-", dir=environment.workspace) as directory:
            root = Path(directory)
            for name in self.files:
                relative = PurePosixPath(name)
                if relative.is_absolute() or ".." in relative.parts:
                    raise ValueError("Verification input must be a relative repository path")
                source = (environment.workspace / name).resolve()
                if not source.is_relative_to(environment.workspace):
                    raise ValueError("Verification input escapes the workspace")
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            self.resolver.run_resolver(root, Path(self.manifest_path.parent), {Path(self.manifest_path): pins})

    def verify_baseline(self, environment, prepared):
        try:
            self._resolve(environment, {})
            baseline = {"status": "passed", "exit_code": 0, "stdout": "", "stderr": ""}
        except (OSError, ValueError, TimeoutExpired) as error:
            status = "unsupported" if isinstance(error, UnsupportedVerification) else (
                "timeout" if isinstance(error, TimeoutExpired) else "failed")
            baseline = {"status": status, "exit_code": None, "stdout": "", "stderr": redact_diagnostic(str(error))}
        return {"baseline": baseline, "command": [], "verification_note": self.success_note}

    def _verify_phase_base(self, bundles, environment, verification_command, phase, accepted):
        results, selected = [], {}
        for bundle in bundles:
            for package in bundle.ranked_packages:
                result = CandidateVerificationResult(number=package.number, package=package.package,
                    versions=package.versions, qualifying_versions=package.qualifying_versions,
                    current_version=package.current_version, verification_result=VerificationOutcome.NOT_ATTEMPTED)
                results.append(result)
                if not package.versions:
                    result.verification_notes = "No ranked version is available."
                    continue
                version = package.versions[0]
                try:
                    update_type = self.classify_candidate_update(package.current_version, version)
                except (ValueError, TypeError):
                    result.verification_reason = VerificationReason.UNSUPPORTED
                    result.verification_notes = "Cannot compare the current and candidate versions."
                    continue
                if update_type != phase:
                    result.verification_notes = f"The first ranked version is not a {phase} update."
                    continue
                if version not in package.qualifying_versions:
                    result.verification_reason = VerificationReason.INSUFFICIENT_FIX
                    result.verification_notes = "The first ranked version is not a common qualifying fix."
                    continue
                name = self.normalize_candidate_name(package.package)
                if not self.is_dotnet and name not in self.declared_packages:
                    result.verification_reason = VerificationReason.UNSUPPORTED
                    result.verification_notes = "Candidate is not directly declared in the staged Python manifests."
                    continue
                existing = accepted.get(name) or selected.get(name)
                if existing and existing[0] != version:
                    result.verification_reason = VerificationReason.UNSUPPORTED
                    result.verification_notes = "Candidate conflicts with another selected or verified version."
                    continue
                if name not in selected:
                    selected[name] = (version, [], {})
                selected[name][1].append(result)
        if not selected:
            return results
        pins = {name: item[0] for name, item in {**accepted, **selected}.items()}
        started = time.monotonic()
        logger.info("Verifying %s %s set: %s", self.manager_name, phase, list(pins.items()))
        try:
            self._resolve(environment, pins, candidate=True)
            success, message, reason = True, self.success_note, None
        except (OSError, ValueError, TimeoutExpired) as error:
            success = False
            message = redact_diagnostic(f"{'timeout: ' if isinstance(error, TimeoutExpired) else ''}{error}")
            reason = (VerificationReason.UNSUPPORTED if isinstance(error, UnsupportedVerification) else
                      VerificationReason.DEPENDENCY_CONFLICT if isinstance(error, ResolutionConflict) else
                      classify_failure(message))
            logger.warning("%s %s verification failed: %s", self.manager_name, phase, message)
        logger.info("%s %s set verification status: %s duration=%.2fs", self.manager_name, phase,
                    "passed" if success else "failed", time.monotonic() - started)
        for name, (version, package_results, _) in selected.items():
            for result in package_results:
                result.verification_result = (VerificationOutcome.VERIFIED if success else
                    VerificationOutcome.NOT_VERIFIED if message.startswith("timeout:") else VerificationOutcome.FAILED)
                result.verified_version = version if success else None
                result.verification_reason = reason
                result.verification_notes = message
            if success:
                accepted[name] = selected[name]
        return results


class PipCandidateVerificationEngine(ResolverVerificationEngine):
    """pip, Python, PyPI and uv verification."""


class PoetryCandidateVerificationEngine(ResolverVerificationEngine):
    """Poetry verification, sharing Python resolver infrastructure."""


class DotNetCandidateVerificationEngine(ResolverVerificationEngine):
    """NuGet verification with dotnet restore."""
