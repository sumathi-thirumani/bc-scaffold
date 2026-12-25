"""Collect pip/Python candidates with pip-check-updates, uv-upsync or Poetry in dry-run mode."""
import asyncio
import json
import logging
import re
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from ...models.remediation_plan import RemediationPlan
from ...utils.subprocess_env import minimal_subprocess_env
from .update_triage import add_update_triage
from ..remediation_verification.runner.environment_manager import EnvironmentManager

try:
    import tomllib
except ImportError:
    import tomli as tomllib

logger = logging.getLogger(__name__)

PYTHON_ECOSYSTEMS = frozenset({"pip", "pypi", "python", "poetry", "uv"})


class PythonCompatibleVersionReviewer:
    """Collect Python compatibility candidates without editing repository files.

    Core idea: choose a dry-run tool for the manifest format, parse supported version
    output, and update recommendations or optional additional updates. Suggestions
    remain separate from uv resolution verification."""
    def __init__(self, manifest_tool, additional_updates=False):
        self.manifest_tool = manifest_tool
        self.additional_updates = additional_updates

    @staticmethod
    def _declared_constraints(text):
        data = tomllib.loads(text)
        project = data.get('project', {})
        requirements = list(project.get('dependencies', []))
        for group in project.get('optional-dependencies', {}).values():
            requirements.extend(group)
        for group in data.get('dependency-groups', {}).values():
            requirements.extend(group)
        found = {}
        for raw in requirements:
            if not isinstance(raw, str):
                continue
            try:
                requirement = Requirement(raw)
            except InvalidRequirement:
                continue
            name = canonicalize_name(requirement.name)
            value = str(requirement.specifier)
            if value:
                found.setdefault(name, set()).add(value)
        return {name: next(iter(values)) for name, values in found.items() if len(values) == 1}

    @staticmethod
    def _pinned_requirements(text, packages):
        selected = {}
        conflicting = set()
        for line in text.splitlines():
            # Hash-pinned lines look like "name==1.0 \" or "name==1.0 --hash=sha256:...".
            line = re.split(r"\s--", line.split(" #", 1)[0].strip().rstrip("\\").strip(), maxsplit=1)[0]
            try:
                requirement = Requirement(line)
            except InvalidRequirement:
                continue
            name = canonicalize_name(requirement.name)
            specs = list(requirement.specifier)
            if (packages is not None and name not in packages) or requirement.url or len(specs) != 1:
                continue
            spec = specs[0]
            if spec.operator != "==":
                continue
            try:
                Version(spec.version)
            except InvalidVersion:
                continue
            if name in selected and selected[name] != spec.version:
                conflicting.add(name)
            selected[name] = spec.version
        # Differently pinned copies (for example per environment marker) cannot map to one candidate.
        for name in conflicting:
            logger.warning("Skipping %s: multiple pinned versions", name)
            del selected[name]
        return selected

    @classmethod
    def _run_pcu(cls, text, packages, python_version=None):
        declared = cls._pinned_requirements(text, packages)
        if not declared:
            return {}
        executable = (shutil.which("pcu") or shutil.which("pcu.exe")) if not python_version else None
        if executable is not None:
            command = [executable]
        else:
            uvx = shutil.which("uvx") or shutil.which("uvx.exe")
            if uvx is None:
                raise RuntimeError("pip-check-updates (pcu) or uvx is required for Python compatible version review")
            command = [uvx, "--from", "pip-check-updates", "pcu"]
        with tempfile.TemporaryDirectory(prefix="pcu_review_") as tmp:
            # Only selected literal pins are written to a temporary requirements.txt; repository
            # includes and index directives must not cause local file reads or change registry configuration.
            Path(tmp, "requirements.txt").write_text(
                "".join(f"{name}=={version}\n" for name, version in declared.items()),
                encoding="utf-8",
            )
            environment = EnvironmentManager.for_runtime(tmp, "python", python_version)
            if environment:
                interpreter = EnvironmentManager.require_success(environment.execute(["python", "-c", "import sys; print(sys.executable)"]), "Python discovery").stdout.strip()
                environment.env["UV_PYTHON"] = interpreter
                result = environment.execute([*command, "requirements.txt", "-t", "minor", "-x", "--no_color", "--no_recursive"])
            else:
                result = subprocess.run(
                [*command, "requirements.txt", "-t", "minor", "-x", "--no_color", "--no_recursive"],
                cwd=tmp, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=300,
                env=minimal_subprocess_env({"NO_COLOR": "1", "PYTHONUTF8": "1"}),
                )
        if result.returncode:
            raise RuntimeError(f"pcu exited with code {result.returncode}: {result.stderr.strip()[:500]}")
        candidates = cls._pinned_requirements(result.stdout, declared)
        return {
            name: version for name, version in candidates.items()
            if Version(version) > Version(declared[name])
            and Version(version).major == Version(declared[name]).major
            and not Version(version).is_prerelease and not Version(version).is_devrelease
        }

    @staticmethod
    def _run_uv_upsync(text, packages, python_version=None):
        executable = shutil.which("uvx") or shutil.which("uvx.exe")
        if executable is None:
            raise RuntimeError("uvx is required for uv compatible version review")
        args = [executable, "uv-upsync", "--max-bump", "minor", "--dry-run",
                "--format", "json", "--all-groups", "--color", "never"]
        for name in sorted(packages or ()):
            args.extend(["--upgrade-package", name])
        with tempfile.TemporaryDirectory(prefix="uv_upsync_review_") as tmp:
            Path(tmp, "pyproject.toml").write_text(text, encoding="utf-8")
            environment = EnvironmentManager.for_runtime(tmp, "python", python_version)
            if environment:
                interpreter = EnvironmentManager.require_success(environment.execute(["python", "-c", "import sys; print(sys.executable)"]), "Python discovery").stdout.strip()
                environment.env["UV_PYTHON"] = interpreter
                result = environment.execute(args)
            else:
                result = subprocess.run(
                args, cwd=tmp, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=300,
                env=minimal_subprocess_env({"NO_COLOR": "1"}),
                )
        if result.returncode:
            raise RuntimeError(f"uv-upsync exited with code {result.returncode}")
        try:
            payload = json.loads(result.stdout)
            updates = payload["updated"]
            if not isinstance(updates, list):
                raise ValueError("Expected an updated list")
            candidates = {}
            for update in updates:
                name = canonicalize_name(update["name"])
                old, new = Version(update["old"]), Version(update["new"])
                if packages is not None and name not in packages or new <= old or new.major != old.major:
                    continue
                if new.is_prerelease or new.is_devrelease:
                    continue
                previous = candidates.get(name)
                if previous is not None and Version(previous) != new:
                    raise ValueError(f"Conflicting uv candidates for {name}")
                candidates[name] = update["new"]
            return candidates
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("Invalid uv-upsync JSON report") from exc

    @staticmethod
    def _poetry_versions(data, packages):
        versions = {}
        ambiguous = set()
        poetry = data.get("tool", {}).get("poetry", {})
        sections = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
        sections.extend(group.get("dependencies", {}) for group in poetry.get("group", {}).values())
        for section in sections:
            for raw_name, value in section.items():
                name = canonicalize_name(raw_name)
                if packages is not None and name not in packages:
                    continue
                # Poetry allows multiple declarations for different Python versions or platforms.
                alternatives = value if isinstance(value, list) else [value]
                if not alternatives:
                    ambiguous.add(name)
                for alternative in alternatives:
                    constraint = alternative.get("version", "") if isinstance(alternative, dict) else alternative
                    # Poetry up emits a caret, tilde or >= constraint with its selected version.
                    match = (re.fullmatch(r"(?:\^|~=|~|>=|==)?\s*(\d+(?:\.\d+)*(?:[a-zA-Z0-9.+-]*))", constraint)
                             if isinstance(constraint, str) else None)
                    if match:
                        versions.setdefault(name, set()).add(match.group(1))
                    else:
                        ambiguous.add(name)
        project = data.get("project", {})
        requirements = list(project.get("dependencies", []))
        for group in project.get("optional-dependencies", {}).values():
            requirements.extend(group)
        for raw in requirements:
            requirement = Requirement(raw)
            name = canonicalize_name(requirement.name)
            specs = list(requirement.specifier)
            if (packages is None or name in packages) and len(specs) == 1 and specs[0].operator in {">=", "==", "~="}:
                versions.setdefault(name, set()).add(specs[0].version)
        # Different constraints for one package cannot be represented by one candidate.
        return {name: next(iter(values)) for name, values in versions.items()
                if len(values) == 1 and name not in ambiguous}

    @classmethod
    def _run_poetry_up(cls, text, packages, python_version=None):
        executable = shutil.which("poetry") or shutil.which("poetry.exe")
        if executable is None:
            raise RuntimeError("Poetry is required; install poetry-plugin-up with poetry self add poetry-plugin-up")
        original = cls._poetry_versions(tomllib.loads(text), packages)
        with tempfile.TemporaryDirectory(prefix="poetry_up_review_") as tmp:
            Path(tmp, "pyproject.toml").write_text(text, encoding="utf-8")
            command = [executable, "up", "--dry-run", "--no-ansi", "--no-interaction",
                       *(["--", *sorted(packages)] if packages is not None else [])]
            environment = EnvironmentManager.for_runtime(tmp, "python", python_version)
            if environment:
                interpreter = EnvironmentManager.require_success(environment.execute(["python", "-c", "import sys; print(sys.executable)"]), "Python discovery").stdout.strip()
                EnvironmentManager.require_success(environment.execute([executable, "env", "use", interpreter, "--no-ansi", "--no-interaction"]), "poetry env use")
                result = environment.execute(command)
            else:
                result = subprocess.run(
                command,
                cwd=tmp, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=300,
                env=minimal_subprocess_env({"NO_COLOR": "1"}),
                )
        if result.returncode:
            diagnostic = (result.stderr or result.stdout or "").strip()[:500]
            raise RuntimeError(f"poetry up exited with code {result.returncode}"
                               + (f": {diagnostic}" if diagnostic else "; no diagnostic output"))
        # The plugin can print 'No new version' notices before the TOML document.
        output = result.stdout
        lines = output.splitlines()
        while lines and lines[0].startswith("No new version for "):
            lines.pop(0)
        updated = cls._poetry_versions(tomllib.loads("\n".join(lines)), packages)
        return {name: version for name, version in updated.items()
                if name in original and Version(version) > Version(original[name])
                and Version(version).major == Version(original[name]).major
                and not Version(version).is_prerelease and not Version(version).is_devrelease}

    async def review(self, plan: RemediationPlan, repo: dict[str, str], *, ref=None):
        """Collect candidates per Python manifest and map supported output back to recommendations."""
        by_manifest = {}
        notes = []
        for bundle in plan.remediation_plan_bundles:
            for package in bundle.packages:
                if package.ecosystem.lower() not in PYTHON_ECOSYSTEMS:
                    continue
                triage = package
                if not triage.manifest_path:
                    continue
                manifest = PurePosixPath(triage.manifest_path.replace("\\", "/"))
                if manifest.name in {"pyproject.toml", "uv.lock", "poetry.lock"}:
                    path = manifest.with_name("pyproject.toml").as_posix()
                else:
                    path = self.manifest_tool.declaration_path(package.ecosystem, triage.manifest_path)
                if path and (PurePosixPath(path).suffix in {".in", ".txt"}
                             or PurePosixPath(path).name == "pyproject.toml"):
                    by_manifest.setdefault(path, []).extend(
                            (recommendation, triage) for recommendation in triage.package_upgrade_recommendations
                        )
                else:
                    notes.append(f"{triage.manifest_path}: unsupported requirements format")
        owner = repo.get("owner")
        repository = repo.get("repo") or repo.get("name")
        if by_manifest and (not owner or not repository):
            raise ValueError("Repository owner and name are required for Python review")
        for path, entries in sorted(by_manifest.items()):
            if not entries:
                logger.warning("Python review failed for %s: no recommendations available", path)
                continue
            try:
                text = await self.manifest_tool.get(owner, repository, path, ref)
                # Requirements lockfiles conventionally map to a sibling .in file,
                # but many projects maintain the .txt file directly.
                fallback = PurePosixPath(path).with_suffix('.txt').as_posix() if path.endswith('.in') else None
                source_paths = {PurePosixPath(triage.manifest_path.replace('\\', '/')).as_posix()
                                for _, triage in entries}
                if text is None and fallback in source_paths:
                    text = await self.manifest_tool.get(owner, repository, fallback, ref)
                    if text is not None:
                        logger.info('Python review: %s unavailable; using %s', path, fallback)
                        path = fallback
                if text is None:
                    raise ValueError(f"Cannot fetch {path}")
                names = {canonicalize_name(package.package) for package, _ in entries}
                is_uv = PurePosixPath(path).name == "pyproject.toml"
                is_poetry = is_uv and (
                    any(triage.ecosystem.lower() == "poetry"
                        or PurePosixPath(triage.manifest_path).name == "poetry.lock"
                        for package, triage in entries)
                    or "poetry" in tomllib.loads(text).get("tool", {})
                )
                runner = self._run_poetry_up if is_poetry else (
                    self._run_uv_upsync if is_uv else self._run_pcu
                )
                version = EnvironmentManager.runtime_version(repo, "python")
                args = (text, None if self.additional_updates else names)
                candidates = await asyncio.to_thread(runner, *args, version) if version else await asyncio.to_thread(runner, *args)
                if self.additional_updates:
                    first = entries[0][1]
                    constraints = self._declared_constraints(text) if is_uv and not is_poetry else {}
                    for name, version in sorted(candidates.items()):
                        if name not in names:
                            declared = constraints.get(name, '')
                            specs = list(Requirement(f'{name}{declared}').specifier) if declared else []
                            suggested = f'{specs[0].operator}{version}' if len(specs) == 1 and specs[0].operator in {'==', '>=', '~='} else ''
                            add_update_triage(plan, lambda t: t is first, name, "", version, declared, suggested)
                for recommendation, triage in entries:
                    name = canonicalize_name(recommendation.package)
                    candidate = candidates.get(name)
                    if not candidate:
                        recommendation.compatible_review_status = "no_upgrade"
                        continue
                    triage.compatible_versions[recommendation.package] = candidate
                    recommendation.compatible_review_status = "upgrade_found"
                tool_name = "poetry up" if is_poetry else ("uv-upsync" if is_uv else "pcu")
                notes.append(f"{path}: {len(candidates)} {tool_name} same-major candidate(s); "
                             "not security-verified or install-tested")
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                notes.append(f"{path}: FAILED: {exc}")
                logger.warning("Python review failed for %s: %s", path, exc)
                for recommendation, _ in entries:
                    recommendation.compatible_review_status = "review_failed"
        for note in notes:
            logger.info("Python reconciliation: %s", note)
        return plan
