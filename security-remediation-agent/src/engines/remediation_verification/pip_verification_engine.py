"""Python (pip/uv) resolution-only verification through `uv pip compile`."""
import json
import re
import shutil
import subprocess

import tomlkit
from packaging.version import InvalidVersion, Version

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .verification_engine import UnsupportedVerification, VerificationEngine, run

PYTHON_ECOSYSTEMS = frozenset({"pip", "pypi", "python", "poetry", "uv"})


class PythonVerificationEngine(VerificationEngine):
    """Verify Python pins with uv pip compile and joint constraints.

    Core idea: replace selected requirement specifiers, retain unrelated constraints,
    compile the graph, and confirm selected versions in the output. Native Poetry
    and uv workspace resolution are unsupported unless handled by Poetry dry-run."""
    @staticmethod
    def normalize_name(name):
        return canonicalize_name(name)

    def verify(self, manifest_file, recommendations, compatible_versions=None, runner_context=None):
        versions = {item.version_detected for item in (runner_context or [])
                    if item.ecosystem == 'python' and item.version_detected}
        self._python_version = next(iter(versions)) if len(versions) == 1 else None
        if self._python_version and not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', self._python_version):
            raise UnsupportedVerification('Detected project Python must be a numeric major.minor version')
        data = tomlkit.parse(manifest_file.content) if manifest_file.path.endswith('pyproject.toml') else {}
        self._poetry_project = bool(data.get('tool', {}).get('poetry', {}).get('dependencies'))
        if self._poetry_project:
            if not manifest_file.lock_path or manifest_file.lock_content is None:
                raise UnsupportedVerification('Poetry dry-run verification requires poetry.lock')
            manifest_file.verification_note = ('Verification uses poetry update --dry-run with exact candidate pins; '
                'no project dependencies are installed. Resolution does not verify an application build.')
        elif self._python_version:
            manifest_file.verification_note = (f'uv verification targets Python {self._python_version} '
                                               'from the workflow python_version input; '
                                               'this may not match the deployed runtime.')
        if manifest_file.path.endswith('pyproject.toml') and not self._poetry_project:
            detail = (
                "Verification uses uv resolution of static project dependencies; poetry.lock is not used. "
                "Resolution uses the runner platform and does not verify a Poetry lock."
            )
            manifest_file.verification_note = ' '.join(filter(None, [manifest_file.verification_note, detail]))
        return super().verify(manifest_file, recommendations, compatible_versions)

    def run_resolver(self, snapshot, project, targets):
        """Compile one supported Python manifest with exact constraints and confirm selected versions."""
        import tomli
        if len(targets) != 1:
            raise UnsupportedVerification("Multiple Python manifests require an explicit shared resolution input")
        manifest, upgrades = next(iter(targets.items()))
        if manifest.name == 'pyproject.toml' and getattr(self, '_poetry_project', False):
            self._run_poetry_dry_run(snapshot / manifest, upgrades)
            return
        if manifest.name == "pyproject.toml":
            data = tomli.loads((snapshot / manifest).read_text(encoding="utf-8"))
            for parent in [project, *project.parents]:
                candidate = snapshot / parent / "pyproject.toml"
                if candidate.exists() and tomli.loads(candidate.read_text(encoding="utf-8")).get("tool", {}).get("uv", {}).get("workspace"):
                    raise UnsupportedVerification("uv workspace verification requires a native workspace lock engine")
            self._pin_pyproject(snapshot / manifest, data, upgrades)
        if manifest.suffix in {".txt", ".in"}:
            self._pin_requirements(snapshot / manifest, upgrades)
        constraint = snapshot / project / ".remediation-constraints.txt"
        constraint.write_text("".join(f"{name}=={version}\n" for name, version in upgrades.items()), encoding="utf-8")
        output = snapshot / project / ".remediation-resolved.txt"
        # Proposed pins replace only selected requirements; other constraints remain in force.
        command = ["uv", "pip", "compile", manifest.name, "--constraint", constraint.name,
                   "--only-binary", ":all:", "--output-file", output.name]
        if getattr(self, '_python_version', None):
            command.extend(['--python-version', self._python_version])
        run(command, snapshot / project)
        resolved = self._resolved_versions(output)
        for name, version in upgrades.items():
            if resolved.get(canonicalize_name(name)) != version:
                raise ValueError(f"Resolved graph does not contain the requested {name}=={version}")

    def _run_poetry_dry_run(self, manifest, upgrades):
        document = tomlkit.parse(manifest.read_text(encoding='utf-8'))
        poetry = document['tool']['poetry']
        if document.get('project', {}).get('dependencies') or document.get('project', {}).get('optional-dependencies'):
            raise UnsupportedVerification('Mixed Poetry and project dependency declarations require a richer snapshot')
        sections = [poetry.get('dependencies', {}), poetry.get('dev-dependencies', {})]
        sections.extend(group.get('dependencies', {}) for group in poetry.get('group', {}).values())
        pins = {canonicalize_name(name): version for name, version in upgrades.items()}
        for version in pins.values():
            try:
                Version(version)
            except InvalidVersion as exc:
                raise UnsupportedVerification(f'Invalid Poetry candidate version: {version}') from exc
        found = set()
        for section in sections:
            for name, declaration in section.items():
                items = declaration if isinstance(declaration, list) else [declaration]
                if any(isinstance(item, dict) and 'path' in item for item in items):
                    raise UnsupportedVerification('Poetry path dependencies require a richer snapshot')
                key = canonicalize_name(name)
                if key not in pins:
                    continue
                if isinstance(declaration, str):
                    section[name] = pins[key]
                elif isinstance(declaration, dict) and 'version' in declaration and not any(
                        item in declaration for item in ('git', 'url', 'path')):
                    declaration['version'] = pins[key]
                else:
                    raise UnsupportedVerification(f'Poetry candidate {name} has an unsupported or conditional declaration')
                found.add(key)
        if set(pins) != found:
            raise UnsupportedVerification('Poetry candidates must be directly declared: ' + ', '.join(sorted(set(pins) - found)))
        manifest.write_text(tomlkit.dumps(document), encoding='utf-8')
        env = {'POETRY_VIRTUALENVS_CREATE': 'true', 'POETRY_VIRTUALENVS_IN_PROJECT': 'true',
               'POETRY_NO_INTERACTION': '1'}
        if self._python_version:
            interpreter = self._find_interpreter(self._python_version, manifest.parent)
            run(['poetry', 'env', 'use', interpreter, '--no-interaction', '--no-ansi'], manifest.parent, env)
        run(['poetry', 'update', *sorted(pins), '--dry-run', '--no-interaction', '--no-ansi'], manifest.parent, env)

    @staticmethod
    def _find_interpreter(version, cwd):
        """Locate the requested Python on PATH, else through uv, downloading it once if needed."""
        interpreter = shutil.which(f'python{version}')
        if interpreter:
            return interpreter
        if not shutil.which('uv'):
            raise UnsupportedVerification(f'Python {version} interpreter is unavailable for Poetry')
        for attempt in range(2):
            found = subprocess.run(['uv', 'python', 'find', version], cwd=cwd, capture_output=True, text=True,
                                   encoding='utf-8', errors='replace', timeout=60)
            if found.returncode == 0 and found.stdout.strip():
                return found.stdout.strip().splitlines()[0]
            if attempt == 0:
                run(['uv', 'python', 'install', version], cwd)
        raise UnsupportedVerification(f'Python {version} interpreter is unavailable for Poetry')

    @staticmethod
    def _pin_pyproject(path, data, upgrades):
        """Write a minimal static PEP 621 manifest for resolution in the snapshot."""
        project = data.get("project", {})
        poetry = data.get("tool", {}).get("poetry", {})
        if not isinstance(project, dict) or "dependencies" not in project or "dependencies" in project.get("dynamic", []):
            raise UnsupportedVerification("pyproject verification requires static [project] dependencies; legacy Poetry declarations are unsupported")
        if project.get("optional-dependencies") or data.get("dependency-groups"):
            raise UnsupportedVerification("pyproject extras and dependency groups require an explicit verification scope")
        if data.get("tool", {}).get("uv", {}).get("sources"):
            raise UnsupportedVerification("pyproject uv sources require a richer snapshot")
        if poetry.get("source") or poetry.get("group") or poetry.get("dev-dependencies") or any(
            name.lower() != "python" for name in poetry.get("dependencies", {})
        ):
            raise UnsupportedVerification("Poetry-specific dependencies, groups or sources require native Poetry verification")
        python_constraint = poetry.get("dependencies", {}).get("python")
        if python_constraint and python_constraint != project.get("requires-python"):
            raise UnsupportedVerification("Poetry-specific Python constraints require native Poetry verification")
        requirements = project["dependencies"]
        if not isinstance(requirements, list):
            raise UnsupportedVerification("Invalid static project dependencies")
        pins = {canonicalize_name(name): version for name, version in upgrades.items()}
        found = set()
        updated = []
        for raw in requirements:
            try:
                requirement = Requirement(raw)
            except (InvalidRequirement, TypeError) as exc:
                raise UnsupportedVerification(f"Unsupported project dependency: {raw}") from exc
            name = canonicalize_name(requirement.name)
            if requirement.url:
                raise UnsupportedVerification("Direct URL or path project dependencies require a richer snapshot")
            if name in pins:
                extras = "[" + ",".join(sorted(requirement.extras)) + "]" if requirement.extras else ""
                marker = f"; {requirement.marker}" if requirement.marker else ""
                raw = f"{requirement.name}{extras}=={pins[name]}{marker}"
                found.add(name)
            updated.append(raw)
        missing = set(pins) - found
        if missing:
            raise UnsupportedVerification("Candidate not declared in static project dependencies: " + ", ".join(sorted(missing)))
        # JSON string escaping is valid TOML basic-string escaping; no original file is modified.
        lines = ['[project]', 'name = "remediation-verification"', 'version = "0.0.0"']
        if project.get("requires-python"):
            lines.append("requires-python = " + json.dumps(project["requires-python"]))
        lines.append("dependencies = [" + ", ".join(json.dumps(value) for value in updated) + "]")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    @staticmethod
    def _pin_requirements(source, upgrades):
        lines = []
        for line in source.read_text(encoding="utf-8").splitlines():
            try:
                requirement = Requirement(line.split(" #", 1)[0].strip())
            except InvalidRequirement:
                lines.append(line)
                continue
            name = canonicalize_name(requirement.name)
            if name not in upgrades or requirement.url:
                lines.append(line)
                continue
            extras = "[" + ",".join(sorted(requirement.extras)) + "]" if requirement.extras else ""
            marker = f"; {requirement.marker}" if requirement.marker else ""
            lines.append(f"{requirement.name}{extras}=={upgrades[name]}{marker}")
        source.write_text("\n".join(lines) + "\n", encoding="utf-8")

    @staticmethod
    def _resolved_versions(output):
        resolved = {}
        for line in output.read_text(encoding="utf-8").splitlines():
            try:
                requirement = Requirement(line.strip())
            except InvalidRequirement:
                continue
            specs = list(requirement.specifier)
            if len(specs) == 1 and specs[0].operator == "==":
                resolved[canonicalize_name(requirement.name)] = specs[0].version
        return resolved
