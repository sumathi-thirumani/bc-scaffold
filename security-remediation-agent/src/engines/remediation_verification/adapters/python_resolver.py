"""Python (pip/uv) resolution-only verification through `uv pip compile`."""
import json
import fnmatch
import re
import shutil
import subprocess

import tomlkit
from packaging.version import InvalidVersion, Version

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from poetry.core.constraints.version import parse_constraint

from ..verification_engine import UnsupportedVerification, run

PYTHON_ECOSYSTEMS = frozenset({"pip", "pypi", "python", "poetry", "uv"})


class PythonResolver:
    """Verify Python pins with uv pip compile and joint constraints.

    Core idea: replace selected requirement specifiers, retain unrelated constraints,
    compile the graph, and confirm selected versions in the output. Native Poetry
    and uv workspace resolution are unsupported unless handled by Poetry dry-run."""
    def _run_command(self, *args):
        return run(*args)
    @staticmethod
    def normalize_name(name):
        return canonicalize_name(name)

    @staticmethod
    def _scope_python(document, python_version):
        """Narrow a temporary project to the selected Python, without expanding its support."""
        if not python_version or not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', python_version):
            raise UnsupportedVerification('Verification requires a numeric Python major.minor or major.minor.patch version')
        scoped = f'=={python_version}' if python_version.count('.') == 2 else f'=={python_version}.*'
        requested = parse_constraint(scoped)
        project = document.get('project')
        poetry = document.get('tool', {}).get('poetry', {})
        dependencies = poetry.get('dependencies', {})
        values = [dependencies.get('python')]
        if project is not None:
            values.append(project.get('requires-python'))
        for value in values:
            if value is None:
                continue
            try:
                allowed = isinstance(value, str) and parse_constraint(value).allows_all(requested)
            except (ValueError, TypeError) as exc:
                raise UnsupportedVerification(f'Cannot evaluate the project Python constraint: {value}') from exc
            if not allowed:
                raise UnsupportedVerification(f'Configured Python {python_version} is outside the project constraint {value}')
        if project is not None:
            project['requires-python'] = scoped
        if 'python' in dependencies:
            dependencies['python'] = scoped
        return scoped


    def run_resolver(self, snapshot, project, targets):
        """Compile one supported Python manifest with exact constraints and confirm selected versions."""
        import tomli
        if len(targets) != 1:
            raise UnsupportedVerification("Multiple Python manifests require an explicit shared resolution input")
        manifest, upgrades = next(iter(targets.items()))
        if getattr(self, '_native_uv', False):
            self._run_uv_lock_dry_run(snapshot, upgrades)
            return
        if manifest.name == 'pyproject.toml' and getattr(self, '_poetry_project', False):
            self._run_poetry_lock(snapshot / manifest, upgrades)
            return
        if manifest.name == "pyproject.toml":
            data = tomli.loads((snapshot / manifest).read_text(encoding="utf-8"))
            for parent in [project, *project.parents]:
                candidate = snapshot / parent / "pyproject.toml"
                if candidate.exists() and tomli.loads(candidate.read_text(encoding="utf-8")).get("tool", {}).get("uv", {}).get("workspace"):
                    raise UnsupportedVerification("uv workspace verification requires a native workspace lock engine")
            if self._python_version:
                self._scope_python(data, self._python_version)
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
        self._run_command(command, snapshot / project)
        resolved = self._resolved_versions(output)
        for name, version in upgrades.items():
            if resolved.get(canonicalize_name(name)) != version:
                raise ValueError(f"Resolved graph does not contain the requested {name}=={version}")

    def _run_uv_lock_dry_run(self, snapshot, upgrades):
        import tomllib
        lock = snapshot / self._uv_lock_path
        root = lock.parent
        manifest = root / 'pyproject.toml'
        if not manifest.exists() or not lock.exists():
            raise UnsupportedVerification('Native uv verification requires the workspace root manifest and lockfile')
        declared = set()
        root_data = tomllib.loads(manifest.read_text(encoding='utf-8'))
        workspace = root_data.get('tool', {}).get('uv', {}).get('workspace', {})
        paths = {manifest}
        for pattern in workspace.get('members', []):
            for member in root.glob(pattern):
                relative = member.relative_to(root).as_posix()
                if any(fnmatch.fnmatchcase(relative, excluded) for excluded in workspace.get('exclude', [])):
                    continue
                candidate = member / 'pyproject.toml'
                if candidate.is_file():
                    paths.add(candidate)
        for path in paths:
            data = tomllib.loads(path.read_text(encoding='utf-8'))
            sources = data.get('tool', {}).get('uv', {}).get('sources', {})
            for value in sources.values():
                for source in value if isinstance(value, list) else [value]:
                    if isinstance(source, dict) and any(key in source for key in ('path', 'git', 'url')):
                        raise UnsupportedVerification('uv path, git and URL sources require a complete source snapshot')
            project = data.get('project', {})
            groups = [project.get('dependencies', [])]
            groups.extend(project.get('optional-dependencies', {}).values())
            groups.extend(data.get('dependency-groups', {}).values())
            for group in groups:
                for raw in group:
                    if isinstance(raw, str):
                        try:
                            declared.add(canonicalize_name(Requirement(raw).name))
                        except InvalidRequirement as exc:
                            raise UnsupportedVerification(f'Invalid uv dependency declaration: {raw}') from exc
        pins = {canonicalize_name(name): version for name, version in upgrades.items()}
        if set(pins) - declared:
            raise UnsupportedVerification('uv candidates must be declared in a workspace manifest: ' + ', '.join(sorted(set(pins) - declared)))
        if self._python_version:
            for path in paths:
                scoped_document = tomlkit.parse(path.read_text(encoding='utf-8'))
                self._scope_python(scoped_document, self._python_version)
                path.write_text(tomlkit.dumps(scoped_document), encoding='utf-8')
        document = tomlkit.parse(manifest.read_text(encoding='utf-8'))
        tool = document.setdefault('tool', tomlkit.table())
        uv = tool.setdefault('uv', tomlkit.table())
        constraints = list(uv.get('constraint-dependencies', []))
        for name, version in pins.items():
            try:
                Version(version)
            except InvalidVersion as exc:
                raise UnsupportedVerification(f'Invalid uv candidate version: {version}') from exc
            constraints.append(f'{name}=={version}')
        uv['constraint-dependencies'] = tomlkit.item(constraints)
        manifest.write_text(tomlkit.dumps(document), encoding='utf-8')
        command = ['uv', 'lock', '--dry-run', '--no-build']
        if self._python_version:
            command.extend(['--python', self._python_version])
        self._run_command(command, root)

    def _run_poetry_lock(self, manifest, upgrades):
        document = tomlkit.parse(manifest.read_text(encoding='utf-8'))
        poetry = document['tool']['poetry']
        if document.get('project', {}).get('dependencies') or document.get('project', {}).get('optional-dependencies'):
            raise UnsupportedVerification('Mixed Poetry and project dependency declarations require a richer snapshot')
        python_version = getattr(self, '_python_version', None)
        if not python_version or not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', python_version):
            raise UnsupportedVerification('Poetry verification requires a numeric Python major.minor or major.minor.patch version')
        dependencies = poetry.get('dependencies', {})
        dependencies['python'] = self._scope_python(document, python_version)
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
                elif isinstance(declaration, list):
                    requested = parse_constraint(dependencies['python'])
                    matched = False
                    for alternative in declaration:
                        if not isinstance(alternative, dict):
                            raise UnsupportedVerification(self._unsupported_declaration_message(name, declaration))
                        condition = alternative.get('python')
                        if condition is not None and not isinstance(condition, str):
                            raise UnsupportedVerification(f'Cannot evaluate Python condition for {name}: {condition}')
                        try:
                            applies = condition is None or parse_constraint(condition).allows_any(requested)
                        except (TypeError, ValueError) as exc:
                            raise UnsupportedVerification(f'Cannot evaluate Python condition for {name}: {condition}') from exc
                        if not applies:
                            continue
                        if 'version' not in alternative or any(item in alternative for item in ('git', 'url', 'path')):
                            raise UnsupportedVerification(self._unsupported_declaration_message(name, declaration))
                        alternative['version'] = pins[key]
                        matched = True
                    if not matched:
                        raise UnsupportedVerification(f'No declaration of {name} applies to Python {python_version}')
                elif isinstance(declaration, dict) and 'version' in declaration and not any(
                        item in declaration for item in ('git', 'url', 'path')):
                    declaration['version'] = pins[key]
                else:
                    raise UnsupportedVerification(self._unsupported_declaration_message(name, declaration))
                found.add(key)
        if set(pins) != found:
            raise UnsupportedVerification('Poetry candidates must be directly declared: ' + ', '.join(sorted(set(pins) - found)))
        manifest.write_text(tomlkit.dumps(document), encoding='utf-8')
        env = {'POETRY_VIRTUALENVS_CREATE': 'true', 'POETRY_VIRTUALENVS_IN_PROJECT': 'true',
               'POETRY_NO_INTERACTION': '1'}
        if self._python_version:
            interpreter = self._find_interpreter(self._python_version, manifest.parent)
            self._run_command(['poetry', 'env', 'use', interpreter, '--no-interaction', '--no-ansi'], manifest.parent, env)
        command = ['poetry', 'lock', '--no-interaction', '--no-ansi']
        poetry_version = Version(self._poetry_version)
        if Version('1.1.1') <= poetry_version < Version('2.0.0'):
            command.append('--no-update')
        self._run_command(command, manifest.parent, env)
        if pins:
            lock_path = manifest.parent / 'poetry.lock'
            if not lock_path.is_file():
                raise ValueError('Poetry did not produce poetry.lock')
            locked = tomlkit.parse(lock_path.read_text(encoding='utf-8'))
            versions = {}
            for package in locked.get('package', []):
                name = canonicalize_name(str(package.get('name', '')))
                versions.setdefault(name, set()).add(str(package.get('version', '')))
            def matches(found, requested):
                try:
                    return Version(found) == Version(requested)
                except InvalidVersion:
                    return False
            unmet = {name: version for name, version in pins.items()
                     if not versions.get(name) or any(not matches(found, version) for found in versions[name])}
            if unmet:
                raise ValueError(f'Poetry lock did not resolve the requested versions: {unmet}')

    @staticmethod
    def _unsupported_declaration_message(name, declaration):
        """Name the declaration and why it cannot be pinned, so the constraint is visible in the report."""
        items = declaration if isinstance(declaration, list) else [declaration]
        if isinstance(declaration, list):
            reason = 'multiple conditional constraints'
        elif isinstance(declaration, dict) and any(key in declaration for key in ('git', 'url', 'path')):
            reason = 'git, url or path source'
        elif isinstance(declaration, dict):
            reason = 'no version constraint'
        else:
            reason = 'unrecognized declaration type'
        try:
            text = ' '.join(declaration.as_string().split())
        except AttributeError:
            text = ' '.join(str(item) for item in items)
        if len(text) > 200:
            text = text[:197] + '...'
        return f'Poetry candidate {name} has an unsupported or conditional declaration ({reason}): {name} = {text}'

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


class PipResolver(PythonResolver):
    """Entry point for pip, PyPI, Python, and uv verification."""


class PoetryResolver(PythonResolver):
    """Entry point for Poetry verification using the shared Python resolver."""
