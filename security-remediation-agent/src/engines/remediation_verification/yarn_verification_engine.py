"""Verify standalone Yarn Classic and Yarn 4 projects in isolated snapshots."""
import json
import re

from .verification_engine import UnsupportedVerification, VerificationEngine, run


class YarnVerificationEngine(VerificationEngine):
    @staticmethod
    def normalize_name(name):
        return name.casefold()

    def verify(self, manifest_file, recommendations, compatible_versions=None, runner_context=None):
        if manifest_file.unsupported_reason:
            raise UnsupportedVerification(manifest_file.unsupported_reason)
        if not manifest_file.lock_path or not manifest_file.lock_path.endswith("/yarn.lock") and manifest_file.lock_path != "yarn.lock":
            raise UnsupportedVerification("Yarn verification requires yarn.lock")
        if not manifest_file.lock_content:
            raise UnsupportedVerification("Yarn verification requires yarn.lock content")
        self.berry = bool(re.search(r"^__metadata:\s*$", manifest_file.lock_content, re.MULTILINE))
        if not self.berry and "# yarn lockfile v1" not in manifest_file.lock_content:
            raise UnsupportedVerification("Unrecognized Yarn lockfile format")
        manifest_file.verification_note = ("Yarn 4 lockfile-only resolution skips linking and build scripts; "
            "peer dependency warnings are not treated as compatibility failures." if self.berry else
            "Yarn Classic verification installs packages with scripts disabled; "
            "peer dependency warnings are not compatibility failures.")
        return super().verify(manifest_file, recommendations, compatible_versions)

    def run_resolver(self, snapshot, project, targets):
        if len(targets) != 1:
            raise UnsupportedVerification("Yarn verification requires one standalone manifest")
        manifest, upgrades = next(iter(targets.items()))
        path = snapshot / manifest
        data = json.loads(path.read_text(encoding="utf-8"))
        manager = data.get("packageManager", "yarn@1.22.22")
        match = re.fullmatch(r"yarn@((?:1|4)\.\d+\.\d+)(?:\+sha(?:224|256|384|512)\.[0-9a-f]+)?", manager)
        if not match:
            raise UnsupportedVerification("Yarn verification requires an exact Yarn 1.x or 4.x packageManager version")
        if self.berry != match[1].startswith("4."):
            raise UnsupportedVerification("Yarn version and lockfile format do not match")
        if data.get("workspaces"):
            raise UnsupportedVerification("Yarn workspace verification requires workspace manifests and is unsupported")
        if data.get("installConfig", {}).get("pnp"):
            raise UnsupportedVerification("Yarn Plug'n'Play verification is unsupported")
        fields = ("dependencies", "devDependencies", "optionalDependencies")
        for field in (*fields, "resolutions"):
            for spec in data.get(field, {}).values():
                if isinstance(spec, str) and spec.startswith(("file:", "link:", "workspace:", "portal:", "patch:", "./", "../", "/")):
                    raise UnsupportedVerification("Yarn local/path dependencies require additional snapshot files")
        for name, version in upgrades.items():
            found = False
            for field in fields:
                for declared in data.get(field, {}):
                    if declared.casefold() == name:
                        data[field][declared] = version
                        found = True
            if not found:
                raise ValueError(f"Candidate is not an installed dependency in {manifest}: {name}")
        path.write_text(json.dumps(data), encoding="utf-8")
        if self.berry:
            run(["corepack", "yarn", "install", "--mode=update-lockfile", "--json"],
                snapshot / project, {"YARN_ENABLE_SCRIPTS": "false", "YARN_ENABLE_IMMUTABLE_INSTALLS": "false"})
            self._check_berry_lock(snapshot / project / "yarn.lock", upgrades)
            return
        run(["npx", "--yes", f"yarn@{match[1]}", "install", "--ignore-scripts",
             "--non-interactive", "--production=false", "--no-progress"], snapshot / project,
            {"YARN_IGNORE_PATH": "1"})
        for name, version in upgrades.items():
            installed = snapshot / project / "node_modules" / name / "package.json"
            if not installed.is_file():
                raise ValueError(f"Yarn did not install the requested {name}=={version}")
            resolved = json.loads(installed.read_text(encoding="utf-8"))
            if resolved.get("name", "").casefold() != name or resolved.get("version") != version:
                raise ValueError(f"Yarn did not resolve the requested {name}=={version}")

    @staticmethod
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
