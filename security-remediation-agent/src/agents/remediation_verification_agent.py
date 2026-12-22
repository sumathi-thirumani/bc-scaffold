"""Verify each bundle's upgrade recommendations against its cached manifest files."""
import asyncio
import logging
import time
from copy import deepcopy
import re
import json
from pathlib import PurePosixPath

from ..engines.remediation_verification.verification_engine import ManifestFile, VERIFICATION_DEADLINE
from ..engines.remediation_verification.verification_engine_factory import VerificationEngineFactory
from ..tools.ecosystem_manifest_tool import PIP_ECOSYSTEMS, ManifestTool

logger = logging.getLogger(__name__)

VERIFICATION_TIMEOUT_SECONDS = 900

class RemediationVerificationAgent:
    """Coordinate resolution verification per declaration manifest across all bundles.

    Core idea: stage cached inputs at the repository ref, verify recommendations on
    private worker copies, and publish results only after completion. One manifest
    budget bounds subprocess execution; failed or timed-out upgrades stay unresolved."""
    def __init__(self, manifest_tool=None, engine_factory=None):
        self.manifest_tool = manifest_tool or ManifestTool()
        self.engine_factory = engine_factory or VerificationEngineFactory()

    async def verify(self, remediation_plan, repo, *, ref=None):
        """Verify once per declaration manifest and publish successful worker results back to the plan."""
        owner = repo.get("owner")
        name = repo.get("repo") or repo.get("name")
        ref = ref or repo.get("ref")
        seen = set()
        by_manifest = {}
        for bundle in remediation_plan.remediation_plan_bundles:
            for triage in bundle.packages:
                for recommendation in triage.package_upgrade_recommendations:
                    if id(recommendation) in seen:
                        continue
                    seen.add(id(recommendation))
                    triage.verified_versions[recommendation.package] = None
                    for candidate in recommendation.qualifying_upgrade_versions:
                        candidate.isVerified, candidate.verification_status, candidate.verification_message = False, None, None
                    if recommendation.qualifying_upgrade_versions and triage.manifest_path:
                        declaration = ManifestTool.declaration_path(triage.ecosystem, triage.manifest_path) or triage.manifest_path
                        by_manifest.setdefault((triage.ecosystem, declaration), []).append(
                            (triage, recommendation))
        for (ecosystem, manifest_path), entries in by_manifest.items():
            recommendations = [recommendation for _, recommendation in entries]
            try:
                manifest_file = await self._manifest_file(owner, name, ref, ecosystem, entries[0][0].manifest_path)
                fetch_error = None
            except Exception as exc:  # noqa: BLE001 - one manifest must not fail the whole run
                logger.warning("Cannot load %s for verification: %s", manifest_path, exc)
                manifest_file, fetch_error = None, f"Manifest unavailable: {str(exc)[:200]}"
            if manifest_file is None:
                logger.info("Verification skipped: manifest unavailable for %s", manifest_path)
                VerificationEngineFactory.mark_failed(recommendations, fetch_error or "Manifest unavailable")
                results = [[] for _ in recommendations]
            else:
                for triage, recommendation in entries:
                    key = recommendation.package.casefold()
                    values = manifest_file.comparison_candidates.setdefault(key, [])
                    values.extend([triage.compatible_version(recommendation.package),
                                   triage.latest_versions.get(recommendation.package, "")])
                isolated_manifest, isolated_recommendations = deepcopy((manifest_file, recommendations))
                compatible_versions = [triage.compatible_version(recommendation.package)
                                       for triage, recommendation in entries]
                try:
                    results = await asyncio.wait_for(asyncio.to_thread(
                        self._verify_snapshot, ecosystem, isolated_manifest, isolated_recommendations,
                        compatible_versions, deepcopy(repo.get('runner_context', []))), VERIFICATION_TIMEOUT_SECONDS)
                    manifest_file = isolated_manifest
                    for original, checked in zip(recommendations, isolated_recommendations):
                        for candidate, outcome in zip(original.qualifying_upgrade_versions, checked.qualifying_upgrade_versions):
                            candidate.isVerified = outcome.isVerified
                            candidate.verification_status = outcome.verification_status
                            candidate.verification_message = outcome.verification_message
                except asyncio.TimeoutError:
                    logger.warning("Verification timed out for %s", manifest_path)
                    VerificationEngineFactory.mark_failed(recommendations, "Verification timed out")
                    results = [[] for _ in recommendations]
            if manifest_file and manifest_file.verification_note:
                note_entries = entries if 'used --legacy-peer-deps' in manifest_file.verification_note else entries[:1]
                for triage, _ in note_entries:
                    if manifest_file.verification_note not in triage.notes:
                        triage.notes = f"{triage.notes}\n{manifest_file.verification_note}".strip()
            for (triage, recommendation), versions in zip(entries, results):
                triage.verified_versions[recommendation.package] = versions[0] if versions else None
                if manifest_file:
                    triage.verification_comparisons[recommendation.package] = manifest_file.comparison_results.get(
                        recommendation.package.casefold(), [])
                logger.info("Verification %s: %s", recommendation.package,
                            f"resolution_verified={versions}" if versions else "unresolved")
                if not versions and not (manifest_file and manifest_file.baseline_failed):
                    self._note_failure(triage, recommendation)
        return remediation_plan

    def _verify_snapshot(self, ecosystem, manifest, recommendations, compatible_versions, runner_context):
        """Bound subprocess lifetimes and keep worker mutations private until completion."""
        token = VERIFICATION_DEADLINE.set(time.monotonic() + VERIFICATION_TIMEOUT_SECONDS)
        try:
            return self.engine_factory.verify(ecosystem, manifest, recommendations, compatible_versions, runner_context)
        finally:
            VERIFICATION_DEADLINE.reset(token)

    @staticmethod
    def _note_failure(triage, recommendation):
        lines = [f"Verification failed for {recommendation.package}:"]
        failures = [c for c in recommendation.qualifying_upgrade_versions if c.verification_message]
        for candidate in failures:
            lines.append(f"{candidate.version}: {candidate.verification_message}")
        if not failures:
            lines.append("no version could be verified")
        note = "\n".join(lines)
        if note not in triage.notes:
            triage.notes = f"{triage.notes}\n{note}".strip()

    @staticmethod
    def _json_object(text, path):
        """Parsed JSON object, or {} when the file is not valid JSON (the engine then reports it)."""
        try:
            data = json.loads(text)
        except ValueError as exc:
            logger.warning("Cannot parse %s as JSON: %s", path, exc)
            return {}
        return data if isinstance(data, dict) else {}

    async def _manifest_file(self, owner, name, ref, ecosystem, manifest_path):
        declaration = ManifestTool.declaration_path(ecosystem, manifest_path)
        content = await self.manifest_tool.get(owner, name, declaration, ref) if declaration else None
        if content is None and declaration and declaration != manifest_path and ecosystem.lower() in PIP_ECOSYSTEMS:
            # No requirements.in exists; the pinned requirements.txt is itself the declaration.
            declaration = manifest_path
            content = await self.manifest_tool.get(owner, name, declaration, ref)
        if content is None:
            return None
        lock_path = ManifestTool.lockfile_path(ecosystem, manifest_path)
        if declaration.endswith('pyproject.toml') and ecosystem.lower() in PIP_ECOSYSTEMS | {'poetry'} and not (manifest_path or '').endswith('uv.lock'):
            lock_path = str(PurePosixPath(declaration).with_name('poetry.lock'))
        is_node = ecosystem.lower() in {"npm", "npm_and_yarn", "yarn"}
        manager = self._json_object(content, declaration).get("packageManager", "") if is_node else ""
        if is_node and (ecosystem.lower() == "yarn" or manager.startswith("yarn@")):
            lock_path = str(PurePosixPath(declaration).with_name("yarn.lock"))
        lock_content = await self.manifest_tool.get(owner, name, lock_path, ref) if lock_path else None
        manifest = ManifestFile(declaration, content, lock_path, lock_content)
        if lock_path and lock_path.endswith('uv.lock') and lock_content is not None:
            # Native uv workspace resolution needs the workspace manifests at the same ref.
            try:
                entries = await self.manifest_tool.repository_tree(owner, name, ref)
                root = PurePosixPath(lock_path).parent
                paths = [entry['path'] for entry in entries
                         if PurePosixPath(entry['path']).name in {'pyproject.toml', 'uv.toml'}
                         and PurePosixPath(entry['path']).is_relative_to(root)
                         and entry['path'] != declaration]
                contents = await asyncio.gather(*(self.manifest_tool.get(owner, name, path, ref) for path in paths))
                if any(value is None for value in contents):
                    manifest.unsupported_reason = 'Native uv verification requires all workspace configuration files'
                else:
                    manifest.support_files = dict(zip(paths, contents, strict=True))
            except (OSError, ValueError, KeyError) as exc:
                manifest.unsupported_reason = f'Cannot collect uv workspace configuration: {exc}'
        if is_node and (manager.startswith("yarn@") or (lock_path or "").endswith("yarn.lock")):
            # Configuration and ancestor workspaces cannot be silently omitted.
            for directory in reversed(PurePosixPath(declaration).parents):
                for filename in (".yarnrc", ".yarnrc.yml", ".npmrc"):
                    config = await self.manifest_tool.get(owner, name, (directory / filename).as_posix(), ref)
                    if config:
                        manifest.unsupported_reason = "Yarn verification with repository registry/Yarn configuration requires a richer snapshot"
                if directory != PurePosixPath(declaration).parent:
                    parent = await self.manifest_tool.get(owner, name, (directory / "package.json").as_posix(), ref)
                    if parent and self._json_object(parent, (directory / "package.json").as_posix()).get("workspaces"):
                        manifest.unsupported_reason = "Yarn workspace verification requires workspace manifests and is unsupported"
        if ecosystem.lower() in {"npm", "npm_and_yarn"}:
            # Read only peer policy; registry credentials never enter the snapshot.
            for directory in dict.fromkeys((PurePosixPath("."), PurePosixPath(declaration).parent)):
                config = await self.manifest_tool.get(owner, name, (directory / ".npmrc").as_posix(), ref)
                for line in (config or "").splitlines():
                    match = re.fullmatch(r"\s*legacy-peer-deps\s*=\s*(true|false)\s*(?:[;#].*)?", line, re.I)
                    if match:
                        manifest.legacy_peer_deps = match[1].lower() == "true"
        return manifest
