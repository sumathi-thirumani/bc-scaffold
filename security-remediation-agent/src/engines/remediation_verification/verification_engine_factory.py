"""Select a verification engine for an ecosystem."""

import json
import re
from pathlib import PurePosixPath

from .adapters.npm_verification_engine import NpmVerificationEngine
from .adapters.pnpm_verification_engine import PnpmVerificationEngine
from .adapters.yarn_verification_engine import YarnClassicVerificationEngine, YarnBerryVerificationEngine
from .adapters.resolver_verification_engine import PipCandidateVerificationEngine, PoetryCandidateVerificationEngine, DotNetCandidateVerificationEngine
from .verification_engine import VerificationEngine


class VerificationEngineFactory:
    @staticmethod
    async def _yarn_engine(manifest, repo, ref, manifest_tool):
        owner, name = repo.get("owner"), repo.get("repo") or repo.get("name")
        parent = PurePosixPath(manifest).parent
        content = None
        for directory in (parent, *parent.parents):
            lock_path = (directory / "yarn.lock").as_posix()
            content = await manifest_tool.get(owner, name, lock_path, ref)
            if content:
                break
        if not content:
            raise ValueError(f"Yarn verification requires yarn.lock: {lock_path}")
        if re.search(r"^# yarn lockfile v1\s*$", content, re.MULTILINE):
            return YarnClassicVerificationEngine()
        if re.search(r"^__metadata:\s*$", content, re.MULTILINE):
            return YarnBerryVerificationEngine()
        raise ValueError(f"Unrecognized Yarn lockfile format: {lock_path}")

    async def create(self, ecosystem: str, *, manifest, entries, repo, ref, manifest_tool) -> VerificationEngine:
        ecosystem = ecosystem.lower()
        if ecosystem == "poetry":
            return PoetryCandidateVerificationEngine(ecosystem)
        if ecosystem in {"pip", "pypi", "python", "uv"}:
            return PipCandidateVerificationEngine(ecosystem)
        if ecosystem in {"nuget", "dotnet"}:
            return DotNetCandidateVerificationEngine(ecosystem)
        if ecosystem == "pnpm":
            return PnpmVerificationEngine()
        if ecosystem == "yarn":
            return await self._yarn_engine(manifest, repo, ref, manifest_tool)
        if ecosystem in {"npm", "npm_and_yarn"}:
            lockfiles = {PurePosixPath(triage.manifest_path.replace("\\", "/")).name
                         for _, triage, _ in entries}
            if "yarn.lock" in lockfiles and "pnpm-lock.yaml" in lockfiles:
                raise ValueError("Ambiguous package manager: both Yarn and pnpm lockfiles exist")
            if "yarn.lock" in lockfiles:
                return await self._yarn_engine(manifest, repo, ref, manifest_tool)
            if "pnpm-lock.yaml" in lockfiles:
                return PnpmVerificationEngine()
            owner, name = repo.get("owner"), repo.get("repo") or repo.get("name")
            content = await manifest_tool.get(owner, name, manifest, ref)
            if content is None:
                raise ValueError(f"Manifest unavailable: {manifest}")
            data = json.loads(content)
            manager = str(data.get("packageManager") or "") if isinstance(data, dict) else ""
            if manager.startswith("yarn@"):
                return await self._yarn_engine(manifest, repo, ref, manifest_tool)
            if manager.startswith("pnpm@"):
                return PnpmVerificationEngine()
            if not manager and not any(PurePosixPath(triage.manifest_path.replace("\\", "/")).name
                                       in {"package-lock.json", "npm-shrinkwrap.json"} for _, triage, _ in entries):
                parent = PurePosixPath(manifest).parent
                yarn_lock = await manifest_tool.get(owner, name, (parent / "yarn.lock").as_posix(), ref)
                pnpm_lock = await manifest_tool.get(owner, name, (parent / "pnpm-lock.yaml").as_posix(), ref)
                npm_lock = await manifest_tool.get(owner, name, (parent / "package-lock.json").as_posix(), ref)
                shrinkwrap = await manifest_tool.get(owner, name, (parent / "npm-shrinkwrap.json").as_posix(), ref)
                if sum(item is not None for item in (yarn_lock, pnpm_lock, npm_lock, shrinkwrap)) > 1:
                    raise ValueError("Ambiguous package manager: multiple lockfiles exist")
                if yarn_lock is not None:
                    return await self._yarn_engine(manifest, repo, ref, manifest_tool)
                if pnpm_lock is not None:
                    return PnpmVerificationEngine()
            return NpmVerificationEngine()
        raise ValueError(f"verification does not support ecosystem: {ecosystem}")
