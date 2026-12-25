"""Collect the declaration, lockfile and support files needed to verify one manifest."""

import asyncio
import json
import logging
import re
from pathlib import PurePosixPath

from ...tools.ecosystem_manifest_tool import PIP_ECOSYSTEMS, ManifestTool
from .verification_engine import ManifestFile

logger = logging.getLogger(__name__)


def json_object(text, path):
    """Parsed JSON object, or {} when the file is not valid JSON (the engine then reports it)."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        logger.warning("Cannot parse %s as JSON: %s", path, exc)
        return {}
    return data if isinstance(data, dict) else {}


async def collect_manifest_file(manifest_tool, owner, name, ref, ecosystem, manifest_path):
    declaration = ManifestTool.declaration_path(ecosystem, manifest_path)
    content = await manifest_tool.get(owner, name, declaration, ref) if declaration else None
    if content is None and declaration and declaration != manifest_path and ecosystem.lower() in PIP_ECOSYSTEMS:
        # No requirements.in exists; the pinned requirements.txt is itself the declaration.
        declaration = manifest_path
        content = await manifest_tool.get(owner, name, declaration, ref)
    if content is None:
        return None
    lock_path = ManifestTool.lockfile_path(ecosystem, manifest_path)
    if declaration.endswith('pyproject.toml') and ecosystem.lower() in PIP_ECOSYSTEMS | {'poetry'} and not (manifest_path or '').endswith('uv.lock'):
        lock_path = str(PurePosixPath(declaration).with_name('poetry.lock'))
    is_node = ecosystem.lower() in {"npm", "npm_and_yarn", "yarn"}
    manager = json_object(content, declaration).get("packageManager", "") if is_node else ""
    if is_node and (ecosystem.lower() == "yarn" or manager.startswith("yarn@")):
        lock_path = str(PurePosixPath(declaration).with_name("yarn.lock"))
    lock_content = await manifest_tool.get(owner, name, lock_path, ref) if lock_path else None
    manifest = ManifestFile(declaration, content, lock_path, lock_content)
    if lock_path and lock_path.endswith('uv.lock') and lock_content is not None:
        # Native uv workspace resolution needs the workspace manifests at the same ref.
        try:
            entries = await manifest_tool.repository_tree(owner, name, ref)
            root = PurePosixPath(lock_path).parent
            paths = [entry['path'] for entry in entries
                     if PurePosixPath(entry['path']).name in {'pyproject.toml', 'uv.toml'}
                     and PurePosixPath(entry['path']).is_relative_to(root)
                     and entry['path'] != declaration]
            contents = await asyncio.gather(*(manifest_tool.get(owner, name, path, ref) for path in paths))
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
                config = await manifest_tool.get(owner, name, (directory / filename).as_posix(), ref)
                if config:
                    manifest.unsupported_reason = "Yarn verification with repository registry/Yarn configuration requires a richer snapshot"
            if directory != PurePosixPath(declaration).parent:
                parent = await manifest_tool.get(owner, name, (directory / "package.json").as_posix(), ref)
                if parent and json_object(parent, (directory / "package.json").as_posix()).get("workspaces"):
                    manifest.unsupported_reason = "Yarn workspace verification requires workspace manifests and is unsupported"
    if ecosystem.lower() in {"npm", "npm_and_yarn"}:
        # Read only peer policy; registry credentials never enter the snapshot.
        for directory in dict.fromkeys((PurePosixPath("."), PurePosixPath(declaration).parent)):
            config = await manifest_tool.get(owner, name, (directory / ".npmrc").as_posix(), ref)
            for line in (config or "").splitlines():
                match = re.fullmatch(r"\s*legacy-peer-deps\s*=\s*(true|false)\s*(?:[;#].*)?", line, re.I)
                if match:
                    manifest.legacy_peer_deps = match[1].lower() == "true"
    return manifest
