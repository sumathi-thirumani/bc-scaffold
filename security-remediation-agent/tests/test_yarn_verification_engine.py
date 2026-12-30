import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from src.engines.remediation_verification.adapters.yarn_verification_engine import (
    YarnBerryVerificationEngine, YarnClassicVerificationEngine,
)
from src.engines.remediation_verification.manifest_snapshot import collect_manifest_file
from src.engines.remediation_verification.verification_engine_factory import VerificationEngineFactory


@pytest.mark.parametrize("ecosystem", ["npm", "npm_and_yarn", "yarn"])
def test_factory_routes_yarn_classic(ecosystem):
    tool = AsyncMock()
    tool.get.side_effect = lambda owner, repo, path, ref: {
        "web/package.json": '{"packageManager":"yarn@1.22.22"}',
        "web/yarn.lock": "# yarn lockfile v1\n",
    }.get(path)
    engine = asyncio.run(VerificationEngineFactory().create(
        ecosystem, manifest="web/package.json", entries=[], repo={}, ref="main", manifest_tool=tool))
    assert isinstance(engine, YarnClassicVerificationEngine)


@pytest.mark.parametrize(("actual", "success"), [("1.1.0", True), ("1.0.0", False)])
def test_classic_checks_exact_installed_scoped_pin(tmp_path, actual, success):
    engine = YarnClassicVerificationEngine()
    engine.berry = False
    engine.manifest_relative_path = "web/package.json"
    installed = tmp_path / "web/node_modules/@scope/parent/package.json"
    installed.parent.mkdir(parents=True)
    installed.write_text(json.dumps({"name": "@scope/parent", "version": actual}))
    error = engine.check_candidate_versions(
        SimpleNamespace(workspace=tmp_path), {"@scope/parent": ("1.1.0", [], {})})
    assert (error is None) is success


@pytest.mark.parametrize(("actual", "success"), [("1.1.0", True), ("1.0.0", False)])
def test_berry_checks_exact_lockfile_pin(tmp_path, actual, success):
    engine = YarnBerryVerificationEngine()
    engine.berry = True
    (tmp_path / "yarn.lock").write_text(
        '__metadata:\n  version: 8\n"@scope/parent@npm:1.1.0":\n'
        f'  resolution: "@scope/parent@npm:{actual}"\n')
    error = engine.check_candidate_versions(
        SimpleNamespace(workspace=tmp_path), {"@scope/parent": ("1.1.0", [], {})})
    assert (error is None) is success


def test_agent_uses_yarn_lock_and_rejects_omitted_root_config():
    files = {"web/package.json": '{"packageManager":"yarn@1.22.22"}',
             "web/yarn.lock": "# yarn lockfile v1\n",
             ".yarnrc": 'registry "https://registry.example"'}
    tool = AsyncMock()
    tool.get.side_effect = lambda owner, repo, path, ref: files.get(path)
    result = asyncio.run(collect_manifest_file(tool, "owner", "repo", "main", "npm", "web/package.json"))
    assert result.lock_path == "web/yarn.lock"
    assert "richer snapshot" in result.unsupported_reason


def test_agent_rejects_ancestor_workspace():
    files = {"web/package.json": '{"packageManager":"yarn@1.22.22"}',
             "web/yarn.lock": "# yarn lockfile v1\n",
             "package.json": json.dumps({"workspaces": ["web"]})}
    tool = AsyncMock()
    tool.get.side_effect = lambda owner, repo, path, ref: files.get(path)
    result = asyncio.run(collect_manifest_file(tool, "owner", "repo", "main", "npm", "web/yarn.lock"))
    assert "workspace" in result.unsupported_reason


@pytest.mark.parametrize("lock", [None, "not a lockfile"])
def test_factory_rejects_missing_or_unrecognized_yarn_lock(lock):
    tool = AsyncMock()
    tool.get.return_value = lock
    with pytest.raises(ValueError):
        asyncio.run(VerificationEngineFactory().create(
            "yarn", manifest="web/package.json", entries=[], repo={}, ref="main", manifest_tool=tool))
