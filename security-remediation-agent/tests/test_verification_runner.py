"""Behavior checks for the verification runner without registry access."""

from subprocess import CalledProcessError, CompletedProcess, TimeoutExpired
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch
import asyncio
import json
import sys
import time

import pytest

from src.agents.remediation_verification_agent import RemediationVerificationAgent
from src.engines.remediation_verification.adapters.candidate_selection import rank_entries
from src.engines.remediation_verification.runner.baseline_verifier import BaselineVerifier
from src.engines.remediation_verification.runner.environment_manager import EnvironmentManager
from src.engines.remediation_verification.runner.executor import (
    VerificationExecutor, _manifest_budget, verification_budget,
)
from src.engines.remediation_verification.schemas.candidate_verification_result import (
    VerificationOutcome,
    VerificationReason,
)
from src.engines.remediation_verification.schemas.ranked_package import RankedPackage, VerificationBundle


def bundle():
    return VerificationBundle("security", "high", 3, [
        RankedPackage(1, "example", ["2.0.0"], ["2.0.0"], "1.0.0", [1, 2]),
    ])


def prepared(files=None):
    return {"files": files or {"package.json": "{}"}, "tools": ["node@20.18.0"],
            "bundles": [bundle()], "command": ["npm", "install"]}


def test_baseline_failure_stops_candidates_and_expands_recommendations():
    engine = Mock()
    engine.verify_baseline.return_value = {
        "baseline": {"status": "failed", "exit_code": 1, "stdout": "", "stderr": "resolution failed"},
        "command": ["npm", "install"],
    }
    with patch("src.engines.remediation_verification.runner.executor.EnvironmentManager"):
        output = VerificationExecutor._execute_prepared(engine, prepared())
    engine.verify.assert_not_called()
    assert [item.number for item in output["candidate_results"]] == [1, 2]
    assert all(item.verification_result == VerificationOutcome.NOT_ATTEMPTED
               and item.verification_reason == VerificationReason.BASELINE_FAILED
               and item.verification_notes == "resolution failed" for item in output["candidate_results"])


@pytest.mark.parametrize("error,exit_code", [
    (CalledProcessError(7, ["mise"], stderr="install failed"), 7),
    (TimeoutExpired(["mise"], 1, stderr=b"timed out"), None),
    (OSError("missing executable"), None),
])
def test_provisioning_errors_leave_candidates_unattempted(error, exit_code):
    engine = Mock()
    with patch("src.engines.remediation_verification.runner.executor.EnvironmentManager") as manager:
        manager.return_value.provision.side_effect = error
        output = VerificationExecutor._execute_prepared(engine, prepared())
    assert output["baseline"]["status"] == "provisioning_error"
    assert output["baseline"]["exit_code"] == exit_code
    assert all(item.verification_reason == VerificationReason.ENVIRONMENT_ERROR
               for item in output["candidate_results"])
    engine.verify_baseline.assert_not_called()


def test_workspace_rejects_parent_path():
    with patch("src.engines.remediation_verification.runner.executor.EnvironmentManager") as manager:
        with pytest.raises(ValueError, match="escapes"):
            VerificationExecutor._execute_prepared(Mock(), prepared({"../outside": "bad"}))
    manager.assert_not_called()


def test_baseline_timeout_decodes_partial_output():
    environment = Mock()
    environment.execute.side_effect = TimeoutExpired(["npm"], 1, output=b"partial", stderr=b"error")
    result = BaselineVerifier(environment).verify(["npm", "install"])
    assert result == {"status": "timeout", "exit_code": None, "stdout": "partial", "stderr": "error"}


def test_mise_runs_selected_version_with_isolated_home(monkeypatch):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        monkeypatch.setenv("HOME", str(root / "real-home"))
        monkeypatch.setenv("VIRTUAL_ENV", "secret-venv")
        monkeypatch.setattr(EnvironmentManager, "find_mise", staticmethod(lambda: "mise"))
        manager = EnvironmentManager(["python@3.10.22"], root / "workspace")
        with patch.object(manager, "_run", return_value=CompletedProcess([], 0, "", "")) as run:
            manager.execute(["python", "--version"])
        assert run.call_args.args[0] == ["exec", "python@3.10.22", "--", "python", "--version"]
        assert manager.env["HOME"] == str(manager.workspace / ".verification-home")
        assert "VIRTUAL_ENV" not in manager.env


@pytest.mark.parametrize("name", [
    "SECURITY_REMEDIATION_VERIFICATION_TIMEOUT",
    "SECURITY_REMEDIATION_MANIFEST_TIMEOUT",
])
@pytest.mark.parametrize("value", ["nan", "inf", "-inf", "0", "-1", "invalid"])
def test_timeout_settings_reject_invalid_values(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match="finite positive"):
        (verification_budget if name.endswith("VERIFICATION_TIMEOUT") else _manifest_budget)()


def test_timeout_defaults(monkeypatch):
    monkeypatch.delenv("SECURITY_REMEDIATION_VERIFICATION_TIMEOUT", raising=False)
    monkeypatch.delenv("SECURITY_REMEDIATION_MANIFEST_TIMEOUT", raising=False)
    assert verification_budget() == 1800
    assert _manifest_budget() == 900


@pytest.mark.parametrize("limit", ["manifest", "agent"])
def test_deadline_includes_preparation(monkeypatch, limit):
    from src.models.security_package_triage import PackageUpgradeRecommendation, SecurityPackageTriage

    cancelled = []

    class Factory:
        async def create(self, *args, **kwargs):
            try:
                await asyncio.sleep(10)
            finally:
                cancelled.append(True)

    recommendation = PackageUpgradeRecommendation(
        package="example", from_version="1.0.0", qualifying_upgrade_versions=["2.0.0"])
    triage = SecurityPackageTriage(
        package="example", ecosystem="npm", manifest_path="package.json",
        vulnerability_version_range="", vulnerability_fixed_version="",
        package_upgrade_recommendations=[recommendation])
    entries = [(SimpleNamespace(severity="high", groupName="security"), triage, recommendation)]
    monkeypatch.setenv("SECURITY_REMEDIATION_MANIFEST_TIMEOUT", "0.02" if limit == "manifest" else "10")
    deadline = time.monotonic() + 0.02 if limit == "agent" else None
    output = asyncio.run(VerificationExecutor(Factory()).execute(
        ecosystem="npm", manifest="package.json", entries=entries, repo={}, ref=None,
        manifest_tool=None, runner_context=[], deadline=deadline))
    assert cancelled == [True]
    assert "timed out during manifest preparation" in output["error"]
    assert output["candidate_results"][0].verification_result == VerificationOutcome.NOT_ATTEMPTED


@pytest.mark.skipif(sys.platform != "linux", reason="checks Linux process states")
def test_timed_out_command_terminates_process_group(monkeypatch, tmp_path):
    monkeypatch.setattr(EnvironmentManager, "find_mise", staticmethod(lambda: sys.executable))
    environment = EnvironmentManager(["python"], tmp_path)
    environment.set_deadline(0.5)
    script = (
        "import os, subprocess, sys, time; "
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "print(os.getpid(), child.pid, flush=True); time.sleep(30)"
    )
    with pytest.raises(TimeoutExpired) as caught:
        environment._run(["-c", script], 30)
    assert caught.value.timeout <= 0.5
    pids = [int(pid) for pid in caught.value.stdout.split()]
    assert len(pids) == 2
    for pid in pids:
        status = Path(f"/proc/{pid}/stat")
        for _ in range(100):
            if not status.exists() or status.read_text().split()[2] == "Z":
                break
            time.sleep(0.01)
        else:
            pytest.fail(f"Timed-out process {pid} is still running")


def test_duplicate_package_uses_only_common_qualifying_versions():
    first = SimpleNamespace(package="example", minimum_patched_version="2.0.0", highest_stable_version="3.0.0",
                            from_version="1.0.0", qualifying_upgrade_versions=[SimpleNamespace(version="2.0.0"),
                                                                                 SimpleNamespace(version="3.0.0")])
    second = SimpleNamespace(package="EXAMPLE", minimum_patched_version="2.0.0", highest_stable_version="2.0.0",
                             from_version="1.0.0", qualifying_upgrade_versions=[SimpleNamespace(version="2.0.0")])
    triage = SimpleNamespace(ecosystem="npm", severity="high", compatible_version=lambda _: None)
    group = SimpleNamespace(severity="high", groupName="security")
    ranked = rank_entries([(group, triage, first), (group, triage, second)])[0].ranked_packages[0]
    assert ranked.qualifying_versions == ["2.0.0"]
    assert ranked.versions[0] == "2.0.0"
    assert ranked.recommendation_numbers == [1, 2]


def test_baseline_notes_do_not_expose_registry_credentials():
    group = SimpleNamespace(severity="high")
    triage = SimpleNamespace(severity="high", notes="", manifest_path="package.json", verified_versions={})
    recommendation = SimpleNamespace(package="example", qualifying_upgrade_versions=[])
    RemediationVerificationAgent._publish(
        [(group, triage, recommendation)],
        {"baseline": {"status": "failed", "stderr": "https://user:secret@example.org/registry"}},
    )
    assert "secret" not in triage.notes


def test_agent_uses_runner_deadline_and_does_not_verify_conflicting_npm_set(monkeypatch):
    from src.models.remediation_plan import RemediationPackageBundle, RemediationPlan
    from src.models.security_package_triage import PackageUpgradeRecommendation, SecurityPackageTriage
    from src.models.security_remediation_context import WorkflowRunnerContext

    calls = []
    deadlines = []

    class FakeEnvironment:
        def __init__(self, tools, workspace, env=None):
            self.workspace = Path(workspace)
            self.env = env or {}
            self.deadline = None
            assert tools == ["node@20"]

        def provision(self, additional_tools=()):
            pass

        def set_deadline(self, seconds):
            deadlines.append(seconds)
            self.deadline = time.monotonic() + seconds

        def execute(self, command, timeout=None):
            if command == ["npm", "--version"]:
                return CompletedProcess(command, 0, "10.0.0", "")
            data = json.loads((self.workspace / "package.json").read_text())
            pins = data["dependencies"]
            calls.append((list(command), dict(pins)))
            conflict = pins.get("a") == "2.0.0" and pins.get("b") == "2.0.0"
            return CompletedProcess(command, int(conflict), "", "ERESOLVE conflict" if conflict else "")

    class FakeManifestTool:
        lockfile_path = staticmethod(lambda ecosystem, path: "package-lock.json")

        async def get(self, owner, name, path, ref):
            return ('{"dependencies":{"a":"1.0.0","b":"1.0.0"}}'
                    if path == "package.json" else None)

    recommendations = [
        PackageUpgradeRecommendation(package=name, from_version="1.0.0",
                                     qualifying_upgrade_versions=["2.0.0"])
        for name in ("a", "b")
    ]
    triage = SecurityPackageTriage(
        package="child", ecosystem="npm", manifest_path="package.json",
        vulnerability_version_range="", vulnerability_fixed_version="",
        package_upgrade_recommendations=recommendations)
    plan = RemediationPlan([RemediationPackageBundle("npm", "default", "high", [triage])])
    monkeypatch.setenv("SECURITY_REMEDIATION_MANIFEST_TIMEOUT", "42")
    monkeypatch.setattr("src.engines.remediation_verification.runner.executor.EnvironmentManager", FakeEnvironment)
    agent = RemediationVerificationAgent(manifest_tool=FakeManifestTool())
    asyncio.run(agent.verify(plan, {
        "owner": "o", "name": "r",
        "runner_context": [WorkflowRunnerContext(ecosystem="npm", version_detected="20")],
    }))

    assert len(deadlines) == 1 and 0 < deadlines[0] <= 42.0
    assert any(pins == {"a": "2.0.0", "b": "2.0.0"} for _, pins in calls)
    assert all("--strict-peer-deps" in command for command, _ in calls)
    assert not all(candidate.qualifying_upgrade_versions[0].isVerified for candidate in recommendations)


@pytest.mark.parametrize(("ecosystem", "expected"), [
    ("nuget", "DotNetCandidateVerificationEngine"),
    ("pnpm", "PnpmVerificationEngine"),
])
def test_default_factory_routes_supported_ecosystems(ecosystem, expected):
    from src.engines.remediation_verification.verification_engine_factory import VerificationEngineFactory

    engine = asyncio.run(VerificationEngineFactory().create(
        ecosystem, manifest="project", entries=[], repo={}, ref=None, manifest_tool=None))
    assert type(engine).__name__ == expected


def test_unverified_result_with_version_never_marks_candidate_verified():
    from src.models.security_package_triage import PackageUpgradeRecommendation, SecurityPackageTriage
    from src.engines.remediation_verification.schemas.candidate_verification_result import CandidateVerificationResult

    recommendation = PackageUpgradeRecommendation(
        package="example", from_version="1.0.0", qualifying_upgrade_versions=["2.0.0"])
    triage = SecurityPackageTriage(
        package="example", ecosystem="npm", manifest_path="package.json",
        vulnerability_version_range="", vulnerability_fixed_version="",
        package_upgrade_recommendations=[recommendation])
    result = CandidateVerificationResult(
        number=1, package="example", versions=["2.0.0"], verified_version="2.0.0",
        verification_result=VerificationOutcome.NOT_VERIFIED)
    RemediationVerificationAgent._publish(
        [(SimpleNamespace(severity="high"), triage, recommendation)],
        {"baseline": {"status": "passed"}, "candidate_results": [result]})
    assert not recommendation.qualifying_upgrade_versions[0].isVerified
    assert not triage.verified_versions.get("example")


def test_verification_tool_storage_shared_and_cleaned(tmp_path, monkeypatch):
    from src.engines.remediation_verification.runner.environment_manager import shared_verification_tools

    monkeypatch.setattr(EnvironmentManager, "find_mise", staticmethod(lambda: "mise"))
    with shared_verification_tools():
        first = EnvironmentManager(["node@20.18.0"], tmp_path / "first")
        second = EnvironmentManager(["node@20.18.0"], tmp_path / "second")
        shared_data = Path(first.env["MISE_DATA_DIR"])
        assert first.env["MISE_DATA_DIR"] == second.env["MISE_DATA_DIR"]
        assert first.env["MISE_CACHE_DIR"] == second.env["MISE_CACHE_DIR"]
        assert first.env["HOME"] != second.env["HOME"]
        shared_data.mkdir()
        (shared_data / "installed").write_text("tool")
    assert not shared_data.exists()


@pytest.mark.asyncio
async def test_run_scoped_tools_survive_nested_scope_and_worker(tmp_path, monkeypatch):
    import asyncio
    from src.engines.remediation_verification.runner.environment_manager import shared_verification_tools

    monkeypatch.setattr(EnvironmentManager, "find_mise", staticmethod(lambda: "mise"))
    with shared_verification_tools():
        first = EnvironmentManager(["node@20.18.0"], tmp_path / "triage")
        shared_data = Path(first.env["MISE_DATA_DIR"])
        shared_data.mkdir()
        (shared_data / "installed").write_text("tool")
        with shared_verification_tools():
            second = await asyncio.to_thread(EnvironmentManager, ["node@20.18.0"], tmp_path / "verification")
            assert second.env["MISE_DATA_DIR"] == str(shared_data)
        assert (shared_data / "installed").exists()
    assert not shared_data.exists()


@pytest.mark.asyncio
async def test_shared_node_tools_scopes_node_for_triage_and_review(tmp_path, monkeypatch):
    import os
    from types import SimpleNamespace
    from src.engines.remediation_verification.runner.environment_manager import shared_node_tools, shared_verification_tools
    from src.utils.subprocess_env import minimal_subprocess_env

    node_root = tmp_path / "node"
    (node_root / "bin").mkdir(parents=True)
    monkeypatch.setattr(EnvironmentManager, "find_mise", staticmethod(lambda: "mise"))
    monkeypatch.setattr(EnvironmentManager, "provision", lambda self: None)
    monkeypatch.setattr(EnvironmentManager, "_run", lambda self, args, timeout, **kwargs: SimpleNamespace(stdout=str(node_root)))
    monkeypatch.setattr("src.engines.remediation_verification.runner.environment_manager.shutil.which", lambda name, path=None: "npm" if path == str(node_root / "bin") else None)
    repo = {"runner_context": [{"ecosystem": "npm", "version_detected": "22.0.0"}]}
    findings = SimpleNamespace(dependabot_alerts=[SimpleNamespace(ecosystem="npm")])
    original_path = os.environ.get("PATH", "")
    with shared_verification_tools():
        async with shared_node_tools(repo, findings):
            assert minimal_subprocess_env()["PATH"].split(os.pathsep)[0] == str(node_root / "bin")
            assert os.environ.get("PATH", "") == original_path
        assert minimal_subprocess_env().get("PATH", "") == original_path


@pytest.mark.asyncio
async def test_shared_node_tools_places_mise_yarn_before_host(tmp_path, monkeypatch):
    import os
    from types import SimpleNamespace
    from src.engines.remediation_verification.runner.environment_manager import shared_node_tools, shared_verification_tools
    from src.utils.subprocess_env import minimal_subprocess_env

    node_bin = tmp_path / "node" / "bin"
    yarn_bin = tmp_path / "yarn" / "bin"
    node_bin.mkdir(parents=True)
    yarn_bin.mkdir(parents=True)
    installed = []
    monkeypatch.setattr(EnvironmentManager, "find_mise", staticmethod(lambda: "mise"))
    monkeypatch.setattr(EnvironmentManager, "provision", lambda self, **kwargs: installed.append(kwargs.get("additional_tools", ())))
    monkeypatch.setattr(EnvironmentManager, "_run", lambda self, args, timeout, **kw: SimpleNamespace(stdout=str(tmp_path / ("yarn" if args[1].startswith("yarn@") else "node"))))
    monkeypatch.setattr("src.engines.remediation_verification.runner.environment_manager.shutil.which", lambda name, path=None: name if (name == "npm" and path == str(node_bin)) or (name == "yarn" and path == str(yarn_bin)) else None)
    repo = {"runner_context": [{"ecosystem": "npm", "version_detected": "22.0.0"}, {"ecosystem": "yarn", "version_detected": "1.22.22"}]}
    findings = SimpleNamespace(dependabot_alerts=[SimpleNamespace(ecosystem="yarn")])
    with shared_verification_tools():
        async with shared_node_tools(repo, findings):
            assert minimal_subprocess_env()["PATH"].split(os.pathsep)[:2] == [str(yarn_bin), str(node_bin)]
    assert ["yarn@1.22.22"] in installed
