import subprocess
import tempfile
from pathlib import Path

import pytest

from src.engines.remediation_verification import pip_verification_engine, verification_engine
from src.models.security_remediation_context import WorkflowRunnerContext


def test_uv_compile_uses_binary_only_without_conflicting_no_build(monkeypatch):
    captured = []

    def resolve(args, cwd):
        captured.append(args)
        (cwd / ".remediation-resolved.txt").write_text("fastapi==0.133.0\n", encoding="utf-8")

    monkeypatch.setattr(pip_verification_engine, "run", resolve)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        project = Path("api")
        (root / project).mkdir()
        (root / project / "requirements.in").write_text("fastapi>=0.70\n", encoding="utf-8")
        pip_verification_engine.PythonVerificationEngine().run_resolver(
            root, project, {project / "requirements.in": {"fastapi": "0.133.0"}},
        )
        assert (root / project / ".remediation-constraints.txt").read_text() == "fastapi==0.133.0\n"
    [command] = captured
    assert command[:4] == ["uv", "pip", "compile", "requirements.in"]
    assert command[command.index("--only-binary") + 1] == ":all:"
    assert "--no-build" not in command


def test_uv_uses_python_version_from_workflow_context(monkeypatch, tmp_path):
    from src.engines.remediation_verification.verification_engine import ManifestFile
    calls = []
    def compile_project(args, cwd):
        calls.append(args)
        (cwd / '.remediation-resolved.txt').write_text('django==5.2.17\n')
    monkeypatch.setattr(pip_verification_engine, 'run', compile_project)
    engine = pip_verification_engine.PythonVerificationEngine()
    manifest = ManifestFile('requirements.txt', 'django==4.1.13')
    engine.verify(manifest, [], runner_context=[WorkflowRunnerContext(ecosystem='python', version_detected='3.10')])
    (tmp_path / 'requirements.txt').write_text('django==4.1.13\n')
    engine.run_resolver(tmp_path, Path('.'), {Path('requirements.txt'): {'django': '5.2.17'}})
    assert calls[0][calls[0].index('--python-version') + 1] == '3.10'
    assert 'targets Python 3.10' in manifest.verification_note


def test_rejects_invalid_python_context():
    from src.engines.remediation_verification.verification_engine import ManifestFile, UnsupportedVerification
    with pytest.raises(UnsupportedVerification):
        pip_verification_engine.PythonVerificationEngine().verify(
            ManifestFile('requirements.txt', ''), [],
            runner_context=[WorkflowRunnerContext(ecosystem='python', version_detected='>=3.10')])


def test_poetry_dry_run_pins_group_together_without_install(monkeypatch, tmp_path):
    import tomli
    manifest = tmp_path / 'pyproject.toml'
    manifest.write_text('[tool.poetry.dependencies]\npython="^3.10"\ndjango="^4.2"\n'
                        '[tool.poetry.group.dev.dependencies]\npytest={version="^7", optional=true}\n', encoding='utf-8')
    calls = []
    def capture(command, cwd, env):
        calls.append(command)
        data = tomli.loads(manifest.read_text(encoding='utf-8'))
        assert data['tool']['poetry']['dependencies']['django'] == '4.2.26'
        assert data['tool']['poetry']['group']['dev']['dependencies']['pytest']['version'] == '8.0'
    monkeypatch.setattr(pip_verification_engine, 'run', capture)
    engine = pip_verification_engine.PythonVerificationEngine()
    engine._python_version = None
    engine._run_poetry_dry_run(manifest, {'django': '4.2.26', 'pytest': '8.0'})
    assert calls == [['poetry', 'update', 'django', 'pytest', '--dry-run', '--no-interaction', '--no-ansi']]


def test_poetry_conditional_candidate_is_not_silently_verified(tmp_path):
    from src.engines.remediation_verification.verification_engine import UnsupportedVerification
    manifest = tmp_path / 'pyproject.toml'
    manifest.write_text('[tool.poetry.dependencies]\nfoo=[{version="^1",python="<3.10"},{version="^2",python=">=3.10"}]\n')
    with pytest.raises(UnsupportedVerification, match='conditional') as error:
        pip_verification_engine.PythonVerificationEngine()._run_poetry_dry_run(manifest, {'foo': '3.0'})
    message = str(error.value)
    assert 'multiple conditional constraints' in message
    assert '^1' in message and 'python="<3.10"' in message and '>=3.10' in message


def test_poetry_verification_runs_in_snapshot_and_keeps_original(monkeypatch):
    from src.engines.remediation_verification.verification_engine import ManifestFile
    from src.models.security_package_triage import PackageUpgradeRecommendation
    original = '[tool.poetry.dependencies]\npython="^3.10"\ndjango="^4.2"\n'
    manifest = ManifestFile('api/pyproject.toml', original, 'api/poetry.lock', 'lock contents')
    rec = PackageUpgradeRecommendation(package='django', from_version='4.2', qualifying_upgrade_versions=['4.2.26'])
    commands = []
    def capture(command, cwd, env):
        commands.append(command)
        assert (cwd / 'poetry.lock').read_text() == 'lock contents'
        assert '4.2.26' in (cwd / 'pyproject.toml').read_text()
    monkeypatch.setattr(pip_verification_engine, 'run', capture)
    assert pip_verification_engine.PythonVerificationEngine().verify(manifest, [rec]) == [['4.2.26']]
    assert manifest.content == original
    assert commands[0][:3] == ['poetry', 'update', 'django']


def test_resolution_failure_includes_cli_diagnostics(monkeypatch):
    monkeypatch.setattr(verification_engine.shutil, "which", lambda name: "uv")
    monkeypatch.setattr(verification_engine.subprocess, "run", lambda *args, **kwargs:
        subprocess.CompletedProcess(args, 2, stdout="resolver context", stderr="argument conflict"))
    with pytest.raises(ValueError) as error:
        verification_engine.run(["uv", "pip", "compile", "requirements.in"], Path("."))
    assert "exit 2" in str(error.value)
    assert "argument conflict" in str(error.value)
    assert "resolver context" in str(error.value)


def test_static_poetry_pyproject_is_pinned_in_temporary_snapshot(monkeypatch, tmp_path):
    import tomli
    project = tmp_path / "web"
    project.mkdir()
    manifest = project / "pyproject.toml"
    manifest.write_text('[project]\nname="app"\nversion="1.0.0"\nrequires-python=">=3.10"\n'
                        'dependencies=["requests>=1,<2", "idna>=3"]\n'
                        '[tool.poetry]\npackage-mode=false\n', encoding="utf-8")
    def compile_project(args, cwd):
        data = tomli.loads((cwd / "pyproject.toml").read_text(encoding="utf-8"))
        assert data["project"]["dependencies"] == ["requests==2.1.0", "idna>=3"]
        assert data["project"]["requires-python"] == ">=3.10"
        assert (cwd / ".remediation-constraints.txt").read_text() == "requests==2.1.0\n"
        (cwd / ".remediation-resolved.txt").write_text("requests==2.1.0\nidna==3.0\n")
    monkeypatch.setattr(pip_verification_engine, "run", compile_project)
    pip_verification_engine.PythonVerificationEngine().run_resolver(
        tmp_path, Path("web"), {Path("web/pyproject.toml"): {"requests": "2.1.0"}})


@pytest.mark.parametrize("extra", [
    '[tool.poetry.dependencies]\nrequests="^2"\n',
    '[project.optional-dependencies]\ndev=["pytest"]\n',
    '[tool.uv.sources]\nrequests={path="../requests"}\n',
    '[tool.poetry.dependencies]\npython="^3.10"\n',
])
def test_pyproject_unsupported_scopes_do_not_report_success(monkeypatch, tmp_path, extra):
    from src.engines.remediation_verification.verification_engine import UnsupportedVerification
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text('[project]\nname="app"\nversion="1"\ndependencies=["requests>=1"]\n' + extra)
    monkeypatch.setattr(pip_verification_engine, "run", lambda *args: pytest.fail("must not resolve incomplete inputs"))
    with pytest.raises(UnsupportedVerification):
        pip_verification_engine.PythonVerificationEngine().run_resolver(
            tmp_path, Path("."), {Path("pyproject.toml"): {"requests": "2.1.0"}})



def test_resolver_subprocess_timeout_uses_remaining_manifest_budget(monkeypatch):
    import time
    captured = {}
    monkeypatch.setattr(verification_engine.shutil, 'which', lambda name: name)
    def completed(args, **kwargs):
        captured.update(kwargs)
        return subprocess.CompletedProcess(args, 0, stdout='', stderr='')
    monkeypatch.setattr(verification_engine.subprocess, 'run', completed)
    token = verification_engine.VERIFICATION_DEADLINE.set(time.monotonic() + 10)
    try:
        verification_engine.run(['npm', 'install'], Path('.'))
    finally:
        verification_engine.VERIFICATION_DEADLINE.reset(token)
    assert 0 < captured['timeout'] <= 10
