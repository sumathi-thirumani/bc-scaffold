from pathlib import Path
import tomllib

import pytest

from src.engines.remediation_verification import pip_verification_engine as module
from src.engines.remediation_verification.verification_engine import ManifestFile, UnsupportedVerification


def native_engine():
    engine = module.PythonVerificationEngine()
    engine._native_uv = True
    engine._uv_lock_path = 'uv.lock'
    engine._python_version = '3.11'
    return engine


def test_native_uv_uses_existing_constraints_in_workspace_snapshot(monkeypatch, tmp_path):
    (tmp_path / 'pyproject.toml').write_text('[project]\nname="root"\nversion="1.0"\ndependencies=[]\n[tool.uv.workspace]\nmembers=["member"]\n')
    (tmp_path / 'uv.lock').write_text('version = 1\n')
    member = tmp_path / 'member'
    member.mkdir()
    (member / 'pyproject.toml').write_text('[project]\nname="member"\nversion="1.0"\ndependencies=["fastapi<1"]\n')
    calls = []
    def run(args, cwd):
        calls.append((args, cwd))
        data = tomllib.loads((cwd / 'pyproject.toml').read_text())
        assert data['tool']['uv']['constraint-dependencies'] == ['fastapi==0.9']
        assert data['tool']['uv']['workspace']['members'] == ['member']
    monkeypatch.setattr(module, 'run', run)
    native_engine().run_resolver(tmp_path, Path('.'), {Path('pyproject.toml'): {'fastapi': '0.9'}})
    assert calls == [(['uv', 'lock', '--dry-run', '--no-build', '--python', '3.11'], tmp_path)]
    assert 'fastapi<1' in (member / 'pyproject.toml').read_text()


def test_native_uv_does_not_verify_undeclared_or_missing_workspace(monkeypatch, tmp_path):
    (tmp_path / 'pyproject.toml').write_text('[project]\nname="root"\nversion="1.0"\ndependencies=[]\n')
    (tmp_path / 'uv.lock').write_text('version = 1\n')
    monkeypatch.setattr(module, 'run', lambda *args: pytest.fail('must not run'))
    with pytest.raises(UnsupportedVerification, match='must be declared'):
        native_engine().run_resolver(tmp_path, Path('.'), {Path('pyproject.toml'): {'fastapi': '0.9'}})
    manifest = ManifestFile('pyproject.toml', '[project]\nname="x"\nversion="1"\n', 'uv.lock', 'version=1', unsupported_reason='missing workspace')
    with pytest.raises(UnsupportedVerification, match='missing workspace'):
        module.PythonVerificationEngine().verify(manifest, [])
