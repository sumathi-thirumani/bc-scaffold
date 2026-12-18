from pathlib import Path
from types import SimpleNamespace
import textwrap

import pytest


workflow = (Path(__file__).resolve().parents[2] / '.github/workflows/security-vulnerability-remediation.yml').read_text(encoding='utf-8')
script = workflow.split("<<'PYTHON_VERSION_SCRIPT'\n", 1)[1].split('\n          PYTHON_VERSION_SCRIPT', 1)[0]
namespace = {'__name__': 'workflow_detection_test'}
exec(compile(textwrap.dedent(script), 'workflow-python-detection', 'exec'), namespace)
module = SimpleNamespace(**namespace)


def test_poetry_constraint_selects_latest_compatible_minor(monkeypatch):
    monkeypatch.setitem(namespace, 'sys', SimpleNamespace(version_info=SimpleNamespace(minor=12)))
    assert module.detect(None, '[tool.poetry.dependencies]\npython=">=3.8,<3.11"') == '3.10'


def test_explicit_python_version_is_preferred():
    assert module.detect('3.9.18\n', '[project]\nrequires-python=">=3.8,<3.11"') == '3.9.18'


def test_conflicting_version_is_not_silently_selected():
    with pytest.raises(ValueError, match='conflicts'):
        module.detect('3.12', '[project]\nrequires-python=">=3.8,<3.11"')


def test_missing_declaration_is_not_guessed():
    assert module.detect(None, None) == ''


def test_workflow_versions_create_independent_context_entries():
    from src.models.security_remediation_context import runner_context_from_environment
    result = runner_context_from_environment({'SECURITY_REMEDIATION_PROJECT_PYTHON': '3.10',
                                               'SECURITY_REMEDIATION_PROJECT_NODE': '20',
                                               'SECURITY_REMEDIATION_PROJECT_DOTNET': '8.0.404'})
    assert [(x.ecosystem, x.version_detected) for x in result] == [
        ('python', '3.10'), ('npm', '20'), ('dotnet', '8.0.404')]
