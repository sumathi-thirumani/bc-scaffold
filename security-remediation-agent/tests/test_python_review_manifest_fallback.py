import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from src.engines.reviewers.pip_compatible_version_reviewer import PythonCompatibleVersionReviewer


def test_python_review_uses_requirements_txt_when_input_is_missing(monkeypatch):
    manifest = SimpleNamespace(
        declaration_path=lambda ecosystem, path: 'api/requirements.in',
        get=AsyncMock(side_effect=[None, 'Django==4.1.13\n']),
    )
    recommendation = SimpleNamespace(package='Django', compatible_review_status=None)
    triage = SimpleNamespace(ecosystem='pip', manifest_path='api/requirements.txt',
                             package_upgrade_recommendations=[recommendation], compatible_versions={})
    plan = SimpleNamespace(remediation_plan_bundles=[SimpleNamespace(packages=[triage])])
    monkeypatch.setattr(PythonCompatibleVersionReviewer, '_run_pcu', staticmethod(lambda text, names: {'django': '4.2.26'}))

    asyncio.run(PythonCompatibleVersionReviewer(manifest).review(plan, {'owner': 'o', 'repo': 'r'}, ref='branch'))

    assert [call.args[2] for call in manifest.get.await_args_list] == ['api/requirements.in', 'api/requirements.txt']
    assert triage.compatible_versions == {'Django': '4.2.26'}
    assert recommendation.compatible_review_status == 'upgrade_found'
