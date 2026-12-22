import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from src.engines.reviewers.pip_compatible_version_reviewer import PythonCompatibleVersionReviewer
from src.engines.grouping.upgrade_target_builder import UpgradeTargetBuilder
from src.models.security_package_triage import SecurityPackageTriage, PackageUpgradeRecommendation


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


def test_optional_pyproject_update_preserves_declared_constraint(monkeypatch):
    text = '[project]\ndependencies=["certifi>=2021.5.30", "django==4.2.0"]\n'
    manifest = SimpleNamespace(get=AsyncMock(return_value=text))
    triage = SecurityPackageTriage(package='django', ecosystem='pip', manifest_path='pyproject.toml',
        vulnerability_version_range='', vulnerability_fixed_version='',
        package_upgrade_recommendations=[PackageUpgradeRecommendation(package='django', from_version='4.2.0')])
    bundle = SimpleNamespace(packages=[triage])
    plan = SimpleNamespace(remediation_plan_bundles=[bundle])
    monkeypatch.setattr(PythonCompatibleVersionReviewer, '_run_uv_upsync', staticmethod(lambda text, names: {'certifi': '2021.10.8'}))
    asyncio.run(PythonCompatibleVersionReviewer(manifest, additional_updates=True).review(plan, {'owner': 'o', 'repo': 'r'}))
    optional = bundle.packages[1]
    assert optional.current_version == ''
    assert optional.declared_constraint == '>=2021.5.30'
    assert optional.suggested_constraint == '>=2021.10.8'
    [target] = UpgradeTargetBuilder.build([optional])
    assert target['declared_constraint'] == '>=2021.5.30'
    assert target['suggested_constraint'] == '>=2021.10.8'


def test_additional_updates_without_recommendations_are_logged_and_skipped(caplog):
    manifest = SimpleNamespace(get=AsyncMock())
    triage = SecurityPackageTriage(package='django', ecosystem='pip', manifest_path='pyproject.toml',
        vulnerability_version_range='', vulnerability_fixed_version='')
    plan = SimpleNamespace(remediation_plan_bundles=[SimpleNamespace(packages=[triage])])

    result = asyncio.run(PythonCompatibleVersionReviewer(manifest, additional_updates=True).review(
        plan, {'owner': 'o', 'repo': 'r'}))

    assert result is plan
    assert 'no recommendations available' in caplog.text
    manifest.get.assert_not_awaited()
