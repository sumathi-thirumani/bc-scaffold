from src.agents.remediation_verification_agent import RemediationVerificationAgent


def test_invalid_or_non_object_package_json_yields_empty_dict():
    parse = RemediationVerificationAgent._json_object
    assert parse('{not json', 'package.json') == {}
    assert parse('[1]', 'package.json') == {}
    assert parse('{"packageManager": "yarn@4"}', 'package.json') == {"packageManager": "yarn@4"}
