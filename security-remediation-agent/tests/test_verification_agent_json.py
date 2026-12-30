from src.engines.remediation_verification.manifest_snapshot import json_object


def test_invalid_or_non_object_package_json_yields_empty_dict():
    parse = json_object
    assert parse('{not json', 'package.json') == {}
    assert parse('[1]', 'package.json') == {}
    assert parse('{"packageManager": "yarn@4"}', 'package.json') == {"packageManager": "yarn@4"}
