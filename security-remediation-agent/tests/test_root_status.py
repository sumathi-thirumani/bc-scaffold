from types import SimpleNamespace

from src.engines.package_relationship_resolver import PackageRelationshipResolver


def item(vulnerable_range="<2.0.0", fixed="2.0.0"):
    alert = SimpleNamespace(vulnerable_range=vulnerable_range, first_patched=fixed)
    return SimpleNamespace(package="urllib3", vulnerabilities=[alert],
                           vulnerability_version_range=vulnerable_range,
                           vulnerability_fixed_version=fixed)


def test_root_status_ignores_root_copy_outside_affected_range():
    result = {"occurrences": [
        {"version": "1.26.0", "is_root": False},
        {"version": "2.8.0", "is_root": True},
    ]}

    assert PackageRelationshipResolver._root_status(None, result, item()) is False


def test_root_status_falls_back_to_all_occurrences_when_none_affected():
    result = {"occurrences": [{"version": "2.8.0", "is_root": True}]}

    assert PackageRelationshipResolver._root_status(None, result, item()) is True
