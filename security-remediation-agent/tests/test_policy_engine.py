from types import SimpleNamespace

import pytest

from src.engines.policy_engine import PolicyEngine


def alerts(*versions):
    return [SimpleNamespace(first_patched=version) for version in versions]


@pytest.mark.parametrize("versions, expected", [
    (["1.2.3rc1", "1.2.3"], "1.2.3"),
    (["1.9.0", "1.10.0"], "1.10.0"),
    (["1.2.3.4", "1.2.3b1"], "1.2.3.4"),
    (["not-a-version", "2.0.0"], "2.0.0"),
    (["1.0-x", "1.2-x"], "1.2-x"),
    ([None, ""], ""),
])
def test_highest_fixed_version_orders_like_packaging(versions, expected):
    assert PolicyEngine().highest_fixed_version(alerts(*versions)) == expected
