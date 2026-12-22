from src.engines.package_relationship_resolver import PackageRelationshipResolver
from src.engines.resolvers.relationship_version_resolvers.poetry_relationship_version_resolver import (
    PoetryRelationshipVersionResolver,
    direct_declarations,
)

PROJECT = """
[tool.poetry.dependencies]
python = "^3.10"
boto3 = "^1.34"
requests = "^2.31"
numpy = [{version = "^1.0", python = "<3.10"}, {version = "^2.0", python = ">=3.10"}]
"""

LOCK = """
[[package]]
name = "boto3"
version = "1.43.126"
[package.dependencies]
botocore = ">=1.43.126,<1.44.0"
[[package]]
name = "botocore"
version = "1.43.126"
[package.dependencies]
jmespath = ">=0.7.1,<2.0.0"
urllib3 = {version = ">=1.25.4,!=2.2.0,<3", markers = "python_version >= '3.10'"}
[[package]]
name = "jmespath"
version = "1.0.1"
[[package]]
name = "requests"
version = "2.34.2"
[package.dependencies]
urllib3 = ">=1.26,<3"
[[package]]
name = "urllib3"
version = "2.8.0"
"""


def resolver(**kwargs):
    return PoetryRelationshipVersionResolver(LOCK, PROJECT, **kwargs)


def test_direct_declarations_read_all_sources_and_list_constraints():
    project = {
        "project": {"dependencies": ["Requests>=2 ; python_version>'3.8'", "not a req!!"]},
        "tool": {"poetry": {
            "dependencies": {"python": "^3.10", "numpy": [{"version": "^1"}, {"version": "^2"}]},
            "group": {"dev": {"dependencies": {"pytest": "*"}}},
        }},
        "dependency-groups": {"lint": ["ruff", {"include-group": "dev"}]},
    }

    declared = direct_declarations(project)

    assert set(declared) == {"requests", "numpy", "pytest", "ruff"}
    assert [item["version"] for item in declared["numpy"]] == ["^1", "^2"]
    assert declared["pytest"][0]["origin"] == "tool.poetry.group.dev"


def test_walks_requirers_upward_to_direct_dependencies():
    occurrence = resolver().resolve("URLLIB3")["occurrences"][0]

    assert occurrence["version"] == "2.8.0"
    assert occurrence["is_root"] is False
    paths = [[node["package"] for node in path] for path in occurrence["paths"]]
    assert sorted(paths) == [["boto3", "botocore", "urllib3"], ["requests", "urllib3"]]
    boto_path = next(path for path in occurrence["paths"] if path[0]["package"] == "boto3")
    assert boto_path[-1]["dependency_conditions"] == [{"version": ">=1.25.4,!=2.2.0,<3"}]
    assert [node["package"] for node in occurrence["introducers"]] == ["boto3", "requests"]


def test_result_feeds_path_conversion():
    occurrence = resolver().resolve("urllib3")["occurrences"][0]

    paths = PackageRelationshipResolver._dependency_paths(occurrence["paths"])

    assert sorted((node.package, node.version) for node in paths[0]) == sorted(
        (node["package"], node["version"]) for node in occurrence["paths"][0]
    )


def test_direct_target_is_root_and_results_are_cached():
    instance = resolver()

    occurrence = instance.resolve("requests")["occurrences"][0]

    assert occurrence["is_root"] is True
    assert occurrence["declared_in"] == ["tool.poetry.dependencies"]
    assert [[node["package"] for node in path] for path in occurrence["paths"]] == [["requests"]]
    assert instance.resolve("requests") is instance.resolve("requests")


def test_package_missing_from_lock_or_invalid_name_is_empty():
    instance = resolver()

    assert instance.resolve("absent")["occurrences"] == []
    assert instance.resolve("bad name; rm")["occurrences"] == []


def test_path_limit_truncates():
    occurrence = resolver(max_paths=1).resolve("urllib3")["occurrences"][0]

    assert occurrence["paths_truncated"] is True
    assert len(occurrence["paths"]) == 1


MULTI_LOCK = """
[[package]]
name = "app-a"
version = "1.0"
[package.dependencies]
urllib3 = "^1.26"
[[package]]
name = "app-b"
version = "1.0"
[package.dependencies]
urllib3 = ">=2,<3"
[[package]]
name = "urllib3"
version = "1.26.0"
[[package]]
name = "urllib3"
version = "2.8.0"
"""
MULTI_PROJECT = """
[tool.poetry.dependencies]
app-a = "*"
app-b = "*"
"""


def test_each_locked_version_gets_its_own_occurrence():
    result = PoetryRelationshipVersionResolver(MULTI_LOCK, MULTI_PROJECT).resolve("urllib3")

    assert result["version"] is None
    by_version = {item["version"]: item for item in result["occurrences"]}
    assert set(by_version) == {"1.26.0", "2.8.0"}
    assert [[n["package"] for n in p] for p in by_version["1.26.0"]["paths"]] == [["app-a", "urllib3"]]
    assert [[n["package"] for n in p] for p in by_version["2.8.0"]["paths"]] == [["app-b", "urllib3"]]
    assert not by_version["1.26.0"].get("ambiguous")


def test_python_marker_selects_edge_for_project_python():
    lock = MULTI_LOCK.replace(
        'urllib3 = "^1.26"', 'urllib3 = {version = "*", markers = "python_version < \'3.10\'"}')
    modern = PoetryRelationshipVersionResolver(lock, MULTI_PROJECT, python_version="3.11.9").resolve("urllib3")
    old = PoetryRelationshipVersionResolver(lock, MULTI_PROJECT, python_version="3.9.1").resolve("urllib3")

    modern_paths = {i["version"]: [p[0]["package"] for p in i["paths"]] for i in modern["occurrences"]}
    old_paths = {i["version"]: [p[0]["package"] for p in i["paths"]] for i in old["occurrences"]}
    assert modern_paths["1.26.0"] == []
    assert old_paths["1.26.0"] == ["app-a"]


def test_unpinnable_edge_is_flagged_ambiguous():
    lock = MULTI_LOCK.replace('urllib3 = "^1.26"', 'urllib3 = "*"')

    result = PoetryRelationshipVersionResolver(lock, MULTI_PROJECT).resolve("urllib3")

    assert all(item["ambiguous"] for item in result["occurrences"])


def test_declaration_constraint_picks_direct_version():
    project = '[tool.poetry.dependencies]\nurllib3 = "^2.0"\n'

    result = PoetryRelationshipVersionResolver(MULTI_LOCK, project).resolve("urllib3")

    assert {i["version"]: i["is_root"] for i in result["occurrences"]} == {"1.26.0": False, "2.8.0": True}


def test_expansion_cap_marks_truncated(monkeypatch):
    from src.engines.resolvers.relationship_version_resolvers import poetry_relationship_version_resolver as module
    monkeypatch.setattr(module, "MAX_EXPANSIONS_PER_TARGET", 1)

    occurrence = resolver().resolve("urllib3")["occurrences"][0]

    assert occurrence["paths_truncated"] is True
