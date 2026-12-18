from src.engines.package_relationship_resolver import PackageRelationshipResolver
import pytest
from src.engines.resolvers.relationship_version_resolvers import poetry_relationship_version_resolver as module
from src.engines.resolvers.relationship_version_resolvers.poetry_relationship_version_resolver import (
    PoetryRelationshipVersionResolver,
    direct_declarations,
)

_real_setup_environment = PoetryRelationshipVersionResolver._setup_environment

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


@pytest.fixture(autouse=True)
def no_poetry_environment(monkeypatch):
    def unavailable(self):
        raise ValueError('Poetry environment unavailable in test')
    monkeypatch.setattr(PoetryRelationshipVersionResolver, '_setup_environment', unavailable)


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


def test_poetry_reverse_tree_is_used_when_valid(monkeypatch, tmp_path):
    from types import SimpleNamespace
    monkeypatch.setattr(PoetryRelationshipVersionResolver, '_setup_environment',
                        lambda self: (tmp_path, 'poetry', {}))
    def run(command, **kwargs):
        assert command[1:5] == ['show', 'urllib3', '--tree', '--why']
        return SimpleNamespace(returncode=0, stdout='urllib3 2.8.0\n├── botocore >=1\n│   └── boto3 >=1\n└── requests >=1\n', stderr='')
    monkeypatch.setattr(module.subprocess, 'run', run)
    occurrence = resolver().resolve('urllib3')['occurrences'][0]
    assert 'poetry show' in occurrence['resolution_scope']
    assert sorted([node['package'] for node in path] for path in occurrence['paths']) == [
        ['boto3', 'botocore', 'urllib3'], ['requests', 'urllib3']]


def test_poetry_failure_falls_back_to_lockfile(monkeypatch, tmp_path):
    from types import SimpleNamespace
    monkeypatch.setattr(PoetryRelationshipVersionResolver, '_setup_environment',
                        lambda self: (tmp_path, 'poetry', {}))
    monkeypatch.setattr(module.subprocess, 'run', lambda *args, **kwargs:
                        SimpleNamespace(returncode=1, stdout='', stderr='Python version incompatible'))
    occurrence = resolver().resolve('urllib3')['occurrences'][0]
    assert 'markers not evaluated' in occurrence['resolution_scope']
    assert len(occurrence['paths']) == 2


def test_poetry_environment_uses_platform_python_executable(monkeypatch):
    import os
    from types import SimpleNamespace
    monkeypatch.setattr(PoetryRelationshipVersionResolver, '_setup_environment', _real_setup_environment)
    commands = []
    monkeypatch.setattr(module.shutil, 'which', lambda _: 'uv')
    monkeypatch.setattr(module.subprocess, 'run', lambda command, **kwargs:
                        (commands.append(command) or SimpleNamespace(returncode=0, stderr='')))
    instance = resolver(python_version='3.10')
    try:
        instance._setup_environment()
        assert commands[0][-2:] == ['--python', '3.10']
        assert module.Path(commands[1][4]).name == ('python.exe' if os.name == 'nt' else 'python')
    finally:
        if instance._workdir:
            instance._workdir.cleanup()
