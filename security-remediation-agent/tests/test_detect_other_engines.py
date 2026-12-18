from pathlib import Path
import textwrap

import pytest


def load(name):
    workflow = (Path(__file__).resolve().parents[2] / '.github/workflows/security-vulnerability-remediation.yml').read_text(encoding='utf-8')
    marker = f'{name.upper()}_VERSION_SCRIPT'
    script = workflow.split(f"<<'{marker}'\n", 1)[1].split(f'\n          {marker}', 1)[0]
    namespace = {'__name__': 'workflow_detection_test'}
    exec(compile(textwrap.dedent(script), f'workflow-{name}-detection', 'exec'), namespace)
    return namespace


def git_stub(files):
    def git(*args):
        if args[0] == 'ls-tree':
            return '\n'.join(files)
        return files[args[1].split(':', 1)[1]]
    return git


def test_node_prefers_version_file_to_engine_range(monkeypatch):
    module = load('node')
    monkeypatch.setitem(module, 'git', git_stub({'web/.nvmrc': '20\n', 'web/package.json': '{"engines":{"node":">=18"}}'}))
    assert module['detect']('ref') == '20'


def test_node_conflicts_are_not_guessed(monkeypatch):
    module = load('node')
    monkeypatch.setitem(module, 'git', git_stub({'a/.nvmrc': '18', 'b/.nvmrc': '20'}))
    with pytest.raises(ValueError, match='Conflicting'):
        module['detect']('ref')


def test_dotnet_uses_global_json_sdk(monkeypatch):
    module = load('dotnet')
    monkeypatch.setitem(module, 'git', git_stub({'api/global.json': '{"sdk":{"version":"8.0.404"}}'}))
    assert module['detect']('ref') == '8.0.404'


def test_dotnet_conflicts_are_not_guessed(monkeypatch):
    module = load('dotnet')
    monkeypatch.setitem(module, 'git', git_stub({'a/global.json': '{"sdk":{"version":"8.0.404"}}',
                                                'b/global.json': '{"sdk":{"version":"9.0.100"}}'}))
    with pytest.raises(ValueError, match='Conflicting'):
        module['detect']('ref')
