from src.engines.resolvers.relationship_version_resolvers.uv_relationship_version_resolver import UvRelationshipVersionResolver
from src.tools.ecosystem_manifest_tool import ManifestTool


def test_uv_lock_versions_remain_distinct_without_invented_parents():
    lock = '''
[[package]]
name = "soup-sieve"
version = "2.10"
[[package]]
name = "soup-sieve"
version = "4.1.3"
'''
    resolver = UvRelationshipVersionResolver(lock)
    occurrences = resolver.resolve('Soup_Sieve')['occurrences']
    assert {item['version'] for item in occurrences} == {'2.10', '4.1.3'}
    assert all(not item['introducers'] and not item['paths'] for item in occurrences)
    assert ManifestTool.relationship_resolver_kind('pip', 'uv.lock') == 'uv'


def test_workspace_paths_keep_locked_versions_separate():
    lock = '''
[[package]]
name = "project"
version = "1"
source = { editable = "." }
dependencies = [{ name = "parent" }]
[[package]]
name = "parent"
version = "2"
dependencies = [{ name = "target", version = "1" }]
[[package]]
name = "target"
version = "1"
[[package]]
name = "target"
version = "2"
'''
    occurrences = UvRelationshipVersionResolver(lock).resolve('target')['occurrences']
    by_version = {item['version']: item for item in occurrences}
    assert [node['package'] for node in by_version['1']['paths'][0]] == ['parent', 'target']
    assert by_version['1']['introducers'][0]['package'] == 'parent'
    assert by_version['2']['paths'] == []


def test_ambiguous_version_does_not_create_a_path():
    lock = '''
[[package]]
name = "project"
version = "1"
source = { editable = "." }
dependencies = [{ name = "target" }]
[[package]]
name = "target"
version = "1"
[[package]]
name = "target"
version = "2"
'''


def test_workspace_root_without_version_still_anchors_paths():
    lock = '''
[[package]]
name = "project"
source = { virtual = "." }
dependencies = [{ name = "parent" }, { name = "target" }]
[[package]]
name = "parent"
version = "2"
dependencies = [{ name = "other" }]
[[package]]
name = "other"
version = "1"
[[package]]
name = "target"
version = "1"
'''
    resolver = UvRelationshipVersionResolver(lock)
    target = resolver.resolve('target')['occurrences'][0]
    assert target['is_root'] is True
    other = resolver.resolve('other')['occurrences'][0]
    assert [node['package'] for node in other['paths'][0]] == ['parent', 'other']


def test_ambiguous_dependency_is_logged(caplog):
    lock = '''
[[package]]
name = "project"
version = "1"
source = { editable = "." }
dependencies = [{ name = "target" }]
[[package]]
name = "target"
version = "1"
[[package]]
name = "target"
version = "2"
'''
    UvRelationshipVersionResolver(lock)
    assert "ambiguous uv.lock dependency target" in caplog.text
