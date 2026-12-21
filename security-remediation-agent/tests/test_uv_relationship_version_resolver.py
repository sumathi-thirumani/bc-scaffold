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
