"""Exercise the uv relationship and PyPI recommendation stages together."""
import httpx
import pytest

from src.engines.package_relationship_resolver import PackageRelationshipResolver
from src.engines.package_recommendation_resolver import PackageRecommendationResolver
from src.engines.resolvers.recommendation_resolver.pip_recommendation_resolver import PyPiMetadataClient
from src.engines.resolvers.recommendation_resolver_factory import RecommendationResolverFactory
from src.models.security_package_triage import SecurityPackageTriage
from src.tools.ecosystem_manifest_tool import ManifestTool


@pytest.mark.asyncio
async def test_uv_parent_flows_to_pypi_recommendation():
    lock = '''
[[package]]
name = "project"
version = "1"
source = { editable = "." }
dependencies = [{ name = "parent" }]
[[package]]
name = "parent"
version = "1.0"
dependencies = [{ name = "child" }]
[[package]]
name = "child"
version = "1.0"
'''
    manifest = ManifestTool(token='test')
    async def get(*args, **kwargs):
        return lock
    manifest.get = get
    item = SecurityPackageTriage(package='child', ecosystem='pip', manifest_path='uv.lock',
        vulnerablility_version_range='<2', vulnerablility_fixed_version='2', istransitive=True)
    await PackageRelationshipResolver(manifest_tool=manifest).populate('owner', 'repo', [item])
    [occurrence] = item.transitive_dependency_occurrences
    assert [(p.package, p.version) for p in occurrence.introducers] == [('parent', '1.0')]

    def handler(request):
        parts = request.url.path.strip('/').split('/')
        name = parts[1]
        if len(parts) == 4:
            return httpx.Response(200, json={'info': {'requires_dist': ['child>=2']}})
        versions = ['1.0', '2.0'] if name in {'parent', 'child'} else []
        return httpx.Response(200, json={'info': {}, 'releases': {v: [{'yanked': False}] for v in versions}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        factory = RecommendationResolverFactory()
        factory.pypi_metadata = PyPiMetadataClient(client, retry_delay=0)
        await PackageRecommendationResolver(factory).populate_remediation_version(item, owner='owner', repo='repo')
    assert item.latest_versions == {'parent': '2.0'}
    [recommendation] = item.package_upgrade_recommendations
    assert recommendation.package == 'parent'
    assert [c.version for c in recommendation.qualifying_upgrade_versions] == ['2.0']
    assert recommendation.requires_verification
