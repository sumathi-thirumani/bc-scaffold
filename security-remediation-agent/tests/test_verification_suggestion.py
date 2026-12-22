import asyncio
import json

from src.llm.verification_suggestion import VerificationSuggestionAgent, MAX_GROUPS
from src.models.remediation_plan import RemediationPlan, RemediationPackageBundle


class Client:
    def __init__(self):
        self.calls = []

    async def chat(self, **kwargs):
        self.calls.append(json.loads(kwargs['messages'][-1]['content']))
        return {'message': {'content': json.dumps({'suggestion': 'Review the conflicting dependency.'})}}


def test_suggestion_is_once_per_failed_group_and_does_not_change_status():
    client = Client()
    bundles = [RemediationPackageBundle('npm', str(index), 'high', upgrade_targets=[
        {'package': 'example', 'verification_status': 'FAILED', 'verification_notes': 'conflict'}])
        for index in range(MAX_GROUPS + 1)]
    success = RemediationPackageBundle('npm', 'success', 'high', upgrade_targets=[
        {'package': 'other', 'verification_status': 'SUCCESS'}])
    plan = RemediationPlan([success, *bundles])
    asyncio.run(VerificationSuggestionAgent(client=client).advise(plan))
    assert len(client.calls) == MAX_GROUPS
    assert all(bundle.ai_suggestion for bundle in bundles[:MAX_GROUPS])
    assert not bundles[-1].ai_suggestion and not success.ai_suggestion
    assert all(bundle.upgrade_targets[0]['verification_status'] == 'FAILED' for bundle in bundles)
