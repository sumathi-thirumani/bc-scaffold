"""Generate bounded, informational suggestions for failed verification groups."""
import asyncio
import json
import logging

from pydantic import BaseModel, ConfigDict, Field

from .ollama.ollama_client import OllamaClient
from .ollama.ollama_context_config import OllamaContextConfig
from .prompt_library import PromptLibrary

logger = logging.getLogger(__name__)
VERIFICATION_TASK = 'verification_suggestion'
MAX_GROUPS = 3
MAX_TARGETS = 20
PER_GROUP_SECONDS = 30
TOTAL_SECONDS = 90


class Suggestion(BaseModel):
    model_config = ConfigDict(extra='forbid')
    suggestion: str = Field(min_length=1, max_length=1200)


class VerificationSuggestionAgent:
    def __init__(self, client=None, prompts: PromptLibrary | None = None):
        self.client = OllamaClient(OllamaContextConfig(timeout=PER_GROUP_SECONDS), client=client)
        self.prompts = prompts if prompts is not None else PromptLibrary.load()
        self.prompts.require(VERIFICATION_TASK)

    async def advise(self, plan):
        async def process():
            count = 0
            for bundle in plan.remediation_plan_bundles:
                targets = [target for target in bundle.upgrade_targets
                           if target.get('verification_status') in {'FAILED', 'NOT VERIFIED'}]
                if not targets:
                    continue
                if count >= MAX_GROUPS:
                    logger.warning('AI suggestion limit reached; remaining groups were not analyzed')
                    break
                count += 1
                data = {'ecosystem': bundle.ecosystem, 'group': bundle.groupName,
                        'targets': [{key: target.get(key) for key in (
                            'package', 'manifest_path', 'current_version', 'minimum_fixed_version',
                            'verification_status', 'verification_notes')}
                            for target in targets[:MAX_TARGETS]]}
                for target in data['targets']:
                    target['verification_notes'] = (target.get('verification_notes') or '')[:1000]
                payload = json.dumps(data)
                messages = [{'role': 'system',
                             'content': self.prompts.system_prompt(VERIFICATION_TASK, bundle.ecosystem)},
                            {'role': 'user', 'content': payload}]
                try:
                    response = await self.client.run(payload, messages, format=Suggestion.model_json_schema(), think=False)
                    bundle.ai_suggestion = Suggestion.model_validate_json(response['message']['content']).suggestion
                except (Exception, asyncio.TimeoutError) as exc:
                    logger.warning('AI suggestion unavailable for %s/%s: %s', bundle.ecosystem, bundle.groupName, exc)
        try:
            await asyncio.wait_for(process(), timeout=TOTAL_SECONDS)
        except asyncio.TimeoutError:
            logger.warning('AI suggestion time budget exhausted')
        return plan
