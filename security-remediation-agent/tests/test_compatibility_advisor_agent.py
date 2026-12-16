import asyncio
import json

import pytest

from src.agents.llm.compatibility_advisor_agent import CompatibilityAdvisorAgent
from src.config.security_remediation_config import ConfigError, parse_advice_statuses
from src.config.security_remediation_config import SecurityRemediationConfig


def test_llm_features_can_be_configured_independently():
    config = SecurityRemediationConfig.load(env={
        "GITHUB_TOKEN": "test", "GITHUB_REPOSITORY": "owner/repo",
        "SECURITY_REMEDIATION_LLM_ENABLED": "true",
        "SECURITY_REMEDIATION_LLM_GROUPING_ENABLED": "false",
        "SECURITY_REMEDIATION_LLM_VERIFICATION_ADVICE_ENABLED": "true",
    })
    assert config.llm_enabled
    assert not config.llm_grouping_enabled
    assert config.llm_verification_advice_enabled
from src.models.remediation_plan import RemediationPlan, RemeditionPackageBundle

ADVICE = {"root_cause": "legacy-pkg has no wheel",
          "strategy": "Constrain legacy-pkg to a wheel-published version",
          "changes": [{"file": "requirements.in", "snippet": "legacy-pkg==2.0"}],
          "recommendation": "Replace legacy-pkg with a maintained alternative",
          "risks": "", "confidence": "medium"}


class FakeClient:
    def __init__(self, contents):
        self.contents = list(contents)
        self.calls = 0

    async def chat(self, **kwargs):
        self.calls += 1
        return {"message": {"content": self.contents.pop(0)}}


class FakeManifests:
    async def get(self, owner, repo, path, ref=None):
        return "django==4.2.1\nlegacy-pkg==1.0"


def _plan():
    bundle = RemeditionPackageBundle(ecosystem="pip", groupName="default", severity="high")
    bundle.upgrade_targets = [
        {"package": "Django", "manifest_path": "requirements.txt", "verification_status": "FAILED",
         "verification_notes": "uv resolution failed: Building source distributions is disabled"},
        {"package": "ok", "manifest_path": "requirements.txt", "verification_status": "SUCCESS"},
    ]
    return RemediationPlan(remediation_plan_bundles=[bundle]), bundle


def _agent(contents):
    client = FakeClient(contents)
    return CompatibilityAdvisorAgent(client=client, manifest_tool=FakeManifests()), client


def test_advice_added_only_for_selected_statuses():
    plan, bundle = _plan()
    agent, client = _agent([json.dumps(ADVICE)])
    asyncio.run(agent.advise(plan, {"owner": "o", "name": "r"}))
    failed, success = bundle.upgrade_targets
    assert failed["compatibility_advice"]["changes"][0]["snippet"] == "legacy-pkg==2.0"
    assert "Suggested" not in failed["verification_notes"]
    assert "compatibility_advice" not in success
    assert client.calls == 1


def test_invalid_output_is_retried_then_skipped():
    plan, bundle = _plan()
    agent, client = _agent(["not json", "{}"])
    asyncio.run(agent.advise(plan, {"owner": "o", "name": "r"}))
    assert "compatibility_advice" not in bundle.upgrade_targets[0]
    assert client.calls == 2


def test_status_selection_is_configurable():
    plan, bundle = _plan()
    agent, _ = _agent([json.dumps(ADVICE)])
    asyncio.run(agent.advise(plan, {"owner": "o", "name": "r"}, statuses=frozenset({"SUCCESS"})))
    assert "compatibility_advice" not in bundle.upgrade_targets[0]
    assert "compatibility_advice" in bundle.upgrade_targets[1]


def test_parse_advice_statuses():
    assert parse_advice_statuses(None) == {"FAILED", "NOT VERIFIED"}
    assert parse_advice_statuses("failed") == {"FAILED"}
    with pytest.raises(ConfigError):
        parse_advice_statuses("bogus")
