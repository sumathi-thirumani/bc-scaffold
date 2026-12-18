import asyncio
import json

import pytest

from src.agents.llm.grouping_recommendation_agent import GroupingRecommendationAgent, GroupingValidationError


class _FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requested = []

    async def chat(self, **kwargs):
        self.requested.append(json.loads(kwargs["messages"][-1]["content"])["packages"])
        return {"message": {"content": json.dumps({"groups": self.responses.pop(0)})}}


def _recommend(responses, names):
    client = _FakeClient(responses)
    agent = GroupingRecommendationAgent(model="test", client=client)
    result = asyncio.run(agent._recommend_ecosystem("pip", names))
    return result, client


def test_omitted_targets_are_retried_without_regrouping_accepted_ones():
    result, client = _recommend(
        [[{"name": "web", "packages": ["a", "b"]}], [{"name": "misc", "packages": ["c", "d"]}]],
        ["a", "b", "c", "d"])
    assert [(g.name, g.packages) for g in result.groups] == [("web", ["a", "b"]), ("misc", ["c", "d"])]
    assert client.requested == [["a", "b", "c", "d"], ["c", "d"]]


def test_targets_still_omitted_after_all_attempts_are_left_for_default_grouping():
    result, client = _recommend([[{"name": "web", "packages": ["a"]}], [], []], ["a", "b", "c"])
    assert [(g.name, g.packages) for g in result.groups] == [("web", ["a"])]
    assert client.requested == [["a", "b", "c"], ["b", "c"], ["b", "c"]]


def test_invalid_first_response_with_nothing_grouped_fails():
    with pytest.raises(GroupingValidationError):
        _recommend([[{"name": "x", "packages": ["zzz"]}]] * 3, ["a"])
