import asyncio
from types import SimpleNamespace

from src.agents.vulnerability_reviewer_agent import VulnerabilityReviewerAgent
from src.engines.reviewers.pip_compatible_version_reviewer import PythonCompatibleVersionReviewer


def test_pinned_requirements_accept_hash_lines_and_skip_conflicts():
    text = (
        "django==4.2.1 \\\n    --hash=sha256:abc\n"
        "requests==2.31.0 --hash=sha256:def\n"
        "numpy==1.0 ; python_version < '3.9'\n"
        "numpy==2.0 ; python_version >= '3.9'\n"
    )

    pinned = PythonCompatibleVersionReviewer._pinned_requirements(text, None)

    assert pinned == {"django": "4.2.1", "requests": "2.31.0"}


def test_one_failing_reviewer_does_not_skip_the_others():
    calls = []

    class Failing:
        async def review(self, plan, repo, *, ref=None):
            raise ValueError("boom")

    class Working:
        async def review(self, plan, repo, *, ref=None):
            calls.append("ok")
            return plan

    factory = SimpleNamespace(for_plan=lambda plan: [Failing(), Working()])
    agent = VulnerabilityReviewerAgent(manifest_tool=object(), reviewer_factory=factory)

    plan = object()
    assert asyncio.run(agent.review(plan, {})) is plan
    assert calls == ["ok"]
