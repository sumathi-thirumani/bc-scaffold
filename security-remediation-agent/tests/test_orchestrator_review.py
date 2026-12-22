import asyncio
from types import SimpleNamespace as NS

from src.models.remediation_plan import RemediationPlan
from src.orchestrator.security_orchestrator import SecurityOrchestrator


def test_advice_failure_is_not_fatal_but_target_failure_is_wrapped():
    from src.orchestrator.security_orchestrator import OrchestrationError
    import pytest

    class Suggester:
        async def advise(self, plan):
            raise RuntimeError("llm down")

    class Planner:
        def populate_upgrade_targets(self, plan):
            raise ValueError("bad plan")

    orchestrator = object.__new__(SecurityOrchestrator)
    orchestrator.verification_suggester = Suggester()
    orchestrator.remediation_planner = Planner()
    asyncio.run(orchestrator._advise(NS(), {}))
    with pytest.raises(OrchestrationError) as caught:
        orchestrator._populate_upgrade_targets(NS(), {})
    assert caught.value.step == "upgrade-targets"


def test_log_note_is_first_line_and_capped():
    brief = SecurityOrchestrator._brief
    assert brief("boom\nTraceback...\nmore") == "boom..."
    assert brief("x" * 400) == "x" * 300 + "..."
    assert brief("short") == "short"


def test_review_triage_tolerates_missing_ecosystem():
    seen = {}

    class Reviewer:
        async def review(self, plan, repo, ref=None):
            seen["ecosystems"] = [b.ecosystem for b in plan.remediation_plan_bundles]
            return plan

    orchestrator = object.__new__(SecurityOrchestrator)
    orchestrator.reviewer = Reviewer()
    items = [NS(ecosystem=None), NS(ecosystem="NPM")]
    result = asyncio.run(orchestrator._review_triage(items, NS(), {}, None))
    assert seen["ecosystems"] == ["unknown", "npm"]
    assert result == items
