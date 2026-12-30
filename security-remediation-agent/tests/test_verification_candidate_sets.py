"""Regression tests for the adapter's cumulative candidate verification."""

from subprocess import TimeoutExpired
from types import SimpleNamespace
import time

from src.engines.remediation_verification.adapters.resolver_verification_engine import DotNetCandidateVerificationEngine
from src.engines.remediation_verification.schemas.candidate_verification_result import VerificationOutcome
from src.engines.remediation_verification.schemas.ranked_package import RankedPackage, VerificationBundle
from src.engines.remediation_verification.verification_engine import ResolutionConflict


def verify(resolve, candidates):
    engine = DotNetCandidateVerificationEngine("nuget")
    engine.success_note = "resolved"
    calls = []

    def run(environment, pins, *, candidate=False):
        calls.append(dict(pins))
        resolve(pins)

    engine._resolve = run
    bundles = [VerificationBundle(name, "high", 3, [
        RankedPackage(number, name, versions, versions, "1.0.0")
    ]) for number, (name, versions) in enumerate(candidates, 1)]
    return engine.verify(bundles, object(), []), calls


def test_fallback_is_checked_with_previously_accepted_candidate():
    def resolve(pins):
        if pins.get("b") == "2.0.0":
            raise ResolutionConflict({"b"}, "minimum rejected")

    results, calls = verify(resolve, [("a", ["2.0.0"]), ("b", ["2.0.0", "3.0.0"])])
    assert [result.verified_version for result in results] == ["2.0.0", "3.0.0"]
    assert {"a": "2.0.0", "b": "3.0.0"} in calls


def test_conflicting_fallback_cannot_be_marked_verified():
    def resolve(pins):
        if "a" in pins and "b" in pins:
            raise ResolutionConflict({"b"}, "conflicts with a")

    results, calls = verify(resolve, [("a", ["2.0.0"]), ("b", ["2.0.0", "3.0.0"])])
    assert results[0].verified_version == "2.0.0"
    assert results[1].verification_result != VerificationOutcome.VERIFIED
    assert {"a": "2.0.0", "b": "3.0.0"} in calls


def test_timeout_does_not_verify_candidate_or_discard_accepted_pin():
    def resolve(pins):
        if "a" in pins and "b" in pins:
            raise TimeoutExpired(["restore"], 1)

    results, _ = verify(resolve, [("a", ["2.0.0"]), ("b", ["2.0.0"])])
    assert not all(result.verification_result == VerificationOutcome.VERIFIED for result in results)


def test_expired_deadline_stops_retries_and_preserves_earlier_phase():
    environment = SimpleNamespace(deadline=None)
    engine = DotNetCandidateVerificationEngine("nuget")
    engine.success_note = "resolved"
    calls = []

    def resolve(env, pins, *, candidate=False):
        calls.append(dict(pins))
        if "b" in pins:
            environment.deadline = time.monotonic() - 1
            raise TimeoutExpired(["restore"], 1)

    engine._resolve = resolve
    bundles = [
        VerificationBundle("a", "high", 3, [
            RankedPackage(1, "a", ["1.0.1"], ["1.0.1"], "1.0.0")]),
        VerificationBundle("b", "high", 3, [
            RankedPackage(2, "b", ["1.1.0", "1.2.0"], ["1.1.0", "1.2.0"], "1.0.0")]),
    ]
    results = engine.verify(bundles, environment, [])
    assert calls == [{"a": "1.0.1"}, {"a": "1.0.1", "b": "1.1.0"}]
    assert results[0].verified_version == "1.0.1"
    assert results[1].verification_result == VerificationOutcome.NOT_VERIFIED


def test_successful_joint_set_requires_one_attempt():
    results, calls = verify(lambda pins: None, [("a", ["2.0.0"]), ("b", ["2.0.0"])])
    assert [result.verified_version for result in results] == ["2.0.0", "2.0.0"]
    assert calls == [{"a": "2.0.0", "b": "2.0.0"}]
