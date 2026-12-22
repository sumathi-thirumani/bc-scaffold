"""Regression tests for verification evidence and combined fallback resolution."""
from types import SimpleNamespace as NS

from src.engines.remediation_verification.verification_engine import (
    ManifestFile, ResolutionConflict, VerificationEngine,
)


class Resolver(VerificationEngine):
    def __init__(self, resolve):
        self.resolve = resolve
        self.calls = []

    def normalize_name(self, name):
        return name.casefold()

    def run_resolver(self, root, project, targets):
        pins = next(iter(targets.values()))
        self.calls.append(dict(pins))
        self.resolve(pins)


def recommendation(name, minimum='2.0.0', compatible='3.0.0'):
    return NS(package=name, minimum_patched_version=minimum, compat=compatible,
              qualifying_upgrade_versions=[NS(version=v, isVerified=False,
                  verification_status=None, verification_message=None)
                  for v in dict.fromkeys([minimum, compatible])])


def verify(engine, recs):
    return engine.verify(ManifestFile('package.json', '{}'), recs, [r.compat for r in recs])


def test_higher_compatible_version_cannot_bypass_resolver():
    def reject(pins):
        raise ResolutionConflict(pins, 'unresolvable')
    engine = Resolver(reject)
    rec = recommendation('a')
    assert verify(engine, [rec]) == [[]]
    assert engine.calls == [{'a': '2.0.0'}, {'a': '3.0.0'}]
    assert all(not c.isVerified and c.verification_status == 'FAILED'
               for c in rec.qualifying_upgrade_versions)


def test_fallback_is_verified_with_previously_accepted_pins():
    def resolve(pins):
        if pins.get('b') == '2.0.0':
            raise ResolutionConflict({'b'}, 'minimum rejected')
    engine = Resolver(resolve)
    recs = [recommendation('a'), recommendation('b')]
    assert verify(engine, recs) == [['2.0.0'], ['3.0.0']]
    assert engine.calls == [
        {'a': '2.0.0', 'b': '2.0.0'}, {'a': '2.0.0'}, {'a': '2.0.0', 'b': '3.0.0'}]
    assert recs[0].qualifying_upgrade_versions[0].isVerified
    assert recs[1].qualifying_upgrade_versions[1].isVerified


def test_fallback_conflicting_with_accepted_upgrade_is_rejected():
    def resolve(pins):
        if 'a' in pins and 'b' in pins:
            raise ResolutionConflict({'b'}, 'conflicts with a')
    engine = Resolver(resolve)
    recs = [recommendation('a'), recommendation('b')]
    assert verify(engine, recs) == [['2.0.0'], []]
    assert {'a': '2.0.0', 'b': '3.0.0'} in engine.calls
    assert all(not c.isVerified for c in recs[1].qualifying_upgrade_versions)


def test_accepted_upgrade_survives_conflicting_fallback():
    def resolve(pins):
        if pins.get('b') == '2.0.0':
            raise ResolutionConflict({'b'}, 'minimum rejected')
        if 'a' in pins and pins.get('b') == '3.0.0':
            raise ResolutionConflict({'a'}, 'a conflicts with fallback')
    engine = Resolver(resolve)
    recs = [recommendation('a'), recommendation('b')]
    assert verify(engine, recs) == [['2.0.0'], []]
    assert recs[0].qualifying_upgrade_versions[0].verification_status == 'SUCCESS'
    assert recs[0].qualifying_upgrade_versions[0].isVerified
    assert all(c.verification_status == 'FAILED' and not c.isVerified
               for c in recs[1].qualifying_upgrade_versions)


def test_timeout_in_fallback_keeps_accepted_upgrades():
    from src.engines.remediation_verification.verification_engine import VerificationTimeout

    def resolve(pins):
        if pins.get('b') == '2.0.0':
            raise ResolutionConflict({'b'}, 'minimum rejected')
        if pins.get('b') == '3.0.0':
            raise VerificationTimeout('Verification timed out')
    recs = [recommendation('a'), recommendation('b')]
    assert verify(Resolver(resolve), recs) == [['2.0.0'], []]
    assert recs[0].qualifying_upgrade_versions[0].isVerified
    assert 'timed out' in recs[1].qualifying_upgrade_versions[1].verification_message


def test_successful_minimum_set_requires_no_fallback_run():
    engine = Resolver(lambda pins: None)
    recs = [recommendation('a'), recommendation('b')]
    assert verify(engine, recs) == [['2.0.0'], ['2.0.0']]
    assert len(engine.calls) == 1


def test_engine_returns_verified_version_from_final_fallback_set():
    def resolve(pins):
        if pins.get('b') == '2.0.0':
            raise ResolutionConflict({'b'}, 'minimum rejected')
        if 'a' in pins and pins.get('b') == '3.0.0':
            raise ResolutionConflict({'a'}, 'conflicts with fallback')
    recs = [recommendation('a'), recommendation('b')]
    assert verify(Resolver(resolve), recs) == [['2.0.0'], []]


def test_factory_failure_returns_no_verified_versions():
    from src.engines.remediation_verification.verification_engine_factory import VerificationEngineFactory
    rec = recommendation('a')
    result = VerificationEngineFactory().verify('unsupported', ManifestFile('package.json', '{}'), [rec])
    assert result == [[]]
    assert rec.qualifying_upgrade_versions[0].verification_status == 'FAILED'



def test_duplicate_recommendations_use_only_common_candidate():
    first = recommendation('shared', minimum='2.0.0', compatible='3.0.0')
    second = recommendation('SHARED', minimum='3.0.0', compatible='3.0.0')
    engine = Resolver(lambda pins: None)
    assert verify(engine, [first, second]) == [['3.0.0'], ['3.0.0']]
    assert engine.calls == [{'shared': '3.0.0'}]
    assert not first.qualifying_upgrade_versions[0].isVerified
    assert first.qualifying_upgrade_versions[1].isVerified


def test_disjoint_duplicate_candidates_do_not_reach_resolver():
    first = recommendation('shared', minimum='2.0.0', compatible='2.0.0')
    second = recommendation('shared', minimum='3.0.0', compatible='3.0.0')
    engine = Resolver(lambda pins: None)
    assert verify(engine, [first, second]) == [[], []]
    assert not engine.calls
    assert all(r.qualifying_upgrade_versions[0].verification_status == 'FAILED' for r in (first, second))


def test_compares_suggestion_and_latest_with_baseline_without_claiming_nonfix_is_patched():
    engine = Resolver(lambda pins: None)
    rec = recommendation('a', minimum='2.0.0', compatible='3.0.0')
    manifest = ManifestFile('package.json', '{}', comparison_candidates={'a': ['1.5.0', '3.0.0']})
    assert engine.verify(manifest, [rec], ['1.5.0']) == [['2.0.0']]
    assert engine.calls == [{'a': '2.0.0'}, {'a': '1.5.0'}, {'a': '3.0.0'}]
    assert manifest.comparison_results['a'] == [
        {'version': '1.5.0', 'status': 'SUCCESS', 'qualifying': False, 'message': ''},
        {'version': '3.0.0', 'status': 'SUCCESS', 'qualifying': True, 'message': ''},
    ]
