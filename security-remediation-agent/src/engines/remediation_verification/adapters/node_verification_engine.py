"""Shared Node candidate verification flow for package manager engines."""

import json
import logging
import time
from functools import lru_cache
from subprocess import TimeoutExpired

from .candidate_selection import parse_candidate_version
from ..schemas.candidate_verification_result import (
    CandidateVerificationResult, VerificationOutcome, VerificationReason,
)
from ..schemas.verification_conflict import summarize
from ..runner.baseline_verifier import BaselineVerifier
from ..runner.diagnostics import classify_failure, redact_diagnostic
from .phase_verification_engine import PhaseVerificationEngine

logger = logging.getLogger(__name__)


@lru_cache(maxsize=4096)
def _classify_update(current_version, candidate_version):
    """Classify a version pair once across recommendations and phases."""
    candidate = parse_candidate_version(candidate_version, "npm")
    if not current_version:
        return "major"
    current = parse_candidate_version(current_version, "npm")
    if candidate <= current:
        return "other"
    if candidate.major != current.major:
        return "major"
    return "patch" if candidate.minor == current.minor else "minor"


class NodeVerificationEngine(PhaseVerificationEngine):
    """Shared phase selection, candidate pinning and rollback."""

    @staticmethod
    def normalize_candidate_name(name):
        return name.casefold()

    @staticmethod
    def classify_candidate_update(current, candidate):
        return _classify_update(current, candidate)

    def snapshot_retry_state(self, environment):
        manifest = environment.workspace / getattr(self, "manifest_relative_path", "package.json")
        locks = [environment.workspace / name for name in self.lockfile_names]
        return manifest, manifest.read_bytes(), {path: path.read_bytes() if path.exists() else None for path in locks}

    @staticmethod
    def restore_retry_state(state):
        manifest, original_manifest, locks = state
        manifest.write_bytes(original_manifest)
        for path, content in locks.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)

    def check_candidate_versions(self, environment, selected):
        """Allow ecosystem engines to check the resolver's exact output."""
        return None

    def diagnose_failure(self, environment, selected):
        """Collect ecosystem-specific diagnostics before restoring the workspace."""

    def verify_baseline(self, environment, prepared):
        """Verify the unmodified manifest using the engine command."""
        command = prepared["command"]
        return {"baseline": BaselineVerifier(environment).verify(command), "command": command}

    def inspect_candidate(self, environment, package, version):
        """Allow derived engines to collect additional candidate evidence."""
        return {}, None

    def record_candidate_evidence(self, result, version, evidence):
        """Allow derived engines to attach their candidate evidence."""

    def candidate_success_note(self, outcome):
        return self.success_note

    def after_failed_resolution(self, environment):
        """Allow engines to clean up files changed by a failed resolution."""

    def _verify_phase_base(self, bundles, environment, verification_command, phase, accepted):
        """Resolve the first-ranked candidates in one phase as a set."""
        results, selected = [], {}
        manifest = environment.workspace / getattr(self, "manifest_relative_path", "package.json")
        original_manifest = manifest.read_bytes()
        data = json.loads(original_manifest)
        declarations_by_name = {}
        for field in self.dependency_fields:
            for declared in data.get(field, {}):
                declarations_by_name.setdefault(declared.casefold(), []).append((field, declared))
        lockfiles = [environment.workspace / name for name in self.lockfile_names]
        original_locks = {path: path.read_bytes() if path.exists() else None for path in lockfiles}
        for bundle in bundles:
            for package in bundle.ranked_packages:
                result = CandidateVerificationResult(
                    number=package.number, package=package.package, versions=package.versions,
                    qualifying_versions=package.qualifying_versions, current_version=package.current_version,
                    verification_result=VerificationOutcome.NOT_ATTEMPTED,
                )
                results.append(result)
                if not package.versions:
                    result.verification_notes = "No ranked version is available."
                    continue
                version = package.versions[0]
                try:
                    update_type = _classify_update(package.current_version, version)
                except (TypeError, ValueError):
                    result.verification_reason = VerificationReason.UNSUPPORTED
                    result.verification_notes = "Cannot compare the current and candidate versions."
                    continue
                if update_type != phase:
                    result.verification_notes = f"The first ranked version is not a {phase} update."
                    continue
                if version not in package.qualifying_versions:
                    result.verification_reason = VerificationReason.INSUFFICIENT_FIX
                    result.verification_notes = "The first ranked version is not a common qualifying fix."
                    continue
                name = package.package.casefold()
                if name in accepted and accepted[name][0] != version:
                    result.verification_reason = VerificationReason.UNSUPPORTED
                    result.verification_notes = "Candidate conflicts with a previously verified version."
                    continue
                if name in selected and selected[name][0] != version:
                    result.verification_reason = VerificationReason.UNSUPPORTED
                    result.verification_notes = "Conflicting first-ranked versions for the same package."
                    continue
                declarations = declarations_by_name.get(name, ())
                if not declarations:
                    result.verification_reason = VerificationReason.UNSUPPORTED
                    result.verification_notes = f"Package is not declared in package.json: {package.package}"
                    continue
                if name not in selected:
                    metadata, incompatibility = self.inspect_candidate(environment, package.package, version)
                    self.record_candidate_evidence(result, version, metadata)
                    if incompatibility:
                        result.verification_result = VerificationOutcome.FAILED
                        result.verification_reason = VerificationReason.DEPENDENCY_CONFLICT
                        result.conflicts.append(incompatibility)
                        result.verification_notes = summarize(incompatibility)
                        logger.info("Skipping candidate: %s", result.verification_notes)
                        continue
                    selected[name] = (version, [], metadata)
                    for field, declared in declarations:
                        data[field][declared] = version
                else:
                    self.record_candidate_evidence(result, version, selected[name][2])
                selected[name][1].append(result)

        if not selected:
            logger.info("No qualifying first-ranked %s versions selected for %s verification", phase, self.manager_name)
            return results
        started = time.monotonic()
        try:
            logger.info("Verifying %s %s set: %s", self.manager_name, phase,
                        [(name, data[0]) for name, data in selected.items()])
            manifest.write_text(json.dumps(data), encoding="utf-8")
            logger.info("%s %s verification command: %s", self.manager_name, phase, verification_command)
            try:
                outcome = environment.execute(verification_command)
            finally:
                self.record_verification_attempt()
            success = outcome.returncode == 0
            message = redact_diagnostic((outcome.stderr or outcome.stdout or f"{self.manager_name} resolution failed").strip())
            if not success:
                logger.error("%s %s verification command failed: returncode=%s\nstdout:\n%s\nstderr:\n%s",
                             self.manager_name, phase, outcome.returncode,
                             redact_diagnostic(outcome.stdout or "(empty)"),
                             redact_diagnostic(outcome.stderr or "(empty)"))
            if success:
                error = self.check_candidate_versions(environment, {**accepted, **selected})
                if error:
                    success, message = False, redact_diagnostic(error)
                    logger.error("%s %s candidate version check failed: %s", self.manager_name, phase, message)
        except (OSError, TimeoutExpired) as error:
            success, message = False, redact_diagnostic(f"{'timeout' if isinstance(error, TimeoutExpired) else 'execution error'}: {error}")
            logger.error("%s %s verification command could not complete: %s", self.manager_name, phase, message)
        logger.info("%s %s verification duration: seconds=%.2f", self.manager_name, phase, time.monotonic() - started)
        logger.info("%s %s set verification status: %s", self.manager_name, phase, "passed" if success else "failed")
        if not success:
            self.diagnose_failure(environment, selected)
            manifest.write_bytes(original_manifest)
            for path, content in original_locks.items():
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_bytes(content)
            self.after_failed_resolution(environment)
        success_note = self.candidate_success_note(outcome) if success else None
        for version, package_results, _ in selected.values():
            for result in package_results:
                result.verification_result = (VerificationOutcome.VERIFIED if success else
                    VerificationOutcome.NOT_VERIFIED if message.startswith("timeout:") else VerificationOutcome.FAILED)
                result.verified_version = version if success else None
                result.verification_reason = None if success else classify_failure(message)
                if success:
                    accepted[result.package.casefold()] = selected[result.package.casefold()]
                    result.verification_notes = success_note
                else:
                    result.verification_notes = message
        return results
