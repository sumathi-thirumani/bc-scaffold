"""Shared candidate set isolation and ranked version fallback."""

import re
from dataclasses import replace

from ..schemas.candidate_verification_result import VerificationOutcome, VerificationReason
from ..schemas.verification_conflict import summarize


def verify_with_retries(self, bundles, environment, verification_command, phase, accepted):
    results = self._verify_phase_base(bundles, environment, verification_command, phase, accepted)
    failures = [result for result in results if result.verification_result == VerificationOutcome.FAILED]
    if not failures:
        for result in results:
            if result.verification_result == VerificationOutcome.VERIFIED:
                result.version_attempts.append({"version": result.verified_version, "status": "verified"})
        return results

    packages = {package.number: (bundle, package) for bundle in bundles for package in bundle.ranked_packages}
    results_by_candidate = {}
    for result in failures:
        results_by_candidate.setdefault((self.normalize_candidate_name(result.package), result.versions[0]), []).append(result)
    # Retry existing bundles of a failed phase before individual packages.
    # Keep duplicate recommendations together so one package is not installed twice.
    unique = {}
    for result in failures:
        if result.verification_notes and result.verification_notes.startswith("timeout:"):
            continue
        bundle, package = packages[result.number]
        unique.setdefault((self.normalize_candidate_name(package.package), package.versions[0]), (bundle, package))

    identified_failures = set()

    def retry_remaining(items, diagnostic):
        if not items or self.verification_limit_reached():
            return
        # Only attribute a failure when the output names an exact selected package
        # and version; a transitive dependency alone does not identify its parent.
        named = set()
        for bundle, package in items:
            target = f"{package.package}@{package.versions[0]}"
            if re.search(r"(?im)^(?:npm\s+)?error\s+(?:notarget No matching version found for\s+)?" + re.escape(target) + r"(?=[:\s]|\.(?:\s|$)|$)", diagnostic or ""):
                named.add((self.normalize_candidate_name(package.package), package.versions[0]))
        identified_failures.update(named)
        remaining = [(bundle, package) for bundle, package in items
                     if (self.normalize_candidate_name(package.package), package.versions[0]) not in named]
        grouped = {}
        for bundle, package in remaining:
            grouped.setdefault(id(bundle), []).append((bundle, package))
        # Retrying the same failed set cannot isolate a conflict.
        parts = list(grouped.values()) if named or len(grouped) > 1 else []
        for part in parts:
            if self.verification_limit_reached():
                break
            subset = [replace(bundle, ranked_packages=[package]) for bundle, package in part]
            checked = self._verify_phase_base(
                subset, environment, verification_command, phase, accepted)
            for checked_result in checked:
                if checked_result.verification_result == VerificationOutcome.VERIFIED:
                    key = (self.normalize_candidate_name(checked_result.package), checked_result.verified_version)
                    for result in results_by_candidate.get(key, ()):
                        result.version_attempts.extend([
                            {"version": result.versions[0], "status": "failed_in_set", "message": result.verification_notes},
                            {"version": checked_result.verified_version, "status": "verified"},
                        ])
                        result.verification_result = VerificationOutcome.VERIFIED
                        result.verified_version = checked_result.verified_version
                        result.verification_reason = None
                        result.verification_notes = checked_result.verification_notes
            if any(item.verification_result == VerificationOutcome.FAILED for item in checked):
                if not any((item.verification_notes or "").startswith("timeout:") for item in checked):
                    if len(part) == 1:
                        package = part[0][1]
                        identified_failures.add((self.normalize_candidate_name(package.package), package.versions[0]))

    set_diagnostic = next((result.verification_notes for result in failures
                           if result.verification_notes and not result.conflicts), "")
    retry_remaining(list(unique.values()), set_diagnostic)
    retried = {}
    for result in failures:
        if result.verification_result == VerificationOutcome.VERIFIED:
            continue
        bundle, package = packages[result.number]
        if (result.verification_notes or "").startswith("timeout:"):
            result.version_attempts.append({"version": package.versions[0], "status": "timeout",
                                            "message": result.verification_notes})
            continue
        key = (self.normalize_candidate_name(package.package), package.current_version,
               tuple(package.versions), tuple(package.qualifying_versions))
        if key in retried:
            previous = retried[key]
            result.verification_result = previous.verification_result
            result.verified_version = previous.verified_version
            result.verification_reason = previous.verification_reason
            result.verification_notes = previous.verification_notes
            result.version_attempts = list(previous.version_attempts)
            result.conflicts = list(previous.conflicts)
            continue
        initial_status = "incompatible_node" if result.conflicts else "failed_in_set"
        result.version_attempts.append({"version": package.versions[0], "status": initial_status,
                                        "message": result.verification_notes})
        partial_note = None
        for version in package.versions:
            if self.verification_limit_reached():
                result.verification_notes = (f"{result.verification_notes or 'Candidate verification failed.'} "
                                             f"Candidate verification command limit ({self._command_limit}) reached; "
                                             "remaining versions were not attempted.")
                break
            if (version == package.versions[0] and
                    (initial_status == "incompatible_node" or
                     (self.normalize_candidate_name(package.package), version) in identified_failures)):
                continue
            try:
                candidate_phase = self.classify_candidate_update(package.current_version, version)
            except (TypeError, ValueError):
                continue
            if candidate_phase == "other":
                continue
            qualifying = version in package.qualifying_versions
            name = self.normalize_candidate_name(package.package)
            previous_accepted = accepted.get(name)
            state = self.snapshot_retry_state(environment)
            single = replace(package, versions=[version], qualifying_versions=[version])
            single_bundle = replace(bundle, ranked_packages=[single])
            retry = self._verify_phase_base([single_bundle], environment, verification_command,
                                          candidate_phase, accepted)[0]
            result.conflicts.extend(conflict for conflict in retry.conflicts if conflict not in result.conflicts)
            if not qualifying and retry.verification_result == VerificationOutcome.VERIFIED:
                self.restore_retry_state(state)
                if previous_accepted is None:
                    accepted.pop(name, None)
                else:
                    accepted[name] = previous_accepted
                result.version_attempts.append({"version": version, "status": "compatible_not_qualifying"})
                partial_note = (f"{version} resolved but does not qualify as a common fix; "
                                "the existing declaration was retained.")
                continue
            if retry.verification_result == VerificationOutcome.NOT_ATTEMPTED:
                continue
            timed_out = (retry.verification_notes or "").startswith("timeout:")
            result.version_attempts.append({"version": version, "status": "timeout" if timed_out else retry.verification_result.value,
                                            "message": retry.verification_notes})
            if timed_out:
                result.verification_reason = retry.verification_reason
                result.verification_notes = retry.verification_notes
                break
            if retry.verification_result == VerificationOutcome.VERIFIED:
                result.verification_result = retry.verification_result
                result.verified_version = retry.verified_version
                result.verification_reason = retry.verification_reason
                result.verification_notes = retry.verification_notes
                break
        if partial_note and result.verification_result == VerificationOutcome.FAILED:
            result.verification_result = VerificationOutcome.PARTIAL
            result.verification_reason = VerificationReason.INSUFFICIENT_FIX
            result.verification_notes = partial_note
        if (result.verification_result in (VerificationOutcome.FAILED, VerificationOutcome.PARTIAL)
                and self.normalize_candidate_name(package.package) not in accepted
                and package.current_version in package.versions):
            result.version_attempts.append({"version": package.current_version, "status": "existing_declaration_retained"})
            result.verification_notes = (
                f"{result.verification_notes or 'Candidate verification failed.'} "
                f"Retained the existing declaration for current version {package.current_version}; no fix was verified."
            )
        conflict_notes = " ".join(note for conflict in result.conflicts
                                  if (note := summarize(conflict)) not in (result.verification_notes or ""))
        if conflict_notes:
            result.verification_notes = f"{conflict_notes} {result.verification_notes or ''}".strip()
        retried[key] = result
    return results

