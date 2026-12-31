"""Read workflow-detected runtime versions; shared by review and verification."""

import re


def discovered_runtime_version(repo, ecosystem):
    versions = set()
    for item in repo.get("runner_context") or ():
        kind = item.get("ecosystem", "") if isinstance(item, dict) else getattr(item, "ecosystem", "")
        version = item.get("version_detected", "") if isinstance(item, dict) else getattr(item, "version_detected", "")
        if kind.lower() == ecosystem and version:
            versions.add(version)
    if len(versions) > 1:
        raise ValueError(f"Multiple discovered {ecosystem} runtime versions")
    version = next(iter(versions), None)
    if version and not re.fullmatch(r"\d+(?:\.\d+){1,2}", version):
        raise ValueError(f"Invalid discovered {ecosystem} runtime version: {version}")
    return version
