from src.engines.reviewers.dotnet_compatible_version_reviewer import DotNetCompatibleVersionReviewer
from src.engines.resolvers.relationship_version_resolvers.nuget_relationship_version_resolver import NuGetRelationshipVersionResolver
import json
import pytest


def test_outdated_report_selects_stable_same_major_and_rejects_conflicts():
    def package(name, current, latest):
        return {"id": name, "resolvedVersion": current, "latestVersion": latest}
    report = {"projects": [{"frameworks": [
        {"topLevelPackages": [package("Example", "1.0.0", "1.2.0"),
                              package("Major", "1.0.0", "2.0.0"),
                              package("Conflict", "1.0.0", "1.1.0")]},
        {"topLevelPackages": [package("Example", "1.0.0", "1.2.0"),
                              package("Conflict", "1.0.0", "1.2.0")]},
    ]}]}
    assert DotNetCompatibleVersionReviewer._outdated_candidates(report) == {
        "example:requested": "1.0.0", "example:candidate": "1.2.0",
    }


@pytest.mark.parametrize("sdk,prefix", [
    ("10.0.100", ["package", "list", "--project", "app.csproj"]),
    ("9.0.300", ["list", "app.csproj", "package"]),
])
def test_outdated_uses_existing_restore_and_sdk_syntax(monkeypatch, sdk, prefix):
    resolver = NuGetRelationshipVersionResolver({"app.csproj": "<Project />"}, dotnet_executable="dotnet")
    resolver.collect_outdated = True
    calls = []
    def run(root, args):
        calls.append(args)
        return sdk if args == ["--version"] else json.dumps({"projects": []})
    monkeypatch.setattr(resolver, "_run", run)
    monkeypatch.setattr(resolver, "_restore_assets", lambda root, project: {"targets": {}, "project": {"frameworks": {}}})
    resolver.prefetch(["example"])
    assert calls[1][:len(prefix)] == prefix
    assert "--highest-minor" in calls[1]
    assert ("--no-restore" in calls[1]) == sdk.startswith("10.")
    assert resolver.outdated_reports["app.csproj"] == {"projects": []}
