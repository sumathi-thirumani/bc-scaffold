# Security Remediation Agent

A deterministic Python workflow that reads GitHub security findings, identifies dependency upgrade options, checks compatible candidates, and exports a remediation plan and Renovate rules. The classes named `Agent` coordinate tools and resolvers; the default pipeline does not require an LLM or an OpenAI API key.

## Architecture

```mermaid
flowchart TD
    CLI["main.py: owner + repository"] --> O["SecurityOrchestrator: coordinate stages"]
    O --> C["1. VulnerabilityCollectorAgent"]
    GH["dependabot_alerts_tool + codescanning_alerts_tool"] --> C
    C --> A["2. ArtifactCollectorAgent"]
    PR["pull_requests_tool + get_repository_context"] --> A
    A --> CACHE["ManifestTool: cached manifests and lockfiles"]
    A --> E{"Any findings?"}
    E -->|Yes| T["3. VulnerabilityTriageAgent"]
    CACHE -.->|Offline reads| REL["Relationship resolvers: npm, Yarn, pip, Poetry, NuGet"]
    REL -->|Installed versions, direct dependencies, parent paths| T
    A -->|Existing bot PRs| T
    REC["Recommendation resolvers: npm, Python, .NET"] -->|Direct or parent upgrade targets and fix evidence| T
    T --> R["4. VulnerabilityReviewerAgent"]
    R --> NR["npm reviewer: npm-check-updates"]
    R --> PY["Python reviewer: pip-check-updates, uv-upsync, Poetry dry run"]
    R --> NET[".NET reviewer: NuGet stable same-major candidates"]
    NR --> P["5. RemediationPlannerAgent"]
    PY --> P
    NET --> P
    RC["Repository Renovate grouping rules or ecosystem / upgrade-type fallback"] --> P
    P --> V["6. RemediationVerificationAgent: resolve candidates together per declaration manifest"]
    SNAP["Disposable metadata snapshots + npm / Yarn / uv / dotnet engines"] --> V
    V --> OUT["7. RemediationArtifactAgent"]
    E -->|No: empty plan| OUT
    OUT --> JSON["remediation-plan.json + JSON on stdout"]
    OUT --> REN["renovate.json5: verified-version rules"]
```

Repository file reads share a run-scoped `ManifestTool`. Artifact collection uses the configured reference or looks up the repository's default branch, then prefetches manifests and lockfiles. It does not pin a commit SHA; failure to retrieve the required repository context stops collection. Triage reads an offline view of the cache; a missing file does not trigger a GitHub fetch from triage. Planning, review, verification, and reporting may fetch additional repository metadata at the selected reference.

See [Agents and tools](AGENTS_AND_TOOLS.md) for each agent, tool, reviewer, and engine's responsibility.

## How it works

1. **Collect findings.** Fetch open Dependabot alerts and code-scanning alerts concurrently. Code-scanning collection retains the `LanguageSpecificPackageVulnerability` rule. Counts and collection errors are recorded in the summary. One failed source allows partial processing; failure of both sources stops the run.
2. **Collect repository evidence.** Fetch open bot PRs, parse version changes from their titles and bodies, and cache raw manifests and lockfiles. Dependency-review API extraction is available through the PR tool but disabled by default. Raw files are parsed later by the ecosystem resolvers.
3. **Triage each package.** Group Dependabot alerts by ecosystem, package name, and manifest path. Preserve advisory details and determine a fixed-version target. Use available dependency graphs to identify installed occurrences and the parents that introduce vulnerable transitive packages. Match existing PRs to upgrade targets. Missing relationship evidence leaves findings unresolved; collection can exclude alerts whose manifests are absent from the repository tree.
4. **Review candidates.** Select an npm, Python, or .NET reviewer before final grouping. Recommendations retain security-fix evidence and collect compatible upgrade candidates. Reviewers can also add optional non-vulnerable updates. Candidate collection and successful verification are separate steps.
5. **Build bundles.** Apply the repository's supported Renovate grouping rules when a usable configuration is present. Otherwise, group by ecosystem and upgrade type: major, minor, patch, or unknown. Each bundle carries the highest severity among its packages and retains the original triage evidence.
6. **Verify upgrades together.** Resolve qualifying candidates per declaration manifest, across bundles. Duplicate recommendations must share a version. Failed candidates can retry at a shared reviewed compatible version alongside accepted upgrades; a conflicting retry fails and keeps the accepted set. Accepted versions populate `triage.verified_versions[package]`. See [Verification scope](#verification-scope).
7. **Export results.** Write the complete plan, including unresolved findings, to `remediation-plan.json`. Fetch the source Renovate configuration and preserve its user-authored rules while replacing this generator's previous rules. Append exact-version rules only for verified recommendations. Return the plan to the CLI for JSON output.

Code-scanning findings contribute to the collection summary; package triage currently builds its package list from Dependabot alerts.

## Example: a transitive vulnerability

Suppose `web/package-lock.json` shows `app -> parent@1.0.0 -> vulnerable-lib@2.0.0`, and Dependabot reports a fix in `vulnerable-lib@2.0.1`.

The workflow records the dependency path and searches for parent upgrades whose dependency evidence addresses the vulnerable library. If `parent@1.1.0` qualifies, the reviewer can select it as a compatible candidate. Verification pins that parent upgrade alongside other candidates for `web/package.json` in a temporary snapshot. If npm resolution succeeds, the output can constrain Renovate to `parent@1.1.0` for that manifest. If verification fails, the finding and its evidence remain in the plan without a verified-version rule.

## Run locally

Requirements:

- Python 3.10+ and [uv](https://docs.astral.sh/uv/).
- A `GITHUB_TOKEN` with access to the repository's contents, pull requests, Dependabot alerts, and code-scanning alerts.
- Only the tools for the target formats:

| Ecosystem | Tools |
| --- | --- |
| npm / Yarn | npm and `npx`; Yarn for relationships; Corepack for Yarn 4 verification |
| Python | Review: `pcu` or `uvx` (requirements), `uvx` (uv), `poetry-plugin-up` (Poetry). Verification: `uv`, plus Poetry for Poetry projects |
| .NET | .NET SDK |

See [reviewer commands](AGENTS_AND_TOOLS.md#reviewers). Candidate collection and resolution may need registry access.

From the repository root, using PowerShell:

```powershell
cd security-remediation-agent
uv sync --extra dev --no-install-project

$env:GITHUB_TOKEN = "<token>"
$env:LOG_LEVEL = "INFO"
uv run --no-sync python main.py --owner example-org --repo example-repo
```

The CLI also accepts a GitHub repository URL for `--repo`. Logs go to stderr; the returned plan is printed as JSON on stdout. Set `LOG_LEVEL=DEBUG` for detailed diagnostics.

### CLI options

| Option | Environment variable | Default / purpose |
| --- | --- | --- |
| `--owner`, `--repo` | `GITHUB_REPOSITORY=owner/repo` | Required repository. |
| `--ref` | `SECURITY_REMEDIATION_REF` | Default branch. |
| `--ecosystems` | `SECURITY_REMEDIATION_ECOSYSTEMS` | All; comma-separated names or groups (`python`, `npm`, `dotnet`). |
| `--verification-enabled true\|false` | `SECURITY_REMEDIATION_VERIFICATION_ENABLED` | `true`; resolution verification. |
| `--llm-enabled true\|false` | `SECURITY_REMEDIATION_LLM_ENABLED` | `false`; local Ollama grouping when no Renovate config exists. |
| `llm_verification_suggestions_enabled` (config / workflow input) | `SECURITY_REMEDIATION_LLM_VERIFICATION_SUGGESTIONS_ENABLED` | `true`; advice for failed upgrades (needs LLM enabled; never aborts the run). |
| `--artifact-output true\|false` | `SECURITY_REMEDIATION_ARTIFACT_OUTPUT` | `true`; write plan and Renovate files. |

CLI values override environment settings. Artifacts are written to the **current working directory**, so run from a directory where replacing `renovate.json5` and `remediation-plan.json` is intended. Stdout JSON is returned even when file output is disabled.

## Outputs

- `remediation-plan.json` and stdout: the full plan, including findings, advisories, occurrences, PR matches, recommendations, and verification results.
- `renovate.json5`: the repository's Renovate config plus exact-version rules for verified recommendations.

The CLI only writes local files. Publishing configuration, creating tracking issues, and running Renovate are downstream; see the [workflow](../.github/workflows/security-vulnerability-remediation.yml) and [issue script](../.github/scripts/security-remediation/create-issues.js).

## Verification scope

| Project format | Resolution check |
| --- | --- |
| npm manifests with available lockfile | Lockfile-only `npm install --legacy-peer-deps` in a disposable snapshot; peer compatibility is not checked and this is recorded in the notes |
| Standalone Yarn Classic projects | Script-free install using the exact declared Yarn 1.x version (1.22.22 by default), followed by installed-version checks |
| Supported standalone Yarn 4 projects | Corepack lockfile-only resolution using the exact declared Yarn version, followed by lockfile version checks |
| Python requirements and supported PEP 621 projects | Joint `uv pip compile` resolution with `--only-binary :all:` and exact-version output checks |
| NuGet projects with inline package versions or overrides | `dotnet restore` with NU1605/NU1608 treated as errors, followed by resolved-version checks |
| Legacy `[tool.poetry.dependencies]` projects with `poetry.lock` | `poetry update <packages> --dry-run` in a disposable snapshot with directly declared candidates pinned; a zero exit is the success signal |
| Native uv workspaces with `uv.lock`, Yarn 2/3 and Yarn workspaces, pnpm-native projects, and NuGet central versions without inline overrides | Verification unsupported unless a dedicated engine applies (uv workspaces use `uv lock --dry-run`); candidate collection is independent |

Verification stages one declaration manifest and its available lockfile; workspace siblings, local dependencies, shared build files, and private registry configuration are not staged. It can use the network and download metadata or binary distributions. Checks reflect the runner's platform and runtime. Verification does not execute application builds or tests or independently rescan advisories. Missing tools, unsupported formats, conflicting candidates, or failed resolution leave recommendations unverified.

See [verification details](src/engines/remediation_verification/README.md) for the engine behavior.

## Source map

| Location | Responsibility |
| --- | --- |
| `main.py` | CLI arguments, logging, shared tool setup, JSON output |
| `src/orchestrator/security_orchestrator.py` | Stage ordering, plan validation, stage-specific errors |
| `src/agents/` | Collection, triage, planning, review, verification, and artifact coordination |
| `src/tools/` | GitHub alert and PR tools, raw repository file cache, API pagination |
| `src/engines/resolvers/` | Dependency relationships, PR version extraction, upgrade recommendations |
| `src/engines/reviewers/` | Ecosystem-specific compatible candidate collection |
| `src/engines/remediation_verification/` | Disposable snapshots and joint dependency resolution |
| `src/models/` | Findings, triage evidence, recommendations, bundles, and summary models |
| `tests/` | Unit tests and mocked pipeline integration tests |

## Tests

From `security-remediation-agent/`:

```powershell
uv run --no-sync python -m pytest -q -p no:cacheprovider
```

From the repository root, run the JavaScript issue-generation tests:

```powershell
node --test .github/scripts/security-remediation/tests/*.test.js
```

The tests cover API pagination, collection failures, cache behavior, dependency paths, version evidence, grouping, verification, artifact generation, and orchestrator wiring. Mocked resolution checks do not replace builds and tests of the target application.
