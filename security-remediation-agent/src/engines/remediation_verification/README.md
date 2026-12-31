# Remediation verification

Verification runs after review and grouping. The executor stages selected manifest and lockfile content in temporary workspaces, provisions tools with mise, checks the baseline, and then verifies candidate groups. The current runner is a host subprocess, not a filesystem sandbox: changing its working directory and home does not prevent a command from accessing the checkout or other host files by absolute path. Set `SECURITY_REMEDIATION_SANDBOX_COMMAND` (for example a `bwrap` or container-runner prefix; `{workspace}` expands to the workspace path) to run every mise command through a confining wrapper.

[Architecture](../../../README.md#architecture) · [Agents and tools](../../../AGENTS_AND_TOOLS.md)

## Candidate selection

- Duplicate recommendations share one package pin drawn from their common qualifying versions. Bundles and packages are ordered by severity; qualifying ranked candidates are tried ahead of non-qualifying alternatives.
- Candidates are processed in patch, minor, and major phases. Failed groups may be split and retried with other ranked versions alongside accepted upgrades; a non-qualifying version cannot be accepted as a security fix.
- A timed-out candidate attempt is recorded as `not_verified`; upgrades accepted earlier remain verified.
- Other ranked versions may be checked after a failed attempt. A version outside the common qualifying security-fix candidates is reported in notes and is not accepted as a verified fix.
- Successful versions populate `triage.verified_versions` and produce Renovate rules. Failed or unsupported recommendations remain unresolved, with diagnostics in the plan.

## Verification status

Each candidate records `isVerified`, `verification_status`, and an optional diagnostic in `verification_message`.

| Status | Meaning |
| --- | --- |
| `SUCCESS` | The candidate resolved with the accepted upgrade set; `isVerified` is `true`. |
| `FAILED` | Resolution failed; `isVerified` is `false`. Check the diagnostic for the reason. |
| `NOT VERIFIED` | Verification timed out or an attempt did not establish compatibility. |
| Unset | The candidate was not attempted; `isVerified` remains `false`. |

`triage.verified_versions[package]` holds the accepted version, or `None` when unresolved. A failed initial candidate can remain `FAILED` even when a fallback succeeds.

Unsupported inputs, baseline failures, and provisioning errors leave affected candidates unattempted with diagnostics. A command failure does not automatically establish a dependency conflict.

## Runtime and baseline

The workflow supplies detected runtime versions in the runner context. Adapters select the required mise tools: Node for npm and Yarn, Python and the Poetry version recorded in `poetry.lock` for Poetry, uv for other Python resolution, and .NET for NuGet. Yarn and pnpm can also use Corepack. mise and access to the relevant tool downloads and registries are required. Installed mise tools and their cache are shared across verification workspaces for one verification run and removed afterwards. Each workspace retains its own home and configuration.

The baseline checks the original staged inputs before any candidate group. A baseline failure stops candidate verification for that manifest and is recorded in the verification notes; it is not automatically repaired. Runtime provisioning and baseline failures are distinct from candidate dependency conflicts.

## Engines

### npm

Resolve the original manifest first, then pin upgrades using strict peer and engine checks:

```text
npm install --dry-run --package-lock-only --ignore-scripts --no-audit --no-fund --legacy-peer-deps=false --strict-peer-deps --engine-strict
```

A successful npm run reports resolution under that policy. The lockfile graph is not inspected, and builds and tests remain separate. npm versions older than 7 cause the runner to provision npm 7 in the temporary workspace for strict peer checks.

### Yarn Classic

Classic projects use the selected Yarn 1.x runtime from the workflow context, or the exact declared `packageManager` when no Yarn version is supplied. Supported workspaces stage the root manifest, lockfile, and member manifests; local path dependencies and repository package-manager configuration remain unsupported. npm-labelled findings are routed by the manifest's package manager or Yarn lockfile.

```text
yarn install --ignore-scripts --non-interactive --json
```

Candidates are pinned together in the temporary manifest. The engine checks exact versions in installed `node_modules` manifests. Installation downloads and links packages in the temporary workspace; project and dependency scripts are disabled. Peer warnings do not fail verification. New peer warnings compared with the baseline are included in the candidate notes.

### Yarn 4

Standalone projects with a Berry lockfile and an exact Yarn 4 `packageManager` use Corepack in the temporary snapshot:

```text
corepack yarn install --mode=update-lockfile --json
```

The engine sets `YARN_ENABLE_SCRIPTS=false` and `YARN_ENABLE_IMMUTABLE_INSTALLS=false`, then checks the resulting lockfile for exact candidate resolutions. This mode skips linking and build scripts, though Yarn may download package data. Peer warnings do not fail verification. Corepack and the declared Yarn version must be available.

Yarn 2/3, Yarn Berry workspaces, local/path dependencies, and projects requiring repository `.yarnrc`, `.yarnrc.yml`, or `.npmrc` configuration are unsupported. Repository configuration is not silently discarded.

### pnpm

For supported standalone projects, the pnpm adapter uses Corepack and a pinned pnpm version to resolve with `--lockfile-only`, `--ignore-scripts`, and strict peer dependencies. It can import a Yarn lockfile for screening. A successful screening does not establish that the original package manager produces the same result, or that transitive Node engine constraints are satisfied. Workspaces and projects requiring repository package-manager configuration are unsupported.

### Python

Compile requirements or supported PEP 621 inputs with exact candidate constraints:

```text
uv pip compile <manifest> --constraint .remediation-constraints.txt --only-binary :all: --output-file .remediation-resolved.txt
```

When the workflow detects a project Python version, the agent passes it as `--python-version` to uv and scopes temporary project constraints to that version. Native uv lock verification likewise scopes temporary workspace manifests and passes `--python`. The version must be within each applicable original constraint; other Python versions are not verified. If no version is detected, uv uses its default environment.

Selected requirement specifiers are replaced in a temporary snapshot, including static PEP 621 `[project].dependencies`. The output must contain the requested versions. This uv resolution does not use `poetry.lock`. Binary-only resolution may fail for source or Git dependencies.

When a finding identifies a native `uv.lock`, the verifier stages the lockfile and available workspace manifests, adds exact candidate constraints, and runs `uv lock --dry-run --no-build`. Candidates must be declared in a staged workspace manifest. Missing workspace configuration and uv path, Git, or URL sources are unsupported; resolution does not install dependencies or run builds and tests.

For legacy `[tool.poetry.dependencies]`, the agent copies the manifest and `poetry.lock`, reads the Poetry generator version from the lockfile comment, narrows the temporary manifest's Python constraint to the supplied project runtime, pins supported direct candidates together, and runs `poetry lock` in the temporary snapshot. Conditional candidate declarations that apply to that Python version are pinned while their markers are retained. The selected Python version must be within the original project constraints; other Python versions are not verified. Poetry 1.1.1 through 1.x also receives `--no-update`. The resulting lockfile is checked for the requested versions. The Python runtime and Poetry version are provisioned through mise. Dependencies are not installed, and builds are not verified. Local path dependencies, mixed Poetry and PEP 621 dependency declarations, missing lockfiles, and lockfiles without a Poetry generator version remain unsupported. Registry access and source credentials may be required.

### NuGet

Installed prerelease versions are valid starting points. NuGet automatically prefers stable security candidates and falls back to same-major prereleases only when no stable candidate qualifies. Fallbacks are labelled in the plan and compatibility table and must pass the same resolution checks before generating Renovate rules. This behavior has no configuration switch. Unsupported central package management still prevents verification.

Pin inline project references and restore, treating downgrade and constraint warnings as errors:

```text
dotnet restore <project> --nologo --verbosity minimal -p:EnableWindowsTargeting=true -p:WarningsAsErrors=NU1605%3BNU1608
```

The staged lockfile is removed before restore. Requested versions must appear in `obj/project.assets.json`.

## Limits

- Yarn Classic workspace snapshots contain the root and member manifests and root lockfile; local path dependencies and repository package-manager configuration are not staged. Other engines may have narrower snapshot support.
- Yarn 2/3, Yarn Berry workspaces, pnpm workspaces, and NuGet central versions without inline overrides are unsupported. Native uv workspaces require the staged lockfile and complete workspace configuration and do not support path, Git, or URL sources.
- Verification defaults to 30 minutes for the entire agent and 15 minutes per manifest, including preparation, provisioning, and resolution. Set `SECURITY_REMEDIATION_VERIFICATION_TIMEOUT` and `SECURITY_REMEDIATION_MANIFEST_TIMEOUT` to finite positive numbers of seconds to change those limits. Remaining manifests are left unattempted after the agent deadline; completed results are retained. Cleanup and non-cooperative operations can extend elapsed time beyond a deadline.
- Each verification command has an internal 30-minute maximum and tool provisioning has a 10-minute maximum; the remaining manifest or agent deadline can end either earlier.
- Resolution may access registries. It checks dependency resolution on the runner; application builds, tests, and independent security scans remain separate.
