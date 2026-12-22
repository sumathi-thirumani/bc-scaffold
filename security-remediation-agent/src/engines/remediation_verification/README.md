# Remediation verification

Verification runs after review and grouping. It resolves proposed upgrades together per declaration manifest in temporary snapshots, leaving the checkout unchanged.

[Architecture](../../../README.md#architecture) · [Agents and tools](../../../AGENTS_AND_TOOLS.md)

## Candidate selection

- Duplicate recommendations share one package pin drawn from their common qualifying versions. The first common candidate in recommendation order is tried.
- Failed candidates may retry at a shared reviewed compatible version, alongside accepted upgrades. A conflicting retry fails; the accepted set is kept.
- When the verification budget runs out, only the candidates still being checked are marked `FAILED` ("Verification timed out"); upgrades accepted earlier remain verified.
- The reviewer suggestion and latest available version are also tested individually against the accepted baseline upgrades. A successful resolution outside the qualifying security-fix candidates is reported in notes, not as a verified security fix. Alternative versions are not tested together with one another.
- Successful versions populate `triage.verified_versions` and produce Renovate rules. Failed or unsupported recommendations remain unresolved, with diagnostics in the plan.

## Verification status

Each candidate records `isVerified`, `verification_status`, and an optional diagnostic in `verification_message`.

| Status | Meaning |
| --- | --- |
| `SUCCESS` | The candidate resolved with the accepted upgrade set; `isVerified` is `true`. |
| `FAILED` | Resolution failed, verification was unsupported, or inputs, tools, or time were unavailable; `isVerified` is `false`. Check the diagnostic for the reason. |
| Unset | The candidate was not attempted; `isVerified` remains `false`. |

`triage.verified_versions[package]` holds the accepted version, or `None` when unresolved. A failed initial candidate can remain `FAILED` even when a fallback succeeds.

Unsupported verification is retained as a failed candidate internally with a diagnostic, but consolidated issue rows display **NOT VERIFIED** rather than a dependency conflict.

## Engines

### npm

Resolve the original manifest first, then pin upgrades using legacy peer dependency handling:

```text
npm install --package-lock-only --ignore-scripts --no-audit --no-fund --legacy-peer-deps
```

A failed baseline stops verification. Success means npm resolved with legacy peer handling; peer compatibility is not checked and this limitation is recorded in verification notes. The lockfile graph is not inspected, and builds and tests remain separate.

### Yarn Classic

Standalone projects with a Classic `yarn.lock` use the exact declared Yarn 1.x version, or 1.22.22 when `packageManager` is absent. npm-labelled findings are routed by the manifest's package manager or Yarn lockfile.

```text
npx --yes yarn@<1.x-version> install --ignore-scripts --non-interactive --production=false --no-progress
```

Candidates are pinned together in the temporary manifest. The engine checks their exact versions in installed `node_modules` package manifests. Installation may download packages, but project and dependency scripts are disabled. Peer warnings do not fail Yarn Classic verification; this limitation is recorded in notes.

### Yarn 4

Standalone projects with a Berry lockfile and an exact Yarn 4 `packageManager` use Corepack in the temporary snapshot:

```text
corepack yarn install --mode=update-lockfile --json
```

The engine sets `YARN_ENABLE_SCRIPTS=false` and `YARN_ENABLE_IMMUTABLE_INSTALLS=false`, then checks the resulting lockfile for exact candidate resolutions. This mode skips linking and build scripts, though Yarn may download package data. Peer warnings do not fail verification. Corepack and the declared Yarn version must be available.

Yarn 2/3, workspaces, local/path dependencies, and projects requiring repository `.yarnrc`, `.yarnrc.yml`, or `.npmrc` configuration are unsupported. Repository configuration is not silently discarded.

### Python

Compile requirements or supported PEP 621 inputs with exact candidate constraints:

```text
uv pip compile <manifest> --constraint .remediation-constraints.txt --only-binary :all: --output-file .remediation-resolved.txt
```

When the workflow detects a project Python version, the agent passes it as `--python-version` to uv. The detected version may be an inferred member of a declared range rather than the deployed runtime; if no version is detected, uv uses its default environment. This does not install a Python interpreter or change Poetry, Node.js, or .NET runtimes.

Selected requirement specifiers are replaced in a temporary snapshot, including static PEP 621 `[project].dependencies`. The output must contain the requested versions. This uv resolution does not use `poetry.lock`. Binary-only resolution may fail for source or Git dependencies.

For legacy `[tool.poetry.dependencies]`, the agent copies the manifest and `poetry.lock`, pins supported direct candidates together, and runs `poetry update <packages> --dry-run --no-interaction --no-ansi`. Poetry and any detected project Python interpreter must be available. Success means the dry run exited cleanly; resolved versions are not re-read. Dependencies are not installed, and builds are not verified. Conditional candidate declarations, local path dependencies, mixed Poetry and PEP 621 dependency declarations, and missing lockfiles remain unsupported. Registry access and source credentials may be required.

### NuGet

Installed prerelease versions are valid starting points. NuGet automatically prefers stable security candidates and falls back to same-major prereleases only when no stable candidate qualifies. Fallbacks are labelled in the plan and compatibility table and must pass the same resolution checks before generating Renovate rules. This behavior has no configuration switch. Unsupported central package management still prevents verification.

Pin inline project references and restore, treating downgrade and constraint warnings as errors:

```text
dotnet restore <project> --nologo --verbosity minimal -p:EnableWindowsTargeting=true -p:WarningsAsErrors=NU1605%3BNU1608
```

The staged lockfile is removed before restore. Requested versions must appear in `obj/project.assets.json`.

## Limits

- Snapshots contain one manifest and its available lockfile. Workspace siblings, local dependencies, shared build files, and private registry configuration are not staged.
- Yarn 2/3, Yarn workspaces, pnpm-native projects, uv workspaces, and NuGet central versions without inline overrides are unsupported.
- Each command has up to five minutes within a fifteen-minute manifest verification budget. Timed-out workers cannot publish results.
- Resolution may access registries. It checks dependency resolution on the runner; application builds, tests, and independent security scans remain separate.
