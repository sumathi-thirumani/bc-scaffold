# Security and Vulnerability Remediation Scaffolding

Reusable automation for reviewing GitHub security findings and planning dependency upgrades across repositories.

The Python workflow traces vulnerable dependencies and their parent packages, uses npm, Python, and .NET reviewers to recommend compatible upgrades, and exports a remediation plan with Renovate rules for upgrades verified through dependency resolution. Dependabot findings drive package remediation; selected code-scanning findings contribute to the summary.

The default pipeline does not require an LLM. Results can vary with repository data, registry contents, available tools, and optional LLM settings. Resolution verification checks dependency compatibility on the runner; application builds, tests, and security review remain part of the target project's release process.

## Overall flow

```mermaid
%%{init: {"themeVariables": {"fontSize": "20px"}, "flowchart": {"curve": "linear", "nodeSpacing": 80, "rankSpacing": 48}}}%%
flowchart LR
    subgraph ORCH["SecurityOrchestrator: collect → triage → review → plan → verify → export"]
        direction LR
        subgraph S1[" "]
            direction TB
            A["1. VulnerabilityCollectorAgent<br/>Collect findings"]
            A -.- AD["Collect Dependabot and<br/>selected code-scanning findings"]
        end
        subgraph S2[" "]
            direction TB
            B["2. ArtifactCollectorAgent<br/>Gather repository evidence"]
            B -.- BD["Capture repository reference<br/>Cache manifests, lockfiles, bot PRs"]
        end
        subgraph S3[" "]
            direction TB
            C["3. VulnerabilityTriageAgent<br/>Trace and triage"]
            C -.- CD["Trace dependencies and parent paths<br/>Find fix targets and match bot PRs"]
        end
        subgraph S4[" "]
            direction TB
            D["4. VulnerabilityReviewerAgent<br/>Review candidates"]
            D -.- DD["npm, Python, .NET reviewers<br/>Collect compatible upgrade candidates"]
        end
        subgraph S5[" "]
            direction TB
            E["5. RemediationPlannerAgent<br/>Build remediation groups"]
            E -.- ED["Apply Renovate or fallback groups<br/>Consolidate upgrade targets"]
        end
        subgraph S6[" "]
            direction TB
            F["6. RemediationVerificationAgent<br/>Verify resolution"]
            F -.- FD["Resolve upgrades together per manifest<br/>Record verified versions and diagnostics"]
        end
        subgraph S7[" "]
            direction TB
            G["7. RemediationArtifactAgent<br/>Export results"]
            G -.- GD["remediation-plan.json: all findings<br/>renovate.json5: verified upgrades"]
        end
        S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> S7
    end

    subgraph WORKFLOW["GitHub Actions"]
        direction TB
        H["Create or update tracking issues"]
        H -.- HD["Filter severity; group by ecosystem<br/>and upgrade group<br/>Skip issues in dry runs or with no work"]
    end
    ORCH -->|Remediation plan| WORKFLOW

    classDef collect fill:#eff6ff,stroke:#2563eb,color:#1e3a8a
    classDef review fill:#faf5ff,stroke:#9333ea,color:#581c87
    classDef verify fill:#fff7ed,stroke:#ea580c,color:#7c2d12
    classDef export fill:#f0fdf4,stroke:#16a34a,color:#14532d
    classDef track fill:#f0fdfa,stroke:#0d9488,color:#134e4a
    class A,AD,B,BD,C,CD collect
    class D,DD,E,ED review
    class F,FD verify
    class G,GD export
    class H,HD track
    classDef detail font-size:17px
    class AD,BD,CD,DD,ED,FD,GD,HD detail
    style ORCH fill:none
    style WORKFLOW fill:none
    style AD stroke-dasharray:4 4
    style BD stroke-dasharray:4 4
    style CD stroke-dasharray:4 4
    style DD stroke-dasharray:4 4
    style ED stroke-dasharray:4 4
    style FD stroke-dasharray:4 4
    style GD stroke-dasharray:4 4
    style HD stroke-dasharray:4 4
    style S1 fill:none,stroke:none
    style S2 fill:none,stroke:none
    style S3 fill:none,stroke:none
    style S4 fill:none,stroke:none
    style S5 fill:none,stroke:none
    style S6 fill:none,stroke:none
    style S7 fill:none,stroke:none
```

**Supported ecosystems:** JavaScript (npm, Yarn), Python (pip/PyPI, Poetry), and .NET (NuGet). Resolution verification also supports selected Yarn Classic and uv workspaces and standalone pnpm screening; see the full [verification scope](security-remediation-agent/README.md#verification-scope) and [limits](security-remediation-agent/src/engines/remediation_verification/README.md#limits).

Solid arrows show execution order; dotted connectors attach agent responsibilities. Each numbered stage maps to an agent coordinated by `SecurityOrchestrator`. With no findings, the orchestrator exports an empty plan after artifact collection. Verification can be disabled. GitHub Actions uses the exported plan to prepare tracking issues and a workflow summary; issue creation requires work and a non-dry run. See the [agent architecture](security-remediation-agent/README.md#architecture) for implementation details.

## Developer and agent responsibilities

When there is work and the run is not a dry run, the workflow creates or updates remediation issues. These bring together vulnerability findings, recommendations and verification status, and applicable bot PRs. Unresolved findings and failed or unavailable verification still require attention; a recommendation is not necessarily a verified upgrade.

![Remediation issues bring findings, plans, and bot PRs together for developer review and action](docs/images/remediation-developer-interaction.png)

### Designed Developer Interactions (Human-in-the-Loop)

Developers interact with the solution primarily through generated remediation issues, which consolidate vulnerability findings, validated remediation plans and applicable bot PRs.

Developers are responsible for:

- Configuring and initiating remediation workflows.
- Reviewing remediation issues and understanding the associated vulnerability findings.
- Evaluating recommended upgrades against application-specific requirements.
- Reviewing and merging mapped bot PRs where appropriate.
- Deciding whether to implement recommended changes based on compatibility, application impact and business priorities.
- Addressing findings that require manual investigation or intervention.

Developers retain ownership of remediation decisions, code changes and approvals through their established development workflows.

### Designed Agentic Interactions (Agent Responsibilities)

Agents automate the analysis and planning activities required to support security vulnerability remediation.

| Stage | Agent responsibilities |
| --- | --- |
| Discover | Collect and consolidate vulnerability findings from supported security sources. |
| Triage | Assess findings, identify affected dependencies and establish dependency relationships. |
| Plan | Identify compatible upgrade versions and formulate actionable remediation recommendations. |
| Verify | Validate proposed upgrade versions through dependency resolution and compatibility checks. |

The agents subsequently:

- Generate structured remediation issues containing vulnerability findings and validated remediation plans.
- Map relevant bot-generated PRs to applicable remediation recommendations.
- Highlight compatibility conflicts, verification failures and unresolved findings requiring developer attention.

**Design principle:** Agents reduce investigation effort; developers retain ownership of remediation decisions, code changes, and approvals. The agents do not independently apply or merge changes.

## Documentation

- [Security Remediation Agent](security-remediation-agent/README.md): architecture diagram, workflow explanation, setup, usage, output formats, and tests.
- [Workflow examples](examples/README.md): caller workflow, inputs, branch and version settings.
- [Agents and tools](security-remediation-agent/AGENTS_AND_TOOLS.md): agent responsibilities, resolvers, reviewers, and commands.
- [Remediation verification](security-remediation-agent/src/engines/remediation_verification/README.md): supported engines, candidate requirements, and verification limits.

## Repository contents

| Location | Purpose |
| --- | --- |
| [security-remediation-agent/](security-remediation-agent/) | Python remediation pipeline and tests |
| [Remediation workflow](.github/workflows/security-vulnerability-remediation.yml) | GitHub Actions integration |
| [Workflow scripts](.github/scripts/security-remediation/) | Orchestrator invocation, output preparation, tracking issues, and summaries |
| [templates/](templates/) | CI, CD, and scanning templates |
| [examples/](examples/) | Example project files |

## Get started

Follow the [agent setup and run instructions](security-remediation-agent/README.md#run-locally). The CLI writes `remediation-plan.json` and `renovate.json5` in the current working directory and prints the returned plan as JSON.

For the Dev Container, copy `.devcontainer/.env.example` to `.devcontainer/.env` and `.devcontainer/security-remediation/.env.example` to `.devcontainer/security-remediation/.env` before opening the repository in the container. Set `OLLAMA_MODEL` in the first file and the agent settings, including `GITHUB_TOKEN`, in the second. Recreate the container after changing either file. Both local files are ignored by Git.

With Docker, `just`, and the Dev Container CLI installed on the host, use `just container-up` to start it, `just container-rebuild` to recreate it after configuration changes, and `just container-stop` to stop it. `just container-build` builds the image. On Windows, `just` also needs a compatible `sh` on the host PATH. Open a terminal in the Dev Container to run the commands below. On first startup, Ollama downloads the configured model; the model is retained in a Docker volume.

Inside the Dev Container, run the agent using [just](https://just.systems/):

```bash
just run --owner example-org --repo example-repo
```

The agent writes artifacts to `.devcontainer/output/`, which is retained in the workspace and ignored by Git; subsequent runs may replace artifacts there. Run `just` to list commands, including `just test` and `just test-js`. The Dev Container installs `just` during creation.

`just run` loads `.devcontainer/security-remediation/.env` when present. Existing environment variables take precedence, so restart the container to refresh variables injected at container creation, or update your shell environment.

## Contributing

Open an issue to report a bug or propose a change. Submit a pull request with relevant validation; test commands are listed in the [agent README](security-remediation-agent/README.md#tests).
