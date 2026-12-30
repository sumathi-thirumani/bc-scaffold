# Workflow examples

Copy the desired workflow into `.github/workflows/` in the repository that will use it. Review the referenced reusable workflow and its version before running it.

## Security remediation

Copy [security-remediation/security-remediation.yml](security-remediation/security-remediation.yml) to `.github/workflows/` in the consuming repository. For GitHub to show **Run workflow**, the workflow must exist on the repository's default branch. It must also exist on the branch you select for the run. See [GitHub's manual workflow instructions](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

In **Actions**, select **Security Remediation**, choose **Run workflow**, and select `chore/security-remediation`. The example rejects runs from other branches; update both branch checks in the workflow if your repository uses a different branch. This selection determines the caller workflow version to run. Set `base_branch` separately if the remediation should use a particular base branch; leaving it empty uses the repository default, not necessarily the selected run branch.

In **Settings → Actions → General**, enable Actions and allow the referenced reusable workflow and its required actions. If the repository uses an allowlist, include the reusable workflow reference in the example and the actions it calls; organization or enterprise policies can override repository settings. Ensure the repository permits the requested `GITHUB_TOKEN` permissions and that the person starting the run has write access. See [GitHub Actions settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository).

The manual run accepts:

| Input | Purpose | Default |
| --- | --- | --- |
| `base_branch` | Branch from which to create remediation rollup branches; leave empty to use the repository's default branch. | `chore/security-remediation` |
| `ecosystem` | Ecosystem to process: `All`, `python`, `npm/yarn/pnpm` or `dotnet`. | `All` |
| `artifact_output` | Export the remediation plan and Renovate configuration as workflow artifacts. | `false` |
| `dry_run` | Analyze without creating issues. | `true` |

The branch input selects the consuming repository's base branch. The branch or tag after `@` in the job's `uses` line selects the reusable workflow version and must be edited in the file; GitHub Actions does not support expressions in that reference. The example requests permissions needed by the reusable workflow, which must also be allowed by the repository's Actions settings.

The reviewer also discovers non-security updates. Updates in a security group for the same manifest are included and labeled as optional; this does not determine whether a peer dependency requires them.

### LLM Integration

The reusable workflow supports these independent options:

| Input | Purpose | Reusable workflow default |
| --- | --- | --- |
| `llm_enabled` | Enable Ollama. | `false` |
| `llm_grouping_enabled` | Use Ollama for grouping when no Renovate configuration exists. | `true` |
| `llm_verification_suggestions_enabled` | Generate advice for failed or unverified upgrades. | `false` |

Both feature options apply only when `llm_enabled` is true. Advice is informational and does not verify an upgrade. The referenced reusable workflow version must include these inputs.

The checked-in caller example exposes only `llm_grouping_enabled` (default `true`); it passes that value to both `llm_enabled` and `llm_grouping_enabled`, so its default enables LLM grouping. It hard-codes `llm_verification_suggestions_enabled` to `false`. To choose these independently or enable verification suggestions, edit the caller workflow and add the corresponding dispatch inputs and mappings.

### Runtime versions

| Input | Purpose | Default |
| --- | --- | --- |
| `python_version` | Python version for verification. | `auto` |
| `node_version` | Node.js version for verification. | `auto` |
| `dotnet_version` | .NET SDK version for verification. | `auto` |
| `yarn_version` | Yarn version for verification. | `auto` |

`auto` (or a blank value) uses the version detected from project files such as `.python-version`, `.nvmrc` or `global.json`, and falls back to the defaults built into the discover-ecosystems action when none is found. Any other value is a manual override. The resolved versions are logged in an Environment Discovery Summary.

These inputs are commented out in the example, so detection applies by default. To override, uncomment the input and its matching `with:` line in the example workflow.

