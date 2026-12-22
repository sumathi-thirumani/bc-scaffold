
class SecurityRemediationConstants:

    """Define the supported ecosystem names shared by stages."""

    SUPPORTED_ECOSYSTEMS = frozenset(
        {"npm", "npm_and_yarn", "yarn", "pip", "pypi", "poetry", "nuget"}
    )

    ECOSYSTEM_GROUPS = {
        "python": frozenset({"pip", "pypi", "poetry"}),
        "npm": frozenset({"npm", "npm_and_yarn", "yarn"}),
        "npm/yarn/pnpm": frozenset({"npm", "npm_and_yarn", "yarn"}),
        "dotnet": frozenset({"nuget"}),
    }

    RUNNER_CONTEXT_ENV_VARS = (
        ("python", "SECURITY_REMEDIATION_PROJECT_PYTHON"),
        ("npm", "SECURITY_REMEDIATION_PROJECT_NODE"),
        ("dotnet", "SECURITY_REMEDIATION_PROJECT_DOTNET"),
        ("yarn", "SECURITY_REMEDIATION_PROJECT_YARN"),
    )
