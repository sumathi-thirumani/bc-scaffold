"""Single source of ecosystem aliases shared by triage, review and verification."""

NPM_ECOSYSTEMS = frozenset({"npm", "npm_and_yarn", "yarn", "pnpm"})
PIP_ECOSYSTEMS = frozenset({"pip", "pypi", "python", "uv"})
POETRY_ECOSYSTEMS = frozenset({"poetry"})
PYTHON_ECOSYSTEMS = PIP_ECOSYSTEMS | POETRY_ECOSYSTEMS
NUGET_ECOSYSTEMS = frozenset({"nuget", "dotnet"})
