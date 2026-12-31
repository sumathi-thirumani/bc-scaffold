"""Minimal environment for subprocesses that execute third-party package code."""

import os
from collections.abc import Mapping
from contextlib import contextmanager
from contextvars import ContextVar
import shutil

_tool_path = ContextVar("remediation_tool_path", default=None)
_python_executable = ContextVar("remediation_python_executable", default=None)


@contextmanager
def use_tool_path(path: str):
    token = _tool_path.set(path)
    try:
        yield
    finally:
        _tool_path.reset(token)


@contextmanager
def use_python_executable(path: str):
    token = _python_executable.set(path)
    try:
        yield
    finally:
        _python_executable.reset(token)


def selected_python_executable() -> str | None:
    return _python_executable.get()


def find_tool(name: str) -> str | None:
    path = _tool_path.get()
    return shutil.which(name, path=path) if path is not None else shutil.which(name)


def find_host_tool(name: str) -> str | None:
    """Find a tool on the runner's own PATH, ignoring the project toolchain selection."""
    return shutil.which(name)

# Only what package managers need to run, reach a proxy and trust custom CAs.
# Credentials such as GITHUB_TOKEN are deliberately excluded.
_ALLOWED_ENV_VARS = frozenset(
    {
        "PATH",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    }
)


def minimal_subprocess_env(extra: Mapping[str, str] | None = None, *, host_tools: bool = False) -> dict[str, str]:
    """Return an allowlisted copy of the environment plus ``extra`` overrides.

    ``host_tools`` keeps the runner's PATH instead of the selected project toolchain.
    """
    allowed = {name.upper() for name in _ALLOWED_ENV_VARS}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    if _tool_path.get() is not None and not host_tools:
        env["PATH"] = _tool_path.get()
    env.update(extra or {})
    return env
