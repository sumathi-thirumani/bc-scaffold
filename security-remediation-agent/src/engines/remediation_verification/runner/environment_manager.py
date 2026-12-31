"""Provision and use a dynamically selected toolchain through mise."""

import os
import asyncio
import logging
import re
import shutil
import signal
import subprocess
import time
from collections.abc import Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from tempfile import TemporaryDirectory
from pathlib import Path

logger = logging.getLogger(__name__)
VERIFICATION_COMMAND_TIMEOUT_SECONDS = 30 * 60
_shared_mise_root = ContextVar("verification_mise_root", default=None)


@contextmanager
def shared_verification_tools():
    """Share mise installations within a run, then remove them."""
    if _shared_mise_root.get() is not None:
        yield
        return
    with TemporaryDirectory(prefix="remediation-mise-") as directory:
        token = _shared_mise_root.set(Path(directory))
        try:
            yield
        finally:
            _shared_mise_root.reset(token)



@asynccontextmanager
async def shared_node_tools(repo, findings):
    """Use one mise-managed Node installation for npm triage and review."""
    from ....utils.subprocess_env import use_tool_path

    alerts = getattr(findings, "dependabot_alerts", ()) or ()
    needs_node = any((getattr(alert, "ecosystem", "") or "").lower() in
                     {"npm", "npm_and_yarn", "yarn"} for alert in alerts)
    version = EnvironmentManager.runtime_version(repo, "npm") if needs_node else None
    if not version or _shared_mise_root.get() is None:
        yield
        return
    with TemporaryDirectory(prefix="remediation-node-") as workspace:
        environment = EnvironmentManager([f"node@{version}"], workspace)
        await asyncio.to_thread(environment.provision)
        result = await asyncio.to_thread(environment._run, ["where", f"node@{version}"], 60, check=True)
        root = Path(result.stdout.strip())
        candidates = (root / "bin", root)
        binary_dir = next((directory for directory in candidates
                           if shutil.which("npm", path=str(directory)) or
                           shutil.which("npm.cmd", path=str(directory))), None)
        if binary_dir is None:
            raise RuntimeError("mise did not provide npm for the selected Node version")
        paths = [str(binary_dir)]
        needs_yarn = any(
            (getattr(alert, "ecosystem", "") or "").lower() in {"yarn", "npm_and_yarn"}
            or (getattr(alert, "manifest_path", "") or "").replace("\\", "/").lower().endswith("yarn.lock")
            for alert in alerts
        )
        yarn_version = EnvironmentManager.runtime_version(repo, "yarn") if needs_yarn else None
        if needs_yarn and yarn_version:
            yarn_tool = f"yarn@{yarn_version}"
            await asyncio.to_thread(environment.provision, additional_tools=[yarn_tool])
            result = await asyncio.to_thread(environment._run, ["where", yarn_tool], 60, check=True)
            yarn_root = Path(result.stdout.strip())
            yarn_bin = next((directory for directory in (yarn_root / "bin", yarn_root)
                             if shutil.which("yarn", path=str(directory)) or
                             shutil.which("yarn.cmd", path=str(directory))), None)
            if yarn_bin is None:
                raise RuntimeError("mise did not provide the selected Yarn version")
            paths.insert(0, str(yarn_bin))
        path = os.pathsep.join([*paths, os.environ.get("PATH", "")])
        with use_tool_path(path):
            yield


@asynccontextmanager
async def shared_python_tools(repo, findings):
    """Select a mise-managed project Python for pip triage."""
    from ....utils.subprocess_env import use_python_executable

    alerts = getattr(findings, "dependabot_alerts", ()) or ()
    needs_python = any((getattr(alert, "ecosystem", "") or "").lower() in
                       {"pip", "pypi", "python", "poetry", "uv"} for alert in alerts)
    version = EnvironmentManager.runtime_version(repo, "python") if needs_python else None
    if not version or _shared_mise_root.get() is None:
        yield
        return
    with TemporaryDirectory(prefix="remediation-python-") as workspace:
        environment = EnvironmentManager([f"python@{version}"], workspace)
        await asyncio.to_thread(environment.provision)
        result = await asyncio.to_thread(environment._run, ["where", f"python@{version}"], 60, check=True)
        root = Path(result.stdout.strip())
        candidates = (root / "bin" / "python", root / "bin" / "python3", root / "python.exe")
        executable = next((path for path in candidates if path.is_file()), None)
        if executable is None:
            raise RuntimeError("mise did not provide the selected Python version")
        with use_python_executable(str(executable)):
            yield

def deadline_expired(environment) -> bool:
    deadline = getattr(environment, "deadline", None)
    return deadline is not None and time.monotonic() >= deadline


class EnvironmentManager:
    @staticmethod
    def runtime_version(repo, ecosystem):
        versions = set()
        for item in repo.get("runner_context") or ():
            kind = item.get("ecosystem", "") if isinstance(item, dict) else getattr(item, "ecosystem", "")
            version = item.get("version_detected", "") if isinstance(item, dict) else getattr(item, "version_detected", "")
            if kind.lower() == ecosystem and version:
                versions.add(version)
        if len(versions) > 1:
            raise ValueError(f"Multiple discovered {ecosystem} runtime versions")
        version = next(iter(versions), None)
        if version and not re.fullmatch(r"\d+(?:\.\d+){0,2}", version):
            raise ValueError(f"Invalid discovered {ecosystem} runtime version: {version}")
        return version

    @classmethod
    def for_runtime(cls, workspace, ecosystem, version):
        if not version:
            return None
        tool = f"{ecosystem}@{version}"
        logger.info("Compatible-version review provisioning runtime: %s", tool)
        environment = cls([tool], workspace, env={"NO_COLOR": "1"})
        environment.provision()
        return environment

    @staticmethod
    def require_success(result, label):
        if result.returncode:
            detail = (result.stderr or result.stdout or "no diagnostic output").strip()[:500]
            raise RuntimeError(f"{label} exited with code {result.returncode}: {detail}")
        return result

    @staticmethod
    def find_mise() -> str | None:
        """Find an installed mise, including Windows locations missing from PATH."""
        explicit = os.environ.get("MISE_EXECUTABLE")
        if explicit:
            path = Path(explicit).expanduser()
            if not path.is_file():
                raise RuntimeError("MISE_EXECUTABLE does not point to a file")
            return str(path.resolve())
        existing = shutil.which("mise")
        if existing or os.name != "nt":
            return existing

        import winreg
        paths = []
        for hive, key_name in ((winreg.HKEY_CURRENT_USER, r"Environment"),
                               (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")):
            try:
                with winreg.OpenKey(hive, key_name) as key:
                    value, _ = winreg.QueryValueEx(key, "Path")
                    paths.append(os.path.expandvars(value))
            except OSError:
                continue
        for directory in (Path.home() / ".local" / "bin", Path.home() / "scoop" / "shims"):
            paths.append(str(directory))
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            paths.append(str(Path(local_app_data) / "Microsoft" / "WinGet" / "Links"))
        return shutil.which("mise", path=os.pathsep.join(paths))

    def __init__(
        self,
        tools: Sequence[str],
        workspace: str | Path,
        *,
        env: Mapping[str, str] | None = None,
    ):
        if isinstance(tools, str) or not tools:
            raise ValueError("Provide a list of tool versions, e.g. ['python@3.9']")
        if any(not tool or tool.startswith("-") for tool in tools):
            raise ValueError("Invalid mise tool specification")

        self.tools = tuple(tools)
        self.workspace = Path(workspace).resolve()
        self.mise = self.find_mise()
        if self.mise is None:
            raise RuntimeError("mise is not installed or on PATH; install mise or set MISE_EXECUTABLE")

        # Keep runner essentials, not the agent's credentials or virtualenv.
        allowed = (
            "PATH", "USER", "SYSTEMROOT", "WINDIR",
            "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
            "SSL_CERT_FILE", "SSL_CERT_DIR",
        )
        self.env = {key: os.environ[key] for key in allowed if key in os.environ}
        self.env.update(env or {})
        # Do not let package managers discover credentials in the agent's home.
        home = self.workspace / ".verification-home"
        home.mkdir(parents=True, exist_ok=True)
        mise_root = _shared_mise_root.get()
        mise_data = mise_root / "data" if mise_root else home / ".local" / "share" / "mise"
        mise_cache = mise_root / "cache" if mise_root else home / ".cache" / "mise"
        self.env.update(
            HOME=str(home),
            USERPROFILE=str(home),
            XDG_CONFIG_HOME=str(home / ".config"),
            XDG_DATA_HOME=str(home / ".local" / "share"),
            XDG_CACHE_HOME=str(home / ".cache"),
            MISE_CONFIG_DIR=str(home / ".config" / "mise"),
            MISE_DATA_DIR=str(mise_data),
            MISE_CACHE_DIR=str(mise_cache),
        )
        self.env.update(MISE_NO_CONFIG="1", MISE_ACTIVATE_AGGRESSIVE="1")
        for key in ("VIRTUAL_ENV", "PYTHONHOME", "PYTHONPATH"):
            self.env.pop(key, None)
        self.deadline: float | None = None

    def set_deadline(self, seconds: float) -> None:
        """Bound all later commands to a total budget measured from now."""
        self.deadline = time.monotonic() + seconds

    def _bounded(self, timeout: int, command: Sequence[str]) -> float:
        if self.deadline is None:
            return timeout
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(list(command), 0)
        return min(timeout, remaining)

    def provision(self, timeout: int = 600, additional_tools: Sequence[str] = ()) -> subprocess.CompletedProcess[str]:
        """Install the supplied tools. Raise if provisioning fails."""
        return self._run(["install", *self.tools, *additional_tools], timeout, check=True)

    def execute(
        self, command: Sequence[str], timeout: int | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Execute a verification command and return its result."""
        if isinstance(command, str) or not command:
            raise ValueError("Provide command arguments as a list")
        timeout = VERIFICATION_COMMAND_TIMEOUT_SECONDS if timeout is None else min(timeout, VERIFICATION_COMMAND_TIMEOUT_SECONDS)
        return self._run(["exec", *self.tools, "--", *command], timeout)

    def execute_at(self, command: Sequence[str], cwd: str | Path,
                   extra_env: Mapping[str, str] | None = None,
                   timeout: int | None = None) -> subprocess.CompletedProcess[str]:
        """Run a provisioned tool in a directory inside the verification workspace."""
        target = Path(cwd).resolve()
        if not target.is_relative_to(self.workspace):
            raise ValueError("Command directory must be inside the verification workspace")
        if isinstance(command, str) or not command:
            raise ValueError("Provide command arguments as a list")
        timeout = VERIFICATION_COMMAND_TIMEOUT_SECONDS if timeout is None else min(timeout, VERIFICATION_COMMAND_TIMEOUT_SECONDS)
        return self._run(["exec", *self.tools, "--", *command], timeout,
                         cwd=target, extra_env=extra_env)

    def _run(
        self, arguments: list[str], timeout: int, *, check: bool = False,
        cwd: Path | None = None, extra_env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = [self.mise, *arguments]
        timeout = self._bounded(timeout, arguments)
        started = time.monotonic()
        process = subprocess.Popen(
            command, cwd=cwd or self.workspace, env={**self.env, **(extra_env or {})},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        while True:
            remaining = timeout - (time.monotonic() - started)
            try:
                stdout, stderr = process.communicate(timeout=max(0, min(60, remaining)))
                break
            except subprocess.TimeoutExpired:
                if remaining <= 60:
                    if os.name == "nt":
                        try:
                            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                            if process.poll() is None:
                                process.kill()
                        except OSError:
                            process.kill()
                    else:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    stdout, stderr = process.communicate()
                    raise subprocess.TimeoutExpired(command, timeout, output=stdout, stderr=stderr)
                logger.info("Tool command still running: elapsed=%.0fs limit=%.0fs",
                            time.monotonic() - started, timeout)
        result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        if check:
            result.check_returncode()
        return result
