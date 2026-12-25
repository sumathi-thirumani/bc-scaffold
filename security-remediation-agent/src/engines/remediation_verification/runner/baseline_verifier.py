"""Verify dependency resolution for the original, unmodified manifests."""

from collections.abc import Sequence
from subprocess import TimeoutExpired

from .environment_manager import EnvironmentManager
from .schemas.verifier_output import VerificationOutput, as_text


class BaselineVerifier:
    def __init__(self, environment: EnvironmentManager):
        self.environment = environment

    def verify(
        self, command: Sequence[str], timeout: int | None = None
    ) -> VerificationOutput:
        """Run a preselected dependency-resolution command.

        The executor supplies the original manifests in the workspace and
        provisions the tools before calling this method. A failed command
        does not, by itself, establish a dependency conflict.
        """
        try:
            result = self.environment.execute(command, timeout=timeout)
        except TimeoutExpired as error:
            return {
                "status": "timeout",
                "exit_code": None,
                "stdout": as_text(error.stdout),
                "stderr": as_text(error.stderr) or str(error),
            }
        except OSError as error:
            return {
                "status": "execution_error",
                "exit_code": None,
                "stdout": "",
                "stderr": str(error),
            }

        return {
            "status": "passed" if result.returncode == 0 else "failed",
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }

