"""Manage an empty, temporary workspace for dependency verification."""

from pathlib import Path
from tempfile import TemporaryDirectory


class WorkspaceManager:
    def __init__(self):
        self._temporary = None

    def create(self) -> Path:
        """Create an empty temporary workspace and return its path."""
        if self._temporary is not None:
            raise RuntimeError("Workspace already exists")

        self._temporary = TemporaryDirectory(prefix="remediation-")
        return Path(self._temporary.name)

    def cleanup(self) -> None:
        """Remove the workspace and any files created inside it."""
        if self._temporary is not None:
            self._temporary.cleanup()
            self._temporary = None

    def __enter__(self) -> Path:
        return self.create()

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.cleanup()
