from src.engines.reviewers.pip_compatible_version_reviewer import PythonCompatibleVersionReviewer


def test_poetry_review_failure_includes_command_diagnostics(monkeypatch, tmp_path):
    import subprocess
    from contextlib import nullcontext
    import pytest
    from src.engines.reviewers import pip_compatible_version_reviewer as module

    monkeypatch.setattr(module.shutil, 'which', lambda _: 'poetry')
    monkeypatch.setattr(module.tempfile, 'TemporaryDirectory', lambda **_: nullcontext(str(tmp_path)))
    monkeypatch.setattr(module.subprocess, 'run', lambda *args, **kwargs: subprocess.CompletedProcess(
        args[0], 1, stdout='', stderr='Poetry could not find a compatible Python version'))
    with pytest.raises(RuntimeError, match='could not find a compatible Python version'):
        PythonCompatibleVersionReviewer._run_poetry_up('[tool.poetry.dependencies]\npython = "^3.10"\n', None)


def test_poetry_conditional_dependencies_do_not_stop_other_candidates():
    data = {'tool': {'poetry': {'dependencies': {
        'conditional': [{'version': '^1.0', 'python': '<3.10'},
                        {'version': '^2.0', 'python': '>=3.10'}],
        'consistent': [{'version': '^3.0', 'python': '<3.10'},
                       {'version': '^3.0', 'python': '>=3.10'}],
        'unknown': [{'version': '^4.0'}, {'git': 'https://example.com/repo.git'}],
        'requests': '^2.31',
    }}}}

    assert PythonCompatibleVersionReviewer._poetry_versions(data, None) == {
        'consistent': '3.0', 'requests': '2.31',
    }


def test_poetry_review_selects_managed_python(monkeypatch, tmp_path):
    import subprocess
    from contextlib import nullcontext
    from src.engines.reviewers import pip_compatible_version_reviewer as module
    from src.utils.subprocess_env import use_python_executable

    monkeypatch.setattr(module.shutil, "which", lambda _: "poetry")
    monkeypatch.setattr(module.tempfile, "TemporaryDirectory", lambda **_: nullcontext(str(tmp_path)))
    calls = []
    text = '[tool.poetry.dependencies]\npython = ">=3.9,<3.12"\nrequests = "^2.31"\n'
    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout=text, stderr="")
    monkeypatch.setattr(module.subprocess, "run", run)
    with use_python_executable("/mise/python3.11"):
        PythonCompatibleVersionReviewer._run_poetry_up(text, {"requests"})
    assert calls[0][0] == ["poetry", "env", "use", "/mise/python3.11"]
    assert calls[1][0][:2] == ["poetry", "up"]
    assert all(call[1]["env"]["POETRY_VIRTUALENVS_IN_PROJECT"] == "true" for call in calls)


def test_poetry_review_stops_if_selected_python_cannot_be_used(monkeypatch, tmp_path):
    import subprocess
    from contextlib import nullcontext
    import pytest
    from src.engines.reviewers import pip_compatible_version_reviewer as module
    from src.utils.subprocess_env import use_python_executable

    monkeypatch.setattr(module.shutil, "which", lambda _: "poetry")
    monkeypatch.setattr(module.tempfile, "TemporaryDirectory", lambda **_: nullcontext(str(tmp_path)))
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, "", "incompatible interpreter")
    monkeypatch.setattr(module.subprocess, "run", run)
    with use_python_executable("/mise/python3.11"), pytest.raises(RuntimeError, match="incompatible interpreter"):
        PythonCompatibleVersionReviewer._run_poetry_up('[tool.poetry.dependencies]\npython = ">=3.9,<3.12"\n', None)
    assert len(calls) == 1
