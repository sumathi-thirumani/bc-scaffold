from src.engines.reviewers.pip_compatible_version_reviewer import PythonCompatibleVersionReviewer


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
