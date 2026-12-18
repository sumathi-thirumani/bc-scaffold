def test_workflow_versions_create_independent_context_entries():
    from src.models.security_remediation_context import runner_context_from_environment
    result = runner_context_from_environment({'SECURITY_REMEDIATION_PROJECT_PYTHON': '3.10',
                                               'SECURITY_REMEDIATION_PROJECT_NODE': '20',
                                               'SECURITY_REMEDIATION_PROJECT_DOTNET': '8.0.404'})
    assert [(x.ecosystem, x.version_detected) for x in result] == [
        ('python', '3.10'), ('npm', '20'), ('dotnet', '8.0.404')]
