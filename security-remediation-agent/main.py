import argparse
import asyncio
import json
import logging
import os
import sys
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from enum import Enum
from logging.handlers import RotatingFileHandler
from typing import Any

from src.agents.artifact_collector_agent import ArtifactCollectorAgent
from src.agents.llm.compatibility_advisor_agent import CompatibilityAdvisorAgent
from src.agents.llm.grouping_recommendation_agent import GroupingRecommendationAgent
from src.agents.remediation_planner_agent import RemediationPlannerAgent
from src.agents.vulnerability_collector_agent import VulnerabilityCollectorAgent
from src.agents.vulnerability_triage_agent import VulnerabilityTriageAgent
from src.config.security_remediation_config import ConfigError, SecurityRemediationConfig
from src.models.security_remediation_cache import SecurityRemediationCache
from src.models.security_remediation_context import runner_context_from_environment
from src.orchestrator.security_orchestrator import SecurityOrchestrator
from src.tools.ecosystem_manifest_tool import ManifestTool


def to_jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return to_jsonable(asdict(value))
    if hasattr(value, "model_dump"):
        return to_jsonable(value.model_dump())
    if isinstance(value, dict):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [to_jsonable(item) for item in value]
    return value


def configure_logging() -> None:
    """Configure logging; warnings and errors are shown by default."""
    configured_level = os.getenv("LOG_LEVEL", "WARNING").upper()
    log_level = logging.getLevelName(configured_level)
    if not isinstance(log_level, int):
        raise ValueError(
            f"Invalid LOG_LEVEL {configured_level!r}; use DEBUG, INFO, WARNING, ERROR, or CRITICAL."
        )

    logging.basicConfig(
        level=log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        force=True,
        stream=sys.stderr,
    )
    log_file = os.getenv("LOG_FILE", os.path.join("logs", "security-remediation.log"))
    if log_file:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
            file_handler = RotatingFileHandler(
                log_file, maxBytes=int(os.getenv("LOG_FILE_MAX_BYTES", 5 * 1024 * 1024)),
                backupCount=int(os.getenv("LOG_FILE_BACKUPS", 5)), encoding="utf-8")
            file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
            logging.getLogger().addHandler(file_handler)
        except OSError as exc:
            print(f"Log file {log_file!r} unavailable; logging to stderr only: {exc}", file=sys.stderr)

    def request_log_filter(record: logging.LogRecord) -> bool:
        if record.name == "httpx" and record.levelno == logging.INFO:
            record.levelno = logging.DEBUG
            record.levelname = "DEBUG"
        return record.levelno >= log_level

    logging.getLogger("httpx").setLevel(log_level)
    for handler in logging.getLogger().handlers:
        handler.addFilter(request_log_filter)


async def async_main() -> None:
    configure_logging()

    parser = argparse.ArgumentParser(description="Run security remediation orchestration.")
    parser.add_argument("--owner", help="Repository owner or organization (default: GITHUB_REPOSITORY).")
    parser.add_argument("--repo", help="Repository name or full GitHub URL (default: GITHUB_REPOSITORY).")
    parser.add_argument("--ref", help="Repository branch or tag (env: SECURITY_REMEDIATION_REF).")
    parser.add_argument("--ecosystems", help="Comma-separated ecosystems (env: SECURITY_REMEDIATION_ECOSYSTEMS).")
    parser.add_argument("--verification-enabled", choices=["true", "false"],
                        help="Verify proposed upgrades (env: SECURITY_REMEDIATION_VERIFICATION_ENABLED).")
    parser.add_argument("--llm-enabled", choices=["true", "false"],
                        help="Group with an Ollama model when there is no Renovate config (env: SECURITY_REMEDIATION_LLM_ENABLED).")
    parser.add_argument("--advice-statuses",
                        help="Verification statuses to get LLM compatibility advice, e.g. \"FAILED,NOT VERIFIED\" (env: SECURITY_REMEDIATION_ADVICE_STATUSES).")
    parser.add_argument("--artifact-output", choices=["true", "false"],
                        help="Write remediation-plan.json and renovate.json5 (env: SECURITY_REMEDIATION_ARTIFACT_OUTPUT).")
    args = parser.parse_args(normalize_duplicated_invocation(sys.argv[1:]))

    try:
        config = SecurityRemediationConfig.load(
            owner=args.owner,
            repo=args.repo,
            ecosystems=args.ecosystems,
            ref=args.ref,
            verification_enabled=args.verification_enabled,
            llm_enabled=args.llm_enabled,
            advice_statuses=args.advice_statuses,
            artifact_output=args.artifact_output,
        )
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc

    repo = config.repository
    repo['runner_context'] = runner_context_from_environment(os.environ)

    # One ManifestTool (and cache) shared by every stage of the run.
    manifest_tool = ManifestTool(cache=SecurityRemediationCache())
    grouping_agent = None
    advisor_agent = None
    if config.llm_enabled:
        try:
            if config.llm_grouping_enabled:
                grouping_agent = GroupingRecommendationAgent()
            if config.llm_verification_advice_enabled:
                advisor_agent = CompatibilityAdvisorAgent(manifest_tool=manifest_tool)
        except RuntimeError as exc:
            logging.getLogger(__name__).warning("LLM features unavailable; using defaults: %s", exc)
    orchestrator = SecurityOrchestrator(
        VulnerabilityCollectorAgent(),
        VulnerabilityTriageAgent(manifest_tool=manifest_tool),
        RemediationPlannerAgent(
            manifest_tool=manifest_tool,
            grouping_recommendation_agent=grouping_agent,
        ),
        artifactCollectorAgent=ArtifactCollectorAgent(manifest_tool=manifest_tool),
        compatibilityAdvisorAgent=advisor_agent,
        advice_statuses=config.advice_statuses,
        ecosystems=config.ecosystems,
        verification_enabled=config.verification_enabled,
        additional_updates=True,
        artifact_output=config.artifact_output,
    )

    try:
        result = await orchestrator.run(repo)
    finally:
        await manifest_tool.aclose()
    print(json.dumps(to_jsonable(result), indent=2, sort_keys=True))


def normalize_duplicated_invocation(argv: list[str]) -> list[str]:
    for index in range(len(argv) - 1):
        if argv[index].endswith(".py") and argv[index + 1].endswith(".py"):
            return argv[:index] + argv[index + 2:]
    return argv


def main() -> None:
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
