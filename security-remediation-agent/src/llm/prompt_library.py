"""Load LLM system prompts and optional skills from Markdown files.

``prompts/<task>.md`` holds the base system prompt for one LLM task. Skills are
``prompts/skills/*.md`` files whose front-matter names the tasks, and optionally the
ecosystems, they apply to. Matching skill bodies are appended after the base prompt,
in file-name order, so they cannot replace its rules::

    ---
    name: npm-peer-conflicts
    applies_to: verification_suggestion
    ecosystems: npm, yarn
    ---
    Guidance text.
"""

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

PROMPTS_DIR = Path(__file__).parent / "prompts"
SKILLS_DIR = PROMPTS_DIR / "skills"
SKILLS_HEADING = "Additional guidance (apply only where consistent with the rules above):"


class PromptNotFoundError(RuntimeError):
    """An LLM task has no base system prompt."""


@dataclass(frozen=True)
class Skill:
    name: str
    applies_to: frozenset[str]
    body: str
    ecosystems: frozenset[str] = frozenset()

    def matches(self, task: str, ecosystem: str | None) -> bool:
        """An empty ecosystem filter applies the skill to every ecosystem."""
        if task not in self.applies_to:
            return False
        return not self.ecosystems or (ecosystem or "").lower() in self.ecosystems


def _split_list(value: str) -> frozenset[str]:
    items = value.strip().strip("[]").split(",")
    return frozenset(item.strip().lower() for item in items if item.strip())


def parse_skill(text: str, default_name: str) -> Skill:
    lines = text.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("missing front-matter")
    end = next((index for index in range(1, len(lines)) if lines[index].strip() == "---"), None)
    if end is None:
        raise ValueError("unterminated front-matter")
    meta = {}
    for line in lines[1:end]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition(":")
        if not separator:
            raise ValueError(f"invalid front-matter line {line!r}")
        meta[key.strip().lower()] = value.strip()
    applies_to = _split_list(meta.get("applies_to", ""))
    if not applies_to:
        raise ValueError("applies_to is required")
    body = "\n".join(lines[end + 1:]).strip()
    if not body:
        raise ValueError("skill body is empty")
    return Skill(name=meta.get("name") or default_name, applies_to=applies_to, body=body,
                 ecosystems=_split_list(meta.get("ecosystems", "")))


def load_skills(directory: Path) -> list[Skill]:
    """Load valid skills from one directory; invalid files are logged and skipped."""
    if not directory.is_dir():
        return []
    skills = []
    for path in sorted(directory.glob("*.md")):
        try:
            text = path.read_text(encoding="utf-8")
            if text.strip():
                skills.append(parse_skill(text, path.stem))
        except (OSError, ValueError) as exc:
            logger.warning("Skipping LLM skill %s: %s", path, exc)
    return skills


class PromptLibrary:
    """Base prompts keyed by task, plus skills composed into them per request."""

    def __init__(self, prompts: Mapping[str, str], skills: Iterable[Skill] = ()) -> None:
        self.prompts = dict(prompts)
        self.skills = tuple(skills)
        for skill in self.skills:
            unknown = skill.applies_to - self.prompts.keys()
            if unknown:
                logger.warning("LLM skill %s applies to unknown task(s): %s",
                               skill.name, ", ".join(sorted(unknown)))

    @classmethod
    def load(cls, prompts_dir: Path = PROMPTS_DIR,
             skills_dirs: Iterable[Path] = (SKILLS_DIR,)) -> "PromptLibrary":
        prompts = {path.stem: path.read_text(encoding="utf-8").strip()
                   for path in sorted(prompts_dir.glob("*.md"))}
        skills = [skill for directory in skills_dirs for skill in load_skills(directory)]
        return cls(prompts, skills)

    def require(self, task: str) -> None:
        if task not in self.prompts:
            raise PromptNotFoundError(f"No system prompt for LLM task {task!r}")

    def system_prompt(self, task: str, ecosystem: str | None = None) -> str:
        self.require(task)
        prompt = self.prompts[task]
        skills = [skill for skill in self.skills if skill.matches(task, ecosystem)]
        if not skills:
            return prompt
        logger.info("LLM skills for %s (%s): %s", task, ecosystem or "any",
                    ", ".join(skill.name for skill in skills))
        return "\n\n".join([prompt, SKILLS_HEADING, *(skill.body for skill in skills)])
