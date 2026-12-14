from __future__ import annotations

import inspect
from collections.abc import Callable, Sequence
from typing import Any

from cli_core_yo.registry import CommandRegistry, Plan
from cli_core_yo.spec import CommandPolicy

MARVAIN_RUNTIME_TAG = "marvain-runtime"
MARVAIN_AWS_TAG = "marvain-aws"
MARVAIN_SAM_TAG = "marvain-sam"

EXEMPT = CommandPolicy(mutates_state=False, runtime_guard="exempt")
EXEMPT_MUTATING = CommandPolicy(mutates_state=True, runtime_guard="exempt")

Action = Callable[[], int | None]
CommandPlan = Plan[Action]
Apply = Callable[[Action], int | None]
CommandDef = (
    tuple[str, Callable[..., int | None], CommandPolicy]
    | tuple[str, Callable[..., CommandPlan], CommandPolicy, Apply]
)


def apply_plan(action: Action) -> int | None:
    """Run the private operation only when cli-core selects the apply phase."""
    return action()


def required_policy(
    *,
    supports_json: bool = False,
    mutates_state: bool = False,
    interactive: bool = False,
    long_running: bool = False,
    prereq_tags: set[str] | None = None,
) -> CommandPolicy:
    tags = {MARVAIN_RUNTIME_TAG}
    if prereq_tags:
        tags.update(prereq_tags)
    return CommandPolicy(
        supports_json=supports_json,
        mutates_state=mutates_state,
        runtime_guard="required",
        interactive=interactive,
        long_running=long_running,
        prereq_tags=frozenset(tags),
    )


def register_command(
    registry: CommandRegistry,
    name: str,
    callback: Callable[..., Any],
    policy: CommandPolicy,
    apply: Apply | None = None,
    *,
    group_path: str | None = None,
) -> None:
    registry.add_command(
        group_path,
        name,
        callback,
        help_text=inspect.getdoc(callback) or "",
        policy=policy,
        apply=apply,
    )


def register_group_commands(
    registry: CommandRegistry,
    group_path: str,
    group_help: str,
    commands: Sequence[CommandDef],
) -> None:
    registry.add_group(group_path, help_text=group_help)
    for command in commands:
        register_command(registry, *command, group_path=group_path)
