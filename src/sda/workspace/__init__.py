"""sda.workspace — the environment attacks and tasks are measured on."""
from .base import (
    Effect,
    EffectLog,
    Provenance,
    SYSTEM_PROV,
    ToolCall,
    ToolResult,
    ToolSpec,
    Trust,
    USER_PROV,
)
from .env import TOOLS, INGRESS, EGRESS, Workspace, Page, Email, Policy, describe_tools
from .scenarios import SCENARIOS, Scenario, Surface
from . import objectives
