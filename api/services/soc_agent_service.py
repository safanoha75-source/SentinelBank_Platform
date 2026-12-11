"""Backward-compatible re-export shim pointing to standalone `agents/` package."""
from agents.playbooks import PLAYBOOKS
from agents.soc_agent import SentinelSOCAgent

__all__ = ["PLAYBOOKS", "SentinelSOCAgent"]
