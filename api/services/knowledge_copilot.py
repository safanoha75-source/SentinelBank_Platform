"""Backward-compatible re-export shim pointing to standalone `agents/` package."""
from agents.copilot import SentinelKnowledgeCopilot

__all__ = ["SentinelKnowledgeCopilot"]
