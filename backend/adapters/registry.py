"""Adapter registry — register and lookup ToolAdapter instances."""

from typing import Dict, Optional, Type

from adapters.base import ToolAdapter

_registry: Dict[str, ToolAdapter] = {}


def register(adapter: ToolAdapter) -> None:
    """Register a tool adapter instance."""
    _registry[adapter.tool_name] = adapter


def get(tool_name: str) -> Optional[ToolAdapter]:
    """Look up a registered adapter by tool name."""
    return _registry.get(tool_name)


def list_adapters() -> Dict[str, ToolAdapter]:
    """Return all registered adapters."""
    return dict(_registry)


def unregister(tool_name: str) -> None:
    """Remove a registered adapter."""
    _registry.pop(tool_name, None)
