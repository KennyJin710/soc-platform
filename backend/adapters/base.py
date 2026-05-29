"""ToolAdapter abstract base class and ToolResult dataclass."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ToolResult:
    """Unified result from any security tool execution."""
    success: bool
    raw_output: str
    structured_data: dict = field(default_factory=dict)
    error: Optional[str] = None
    duration_ms: int = 0


class ToolAdapter(ABC):
    """Base interface for all security tool adapters.

    Subclass and implement tool_name, version, check_available, execute, parse_output.
    """

    @property
    @abstractmethod
    def tool_name(self) -> str:
        """Unique tool identifier (e.g. 'nmap', 'nuclei')."""
        ...

    @property
    @abstractmethod
    def version(self) -> str:
        """Tool version string."""
        ...

    @abstractmethod
    def check_available(self) -> bool:
        """Check if the tool is available (container image exists / binary found)."""
        ...

    @abstractmethod
    def execute(self, target: dict, params: dict, timeout: int = 1800) -> ToolResult:
        """Execute the tool against a target.

        Args:
            target: Target specification, e.g. {"ip": "10.0.0.1", "ports": "80,443"}
            params: Tool-specific parameters
            timeout: Execution timeout in seconds

        Returns:
            ToolResult with structured findings
        """
        ...

    @abstractmethod
    def parse_output(self, raw_output: str) -> dict:
        """Parse raw tool output into structured data."""
        ...

    def cleanup(self) -> None:
        """Clean up execution environment (destroy containers, temp files, etc.)."""
        pass
