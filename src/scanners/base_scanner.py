"""
Base scanner interface for all SAST tools.
"""
from abc import ABC, abstractmethod
from typing import List
from pathlib import Path

from ..core.models import ScanResult, SourceTool
from ..core.config import Config


class BaseScanner(ABC):
    """Abstract base class for all SAST scanners."""
    
    def __init__(self, config: Config, source_path: Path):
        self.config = config
        self.source_path = Path(source_path)
        self.tool_name = self._get_tool_name()
    
    @abstractmethod
    def _get_tool_name(self) -> SourceTool:
        """Return the tool name enum."""
        pass
    
    @abstractmethod
    def is_available(self) -> bool:
        """Check if the scanner tool is available."""
        pass
    
    @abstractmethod
    def scan(self) -> ScanResult:
        """Execute the scan and return results."""
        pass
    
    @abstractmethod
    def _parse_results(self, output_path: Path) -> List:
        """Parse tool-specific output format."""
        pass
    
    def _ensure_output_dir(self) -> Path:
        """Ensure output directory exists."""
        output_dir = Path("./scan-results") / self.tool_name.value
        output_dir.mkdir(parents=True, exist_ok=True)
        return output_dir

