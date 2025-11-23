"""
Dataflow tracing for taint analysis.
"""
from pathlib import Path
from typing import List, Optional, Dict, Any

from ..core.models import Vulnerability, DataflowPath, CodeLocation


class DataflowTracer:
    """Traces dataflow paths from source to sink."""
    
    def __init__(self, source_path: Path):
        self.source_path = Path(source_path)
    
    def trace_dataflow(self, vulnerability: Vulnerability) -> Optional[DataflowPath]:
        """Trace dataflow path for a vulnerability."""
        # Extract dataflow information from raw finding if available
        raw_finding = vulnerability.raw_finding
        
        if not raw_finding:
            return None
        
        # Try to extract dataflow from SARIF codeFlows
        if isinstance(raw_finding, dict):
            code_flows = raw_finding.get("codeFlows", [])
            if code_flows:
                return self._extract_sarif_dataflow(code_flows[0], vulnerability)
        
        # Try to extract from Semgrep dataflow
        if "extra" in raw_finding:
            extra = raw_finding["extra"]
            if "dataflow_trace" in extra:
                return self._extract_semgrep_dataflow(extra["dataflow_trace"], vulnerability)
        
        return None
    
    def _extract_sarif_dataflow(
        self,
        code_flow: Dict[str, Any],
        vulnerability: Vulnerability
    ) -> Optional[DataflowPath]:
        """Extract dataflow from SARIF codeFlow."""
        thread_flows = code_flow.get("threadFlows", [])
        if not thread_flows:
            return None
        
        locations = []
        thread_flow = thread_flows[0]
        
        for location in thread_flow.get("locations", []):
            physical_location = location.get("physicalLocation", {})
            artifact_location = physical_location.get("artifactLocation", {})
            region = physical_location.get("region", {})
            
            file_path = artifact_location.get("uri", "")
            line_number = region.get("startLine", 1)
            column = region.get("startColumn", 1)
            
            code_loc = CodeLocation(
                file_path=file_path,
                line_number=line_number,
                column_number=column
            )
            locations.append(code_loc)
        
        if len(locations) < 2:
            return None
        
        return DataflowPath(
            source=locations[0],
            sink=locations[-1],
            path=locations[1:-1]
        )
    
    def _extract_semgrep_dataflow(
        self,
        dataflow_trace: Dict[str, Any],
        vulnerability: Vulnerability
    ) -> Optional[DataflowPath]:
        """Extract dataflow from Semgrep trace."""
        # Semgrep dataflow format may vary
        # This is a placeholder implementation
        return None

