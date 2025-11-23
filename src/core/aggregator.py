"""
Results aggregator for merging findings from multiple SAST tools.
"""
from typing import List, Dict, Set
from collections import defaultdict

from .models import (
    Vulnerability,
    ScanResult,
    AggregatedResults,
    SourceTool
)


class Aggregator:
    """Aggregates and deduplicates results from multiple SAST tools."""
    
    def __init__(self):
        self.vulnerabilities: List[Vulnerability] = []
        self.deduplication_stats: Dict[str, int] = defaultdict(int)
    
    def aggregate(self, scan_results: List[ScanResult]) -> AggregatedResults:
        """Aggregate results from multiple scans."""
        all_vulnerabilities: List[Vulnerability] = []
        
        # Collect all vulnerabilities
        for scan_result in scan_results:
            all_vulnerabilities.extend(scan_result.vulnerabilities)
        
        # Deduplicate and merge
        unique_vulnerabilities = self._deduplicate(all_vulnerabilities)
        
        # Calculate statistics
        tool_coverage = self._calculate_tool_coverage(unique_vulnerabilities)
        
        return AggregatedResults(
            total_findings=len(all_vulnerabilities),
            unique_vulnerabilities=unique_vulnerabilities,
            deduplication_stats=dict(self.deduplication_stats),
            tool_coverage=tool_coverage
        )
    
    def _deduplicate(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Deduplicate vulnerabilities by location and type."""
        # Group by file, line, and CWE
        grouped: Dict[str, List[Vulnerability]] = defaultdict(list)
        
        for vuln in vulnerabilities:
            # Create a key based on location and vulnerability type
            key = self._create_deduplication_key(vuln)
            grouped[key].append(vuln)
        
        unique_vulns: List[Vulnerability] = []
        
        for key, group in grouped.items():
            if len(group) == 1:
                unique_vulns.append(group[0])
            else:
                # Merge multiple findings of the same vulnerability
                merged = self._merge_vulnerabilities(group)
                unique_vulns.append(merged)
                self.deduplication_stats[f"merged_{len(group)}_findings"] += 1
        
        self.deduplication_stats["total_unique"] = len(unique_vulns)
        self.deduplication_stats["total_raw"] = len(vulnerabilities)
        
        return unique_vulns
    
    def _create_deduplication_key(self, vuln: Vulnerability) -> str:
        """Create a key for deduplication."""
        # Use file path, line number, and CWE ID (if available)
        cwe_part = vuln.cwe_id or vuln.cwe_name or "unknown"
        return f"{vuln.file_path}:{vuln.line_number}:{cwe_part}"
    
    def _merge_vulnerabilities(self, vulnerabilities: List[Vulnerability]) -> Vulnerability:
        """Merge multiple vulnerability findings into one."""
        if not vulnerabilities:
            raise ValueError("Cannot merge empty list")
        
        # Use the first vulnerability as base
        base = vulnerabilities[0]
        
        # Merge source tools
        all_tools: Set[SourceTool] = set(base.source_tools)
        for vuln in vulnerabilities[1:]:
            all_tools.update(vuln.source_tools)
        
        # Use highest severity and confidence
        max_severity_vuln = max(vulnerabilities, key=lambda v: v.severity.value)
        max_confidence_vuln = max(vulnerabilities, key=lambda v: v.confidence_score)
        max_severity = max_severity_vuln.severity
        max_confidence = max_confidence_vuln.confidence_score
        
        # Prefer CWE ID from any source
        cwe_id = base.cwe_id
        cwe_name = base.cwe_name
        for vuln in vulnerabilities:
            if vuln.cwe_id and not cwe_id:
                cwe_id = vuln.cwe_id
                cwe_name = vuln.cwe_name
        
        # Merge raw findings
        merged_raw = {
            "sources": [v.raw_finding for v in vulnerabilities]
        }
        
        # Create merged vulnerability
        merged = Vulnerability(
            vulnerability_id=base.vulnerability_id,
            file_path=base.file_path,
            line_number=base.line_number,
            function_name=base.function_name,
            vulnerable_code_snippet=base.vulnerable_code_snippet,
            cwe_id=cwe_id,
            cwe_name=cwe_name,
            cwe_description=base.cwe_description,
            severity=max_severity,
            confidence_score=max_confidence,
            source_tools=list(all_tools),
            exploitability=base.exploitability,
            dataflow_path=base.dataflow_path,
            context_code=base.context_code,
            raw_finding=merged_raw
        )
        
        return merged
    
    def _calculate_tool_coverage(self, vulnerabilities: List[Vulnerability]) -> Dict[SourceTool, int]:
        """Calculate how many vulnerabilities each tool found."""
        coverage: Dict[SourceTool, int] = defaultdict(int)
        
        for vuln in vulnerabilities:
            for tool in vuln.source_tools:
                coverage[tool] += 1
        
        return coverage

