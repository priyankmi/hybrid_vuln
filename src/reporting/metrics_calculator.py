"""
Metrics calculator for vulnerability analysis.
"""
from typing import List, Dict, Any

from ..core.models import Vulnerability, AggregatedResults, SourceTool


class MetricsCalculator:
    """Calculates metrics from vulnerability analysis."""
    
    @staticmethod
    def calculate_metrics(
        vulnerabilities: List[Vulnerability],
        aggregated_results: AggregatedResults
    ) -> Dict[str, Any]:
        """Calculate comprehensive metrics."""
        return {
            "total_vulnerabilities": len(vulnerabilities),
            "by_severity": MetricsCalculator._count_by_severity(vulnerabilities),
            "by_cwe": MetricsCalculator._count_by_cwe(vulnerabilities),
            "by_tool": MetricsCalculator._count_by_tool(vulnerabilities),
            "false_positive_rate": MetricsCalculator._calculate_fp_rate(vulnerabilities),
            "tool_coverage": dict(aggregated_results.tool_coverage),
            "deduplication_stats": aggregated_results.deduplication_stats,
            "average_confidence": MetricsCalculator._average_confidence(vulnerabilities),
            "exploitability_distribution": MetricsCalculator._exploitability_distribution(vulnerabilities)
        }
    
    @staticmethod
    def _count_by_severity(vulnerabilities: List[Vulnerability]) -> Dict[str, int]:
        """Count vulnerabilities by severity."""
        counts = {}
        for vuln in vulnerabilities:
            severity = vuln.severity.value
            counts[severity] = counts.get(severity, 0) + 1
        return counts
    
    @staticmethod
    def _count_by_cwe(vulnerabilities: List[Vulnerability]) -> Dict[str, int]:
        """Count vulnerabilities by CWE."""
        counts = {}
        for vuln in vulnerabilities:
            cwe = vuln.cwe_id or "UNKNOWN"
            counts[cwe] = counts.get(cwe, 0) + 1
        return counts
    
    @staticmethod
    def _count_by_tool(vulnerabilities: List[Vulnerability]) -> Dict[str, int]:
        """Count vulnerabilities by source tool."""
        counts = {}
        for vuln in vulnerabilities:
            for tool in vuln.source_tools:
                tool_name = tool.value
                counts[tool_name] = counts.get(tool_name, 0) + 1
        return counts
    
    @staticmethod
    def _calculate_fp_rate(vulnerabilities: List[Vulnerability]) -> float:
        """Calculate false positive rate."""
        if not vulnerabilities:
            return 0.0
        
        false_positives = sum(1 for v in vulnerabilities if v.is_false_positive)
        return false_positives / len(vulnerabilities)
    
    @staticmethod
    def _average_confidence(vulnerabilities: List[Vulnerability]) -> float:
        """Calculate average confidence score."""
        if not vulnerabilities:
            return 0.0
        
        total = sum(v.confidence_score for v in vulnerabilities)
        return total / len(vulnerabilities)
    
    @staticmethod
    def _exploitability_distribution(vulnerabilities: List[Vulnerability]) -> Dict[str, int]:
        """Calculate exploitability distribution."""
        distribution = {}
        for vuln in vulnerabilities:
            exploitability = vuln.exploitability.value
            distribution[exploitability] = distribution.get(exploitability, 0) + 1
        return distribution

