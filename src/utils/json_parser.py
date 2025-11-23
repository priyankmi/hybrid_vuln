"""
JSON parsers for various SAST tool outputs.
"""
import json
from pathlib import Path
from typing import List, Dict, Any

from ..core.models import Vulnerability, SourceTool, Severity


def parse_semgrep_json(file_path: Path) -> List[Vulnerability]:
    """Parse Semgrep JSON output."""
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    vulnerabilities = []
    
    for result in data.get("results", []):
        check_id = result.get("check_id", "unknown")
        message = result.get("message", "")
        path = result.get("path", "")
        start = result.get("start", {})
        end = result.get("end", {})
        start_line = start.get("line", 1)
        end_line = end.get("line", start_line)
        
        # Extract CWE and severity from metadata
        metadata = result.get("metadata", {})
        cwe_id = None
        if "cwe" in metadata:
            cwe_list = metadata["cwe"]
            if isinstance(cwe_list, list) and cwe_list:
                cwe_id = cwe_list[0]
            elif isinstance(cwe_list, str):
                cwe_id = cwe_list
        
        severity_str = metadata.get("severity", "ERROR")
        severity = _map_semgrep_severity(severity_str)
        
        # Extract code snippet
        lines = result.get("lines", [])
        code_snippet = "\n".join(lines) if lines else None
        
        vuln_id = f"semgrep-{check_id}-{path}-{start_line}"
        
        vuln = Vulnerability(
            vulnerability_id=vuln_id,
            file_path=path,
            line_number=start_line,
            vulnerable_code_snippet=code_snippet,
            cwe_id=cwe_id,
            cwe_name=check_id,
            severity=severity,
            confidence_score=0.85,
            source_tools=[SourceTool.SEMGREP],
            raw_finding=result
        )
        vulnerabilities.append(vuln)
    
    return vulnerabilities


def parse_sonarqube_json(file_path: Path) -> List[Vulnerability]:
    """Parse SonarQube JSON output."""
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    vulnerabilities = []
    
    for issue in data.get("issues", []):
        rule_key = issue.get("rule", "")
        message = issue.get("message", "")
        component = issue.get("component", "")
        line = issue.get("line", 1)
        severity_str = issue.get("severity", "MAJOR")
        
        # Extract file path from component
        file_path = component.split(":")[-1] if ":" in component else component
        
        # Extract CWE if available
        cwe_id = None
        if "cwe" in rule_key.lower():
            # Try to extract from rule key
            parts = rule_key.split(":")
            if len(parts) > 1:
                cwe_id = parts[-1]
        
        severity = _map_sonarqube_severity(severity_str)
        
        vuln_id = f"sonarqube-{rule_key}-{file_path}-{line}"
        
        vuln = Vulnerability(
            vulnerability_id=vuln_id,
            file_path=file_path,
            line_number=line,
            cwe_id=cwe_id,
            cwe_name=rule_key,
            severity=severity,
            confidence_score=0.75,
            source_tools=[SourceTool.SONARQUBE],
            raw_finding=issue
        )
        vulnerabilities.append(vuln)
    
    return vulnerabilities


def _map_semgrep_severity(severity: str) -> Severity:
    """Map Semgrep severity to Severity enum."""
    mapping = {
        "ERROR": Severity.CRITICAL,
        "WARNING": Severity.HIGH,
        "INFO": Severity.MEDIUM
    }
    return mapping.get(severity.upper(), Severity.MEDIUM)


def _map_sonarqube_severity(severity: str) -> Severity:
    """Map SonarQube severity to Severity enum."""
    mapping = {
        "BLOCKER": Severity.CRITICAL,
        "CRITICAL": Severity.CRITICAL,
        "MAJOR": Severity.HIGH,
        "MINOR": Severity.MEDIUM,
        "INFO": Severity.LOW
    }
    return mapping.get(severity.upper(), Severity.MEDIUM)

