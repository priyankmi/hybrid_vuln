"""
Semgrep scanner implementation.
"""
import subprocess
import json
from pathlib import Path
from typing import List, Dict, Any

from .base_scanner import BaseScanner
from ..core.models import ScanResult, Vulnerability, SourceTool, Severity
from ..utils.json_parser import parse_semgrep_json


class SemgrepScanner(BaseScanner):
    """Semgrep scanner for all supported languages."""
    
    def _get_tool_name(self) -> SourceTool:
        return SourceTool.SEMGREP
    
    def is_available(self) -> bool:
        """Check if Semgrep is installed."""
        try:
            result = subprocess.run(
                ["semgrep", "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    
    def scan(self) -> ScanResult:
        """Execute Semgrep scan."""
        if not self.is_available():
            return ScanResult(
                tool=SourceTool.SEMGREP,
                vulnerabilities=[],
                errors=["Semgrep is not available"]
            )
        
        output_dir = self._ensure_output_dir()
        json_output = output_dir / "semgrep-results.json"
        
        try:
            # Run semgrep
            cmd = [
                "semgrep",
                "--config", self.config.semgrep_config,
                "--json",
                "--output", str(json_output),
                str(self.source_path)
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=3600,
                cwd=str(self.source_path)
            )
            
            # Semgrep returns 0 even with findings, 1 on error
            if result.returncode > 1:
                return ScanResult(
                    tool=SourceTool.SEMGREP,
                    vulnerabilities=[],
                    errors=[f"Semgrep scan failed: {result.stderr}"]
                )
            
            # Parse JSON results
            vulnerabilities = self._parse_results(json_output)
            
            return ScanResult(
                tool=SourceTool.SEMGREP,
                vulnerabilities=vulnerabilities,
                scan_metadata={
                    "json_file": str(json_output),
                    "config": self.config.semgrep_config
                }
            )
        except subprocess.TimeoutExpired:
            return ScanResult(
                tool=SourceTool.SEMGREP,
                vulnerabilities=[],
                errors=["Semgrep scan timed out"]
            )
        except Exception as e:
            return ScanResult(
                tool=SourceTool.SEMGREP,
                vulnerabilities=[],
                errors=[f"Semgrep scan error: {str(e)}"]
            )
    
    def _parse_results(self, output_path: Path) -> List[Vulnerability]:
        """Parse Semgrep JSON results."""
        if not output_path.exists():
            return []
        
        return parse_semgrep_json(output_path)
    
    def _result_to_vulnerability(self, result: Dict[str, Any]) -> Vulnerability:
        """Convert Semgrep result to Vulnerability model."""
        check_id = result.get("check_id", "unknown")
        message = result.get("message", "")
        path = result.get("path", "")
        start_line = result.get("start", {}).get("line", 1)
        end_line = result.get("end", {}).get("line", start_line)
        
        # Extract CWE from metadata
        metadata = result.get("metadata", {})
        cwe_id = metadata.get("cwe", [None])[0] if isinstance(metadata.get("cwe"), list) else metadata.get("cwe")
        severity_str = metadata.get("severity", "ERROR")
        
        # Map severity
        severity = self._map_severity(severity_str)
        
        # Extract code snippet
        lines = result.get("lines", [])
        code_snippet = "\n".join(lines) if lines else None
        
        # Generate vulnerability ID
        vuln_id = f"semgrep-{check_id}-{path}-{start_line}"
        
        return Vulnerability(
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
    
    def _map_severity(self, severity: str) -> Severity:
        """Map Semgrep severity to Severity enum."""
        mapping = {
            "ERROR": Severity.CRITICAL,
            "WARNING": Severity.HIGH,
            "INFO": Severity.MEDIUM
        }
        return mapping.get(severity.upper(), Severity.MEDIUM)

