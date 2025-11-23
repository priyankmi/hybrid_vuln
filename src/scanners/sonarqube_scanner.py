"""
SonarQube scanner implementation.
"""
import subprocess
import requests
import json
from pathlib import Path
from typing import List, Dict, Any
import time

from .base_scanner import BaseScanner
from ..core.models import ScanResult, Vulnerability, SourceTool, Severity
from ..utils.json_parser import parse_sonarqube_json


class SonarQubeScanner(BaseScanner):
    """SonarQube scanner for all supported languages."""
    
    def _get_tool_name(self) -> SourceTool:
        return SourceTool.SONARQUBE
    
    def is_available(self) -> bool:
        """Check if SonarQube scanner is available."""
        try:
            # Check if sonar-scanner is available
            result = subprocess.run(
                ["sonar-scanner", "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    
    def scan(self) -> ScanResult:
        """Execute SonarQube scan."""
        if not self.is_available():
            return ScanResult(
                tool=SourceTool.SONARQUBE,
                vulnerabilities=[],
                errors=["SonarQube scanner is not available"]
            )
        
        output_dir = self._ensure_output_dir()
        json_output = output_dir / "sonarqube-results.json"
        
        # Create sonar-project.properties if needed
        self._create_project_properties()
        
        try:
            # Run sonar-scanner
            cmd = [
                "sonar-scanner",
                f"-Dsonar.projectKey=hybrid-sast-project",
                f"-Dsonar.sources={self.source_path}",
                f"-Dsonar.host.url={self.config.sonarqube_url}",
                f"-Dsonar.login={self.config.sonarqube_token}",
                f"-Dsonar.scanner.force-deprecated-java-version=true"
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=3600,
                cwd=str(self.source_path)
            )
            
            if result.returncode != 0:
                return ScanResult(
                    tool=SourceTool.SONARQUBE,
                    vulnerabilities=[],
                    errors=[f"SonarQube scan failed: {result.stderr}"]
                )
            
            # Fetch results from SonarQube API
            vulnerabilities = self._fetch_issues_from_api()
            
            return ScanResult(
                tool=SourceTool.SONARQUBE,
                vulnerabilities=vulnerabilities,
                scan_metadata={
                    "project_key": "hybrid-sast-project"
                }
            )
        except subprocess.TimeoutExpired:
            return ScanResult(
                tool=SourceTool.SONARQUBE,
                vulnerabilities=[],
                errors=["SonarQube scan timed out"]
            )
        except Exception as e:
            return ScanResult(
                tool=SourceTool.SONARQUBE,
                vulnerabilities=[],
                errors=[f"SonarQube scan error: {str(e)}"]
            )
    
    def _create_project_properties(self):
        """Create sonar-project.properties file."""
        props_file = self.source_path / "sonar-project.properties"
        if not props_file.exists():
            content = f"""sonar.projectKey=hybrid-sast-project
sonar.sources=.
sonar.sourceEncoding=UTF-8
sonar.host.url={self.config.sonarqube_url}
sonar.login={self.config.sonarqube_token}
"""
            props_file.write_text(content)
    
    def _fetch_issues_from_api(self) -> List[Vulnerability]:
        """Fetch issues from SonarQube API."""
        url = f"{self.config.sonarqube_url}/api/issues/search"
        params = {
            "componentKeys": "hybrid-sast-project",
            "types": "VULNERABILITY",
            "resolved": "false",
            "ps": 500
        }
        headers = {
            "Authorization": f"Bearer {self.config.sonarqube_token}"
        }
        
        try:
            response = requests.get(url, params=params, headers=headers, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            vulnerabilities = []
            for issue in data.get("issues", []):
                vuln = self._issue_to_vulnerability(issue)
                if vuln:
                    vulnerabilities.append(vuln)
            
            return vulnerabilities
        except Exception as e:
            # Fallback: try to parse from local JSON if API fails
            return self._parse_local_results()
    
    def _parse_local_results(self) -> List[Vulnerability]:
        """Parse local SonarQube results if available."""
        output_dir = Path("./scan-results") / "sonarqube"
        json_output = output_dir / "sonarqube-results.json"
        
        if json_output.exists():
            return parse_sonarqube_json(json_output)
        return []
    
    def _issue_to_vulnerability(self, issue: Dict[str, Any]) -> Vulnerability:
        """Convert SonarQube issue to Vulnerability model."""
        rule_key = issue.get("rule", "")
        message = issue.get("message", "")
        severity_str = issue.get("severity", "MAJOR")
        
        # Extract location
        component = issue.get("component", "")
        line = issue.get("line", 1)
        file_path = component.replace("hybrid-sast-project:", "")
        
        # Extract CWE from rule metadata
        cwe_id = None
        cwe_name = None
        if "cwe" in rule_key.lower():
            # Try to extract CWE from rule key or description
            parts = rule_key.split(":")
            if len(parts) > 1:
                cwe_name = parts[-1]
        
        # Map severity
        severity = self._map_severity(severity_str)
        
        # Generate vulnerability ID
        vuln_id = f"sonarqube-{rule_key}-{file_path}-{line}"
        
        return Vulnerability(
            vulnerability_id=vuln_id,
            file_path=file_path,
            line_number=line,
            cwe_id=cwe_id,
            cwe_name=cwe_name or rule_key,
            severity=severity,
            confidence_score=0.75,
            source_tools=[SourceTool.SONARQUBE],
            raw_finding=issue
        )
    
    def _map_severity(self, severity: str) -> Severity:
        """Map SonarQube severity to Severity enum."""
        mapping = {
            "BLOCKER": Severity.CRITICAL,
            "CRITICAL": Severity.CRITICAL,
            "MAJOR": Severity.HIGH,
            "MINOR": Severity.MEDIUM,
            "INFO": Severity.LOW
        }
        return mapping.get(severity.upper(), Severity.MEDIUM)

