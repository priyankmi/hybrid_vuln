"""
CodeQL scanner implementation.
"""
import subprocess
import json
from pathlib import Path
from typing import List, Dict, Any

from .base_scanner import BaseScanner
from ..core.models import ScanResult, Vulnerability, SourceTool, Severity
from ..utils.sarif_parser import parse_sarif_file


class CodeQLScanner(BaseScanner):
    """CodeQL scanner for C/C++, C#, Java, Python."""
    
    def _get_tool_name(self) -> SourceTool:
        return SourceTool.CODEQL
    
    def is_available(self) -> bool:
        """Check if CodeQL is installed."""
        try:
            result = subprocess.run(
                [self.config.codeql_path, "version", "--format=json"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    
    def scan(self) -> ScanResult:
        """Execute CodeQL scan."""
        if not self.is_available():
            return ScanResult(
                tool=SourceTool.CODEQL,
                vulnerabilities=[],
                errors=["CodeQL is not available"]
            )
        
        output_dir = self._ensure_output_dir()
        sarif_output = output_dir / "codeql-results.sarif"
        
        # Create database if it doesn't exist
        db_path = Path(self.config.codeql_database_path)
        if not db_path.exists():
            self._create_database(db_path)
        
        # Run analysis
        try:
            cmd = [
                self.config.codeql_path,
                "database", "analyze",
                str(db_path),
                "--format=sarif-latest",
                f"--output={sarif_output}",
                "--threads=0"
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
                    tool=SourceTool.CODEQL,
                    vulnerabilities=[],
                    errors=[f"CodeQL scan failed: {result.stderr}"]
                )
            
            # Parse SARIF results
            vulnerabilities = self._parse_results(sarif_output)
            
            return ScanResult(
                tool=SourceTool.CODEQL,
                vulnerabilities=vulnerabilities,
                scan_metadata={
                    "sarif_file": str(sarif_output),
                    "database_path": str(db_path)
                }
            )
        except subprocess.TimeoutExpired:
            return ScanResult(
                tool=SourceTool.CODEQL,
                vulnerabilities=[],
                errors=["CodeQL scan timed out"]
            )
        except Exception as e:
            return ScanResult(
                tool=SourceTool.CODEQL,
                vulnerabilities=[],
                errors=[f"CodeQL scan error: {str(e)}"]
            )
    
    def _create_database(self, db_path: Path):
        """Create CodeQL database."""
        db_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Detect language
        languages = self._detect_languages()
        if not languages:
            raise ValueError("No supported languages detected")
        
        # Create database for first detected language
        language = languages[0]
        cmd = [
            self.config.codeql_path,
            "database", "create",
            str(db_path),
            f"--language={language}",
            f"--source-root={self.source_path}"
        ]
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=1800
        )
        
        if result.returncode != 0:
            raise RuntimeError(f"Failed to create CodeQL database: {result.stderr}")
    
    def _detect_languages(self) -> List[str]:
        """Detect programming languages in source code."""
        languages = []
        lang_extensions = {
            "cpp": [".cpp", ".cxx", ".cc", ".c++", ".hpp", ".h"],
            "csharp": [".cs"],
            "java": [".java"],
            "python": [".py"]
        }
        
        for lang, exts in lang_extensions.items():
            for ext in exts:
                if list(self.source_path.rglob(f"*{ext}")):
                    languages.append(lang)
                    break
        
        return languages
    
    def _parse_results(self, output_path: Path) -> List[Vulnerability]:
        """Parse CodeQL SARIF results."""
        if not output_path.exists():
            return []
        
        sarif_data = parse_sarif_file(output_path)
        vulnerabilities = []
        
        for run in sarif_data.get("runs", []):
            for result in run.get("results", []):
                vuln = self._sarif_to_vulnerability(result, run.get("tool", {}))
                if vuln:
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _sarif_to_vulnerability(self, result: Dict[str, Any], tool_info: Dict[str, Any]) -> Vulnerability:
        """Convert SARIF result to Vulnerability model."""
        rule_id = result.get("ruleId", "unknown")
        message = result.get("message", {}).get("text", "")
        
        # Extract location
        locations = result.get("locations", [])
        if not locations:
            return None
        
        location = locations[0].get("physicalLocation", {})
        file_path = location.get("artifactLocation", {}).get("uri", "")
        region = location.get("region", {})
        line_number = region.get("startLine", 1)
        
        # Extract CWE from rule metadata
        cwe_id = None
        cwe_name = None
        for rule in tool_info.get("driver", {}).get("rules", []):
            if rule.get("id") == rule_id:
                properties = rule.get("properties", {})
                cwe_id = properties.get("cwe", [None])[0] if isinstance(properties.get("cwe"), list) else properties.get("cwe")
                cwe_name = properties.get("name", rule_id)
                break
        
        # Determine severity
        severity = self._map_severity(result.get("level", "warning"))
        
        # Generate vulnerability ID
        vuln_id = f"codeql-{rule_id}-{file_path}-{line_number}"
        
        return Vulnerability(
            vulnerability_id=vuln_id,
            file_path=file_path,
            line_number=line_number,
            cwe_id=cwe_id,
            cwe_name=cwe_name,
            severity=severity,
            confidence_score=0.8,
            source_tools=[SourceTool.CODEQL],
            raw_finding=result
        )
    
    def _map_severity(self, level: str) -> Severity:
        """Map SARIF level to Severity enum."""
        mapping = {
            "error": Severity.CRITICAL,
            "warning": Severity.HIGH,
            "note": Severity.MEDIUM,
            "none": Severity.LOW
        }
        return mapping.get(level.lower(), Severity.MEDIUM)

