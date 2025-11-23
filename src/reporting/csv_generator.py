"""
CSV report generator for vulnerability findings.
"""
import csv
from pathlib import Path
from typing import List

from ..core.models import Vulnerability


class CSVGenerator:
    """Generates CSV reports from vulnerability findings."""
    
    def __init__(self, output_path: Path):
        self.output_path = Path(output_path)
    
    def generate(self, vulnerabilities: List[Vulnerability]):
        """Generate CSV report."""
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(self.output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=self._get_fieldnames())
            writer.writeheader()
            
            for vuln in vulnerabilities:
                writer.writerow(self._vulnerability_to_row(vuln))
    
    def _get_fieldnames(self) -> List[str]:
        """Get CSV column names."""
        return [
            "vulnerability_id",
            "file_path",
            "line_number",
            "function_name",
            "vulnerable_code_snippet",
            "cwe_id",
            "cwe_name",
            "cwe_description",
            "severity",
            "confidence_score",
            "source_tools",
            "exploitability",
            "llm_reasoning",
            "proof_of_concept"
        ]
    
    def _vulnerability_to_row(self, vuln: Vulnerability) -> dict:
        """Convert vulnerability to CSV row."""
        # Truncate code snippet if too long
        code_snippet = vuln.vulnerable_code_snippet or ""
        if len(code_snippet) > 500:
            code_snippet = code_snippet[:500] + "..."
        
        # Truncate reasoning if too long
        reasoning = vuln.llm_reasoning or ""
        if len(reasoning) > 1000:
            reasoning = reasoning[:1000] + "..."
        
        # Truncate PoC if too long
        poc = vuln.proof_of_concept or ""
        if len(poc) > 500:
            poc = poc[:500] + "..."
        
        return {
            "vulnerability_id": vuln.vulnerability_id,
            "file_path": vuln.file_path,
            "line_number": str(vuln.line_number),
            "function_name": vuln.function_name or "",
            "vulnerable_code_snippet": code_snippet,
            "cwe_id": vuln.cwe_id or "",
            "cwe_name": vuln.cwe_name or "",
            "cwe_description": vuln.cwe_description or "",
            "severity": vuln.severity.value,
            "confidence_score": str(vuln.confidence_score),
            "source_tools": ",".join([tool.value for tool in vuln.source_tools]),
            "exploitability": vuln.exploitability.value,
            "llm_reasoning": reasoning,
            "proof_of_concept": poc
        }

