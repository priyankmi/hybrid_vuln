"""
CWE refinement using LLM and CWE database.
"""
from typing import Optional

from ..core.models import Vulnerability
from ..core.cwe_database import CWEDatabase
from .llm_client import LLMClient
from .prompt_builder import PromptBuilder


class CWERefiner:
    """Refines CWE classification using LLM and database."""
    
    def __init__(self, cwe_database: CWEDatabase, llm_client: LLMClient):
        self.cwe_database = cwe_database
        self.llm_client = llm_client
        self.prompt_builder = PromptBuilder()
    
    def refine_cwe(self, vulnerability: Vulnerability) -> Vulnerability:
        """Refine CWE classification for a vulnerability."""
        # If CWE is already specific, use database to enrich
        if vulnerability.cwe_id:
            enriched = self.cwe_database.enrich_vulnerability(vulnerability.cwe_id)
            vulnerability.cwe_id = enriched["cwe_id"]
            vulnerability.cwe_name = enriched["cwe_name"] or vulnerability.cwe_name
            vulnerability.cwe_description = enriched["cwe_description"] or vulnerability.cwe_description
        
        # If CWE is missing or too generic, try to infer from code
        if not vulnerability.cwe_id or self._is_generic_cwe(vulnerability.cwe_id):
            inferred_cwe = self._infer_cwe_from_code(vulnerability)
            if inferred_cwe:
                vulnerability.cwe_id = inferred_cwe
                enriched = self.cwe_database.enrich_vulnerability(inferred_cwe)
                vulnerability.cwe_name = enriched["cwe_name"]
                vulnerability.cwe_description = enriched["cwe_description"]
        
        return vulnerability
    
    def _is_generic_cwe(self, cwe_id: str) -> bool:
        """Check if CWE is too generic."""
        generic_cwes = ["CWE-20", "CWE-200", "CWE-400", "CWE-664"]
        return cwe_id in generic_cwes
    
    def _infer_cwe_from_code(self, vulnerability: Vulnerability) -> Optional[str]:
        """Infer CWE from code patterns using LLM."""
        prompt = f"""Analyze this code vulnerability and determine the most specific CWE ID.

File: {vulnerability.file_path}
Line: {vulnerability.line_number}
Code: {vulnerability.vulnerable_code_snippet or 'N/A'}
Context: {vulnerability.context_code or 'N/A'}

What is the most specific CWE ID? Respond with just the CWE ID (e.g., CWE-79) or "UNKNOWN" if uncertain.
"""
        
        try:
            response = self.llm_client.generate(prompt)
            # Extract CWE ID from response
            import re
            cwe_match = re.search(r'CWE-(\d+)', response, re.IGNORECASE)
            if cwe_match:
                return f"CWE-{cwe_match.group(1)}"
        except Exception:
            pass
        
        return None

