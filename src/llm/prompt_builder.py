"""
Structured prompt builder for LLM triage.
"""
from pathlib import Path
from typing import Optional

from ..core.models import Vulnerability


class PromptBuilder:
    """Builds structured prompts for LLM vulnerability triage."""
    
    def __init__(self, template_path: Optional[Path] = None):
        if template_path is None:
            template_path = Path(__file__).parent.parent.parent / "data" / "prompt_templates" / "triage_template.txt"
        
        self.template_path = template_path
        self.template = self._load_template()
    
    def _load_template(self) -> str:
        """Load prompt template from file."""
        if self.template_path.exists():
            return self.template_path.read_text(encoding='utf-8')
        else:
            return self._default_template()
    
    def build_triage_prompt(self, vulnerability: Vulnerability) -> str:
        """Build a triage prompt for a vulnerability."""
        prompt = self.template.format(
            vulnerability_id=vulnerability.vulnerability_id,
            file_path=vulnerability.file_path,
            line_number=vulnerability.line_number,
            function_name=vulnerability.function_name or "Unknown",
            vulnerable_code=vulnerability.vulnerable_code_snippet or "N/A",
            context_code=vulnerability.context_code or "N/A",
            cwe_id=vulnerability.cwe_id or "Unknown",
            cwe_name=vulnerability.cwe_name or "Unknown",
            severity=vulnerability.severity.value,
            source_tools=", ".join([tool.value for tool in vulnerability.source_tools]),
            raw_finding=str(vulnerability.raw_finding)[:500]  # Truncate if too long
        )
        return prompt
    
    def _default_template(self) -> str:
        """Default prompt template."""
        return """You are a security expert analyzing a potential vulnerability found by static analysis tools.

Vulnerability Details:
- ID: {vulnerability_id}
- File: {file_path}
- Line: {line_number}
- Function: {function_name}
- CWE: {cwe_id} ({cwe_name})
- Severity: {severity}
- Detected by: {source_tools}

Vulnerable Code Snippet:
{vulnerable_code}

Surrounding Context:
{context_code}

Please analyze this finding and provide:
1. Is this a TRUE POSITIVE or FALSE POSITIVE? (Answer: TRUE_POSITIVE or FALSE_POSITIVE)
2. What is the most specific CWE ID? (Format: CWE-XXX)
3. Confidence score (0.0 to 1.0)
4. Exploitability level (HIGH, MEDIUM, LOW, NONE)
5. Brief reasoning for your assessment
6. If true positive, provide a brief proof-of-concept exploit description

Format your response as JSON:
{{
    "is_false_positive": false,
    "refined_cwe_id": "CWE-79",
    "confidence_score": 0.95,
    "exploitability": "HIGH",
    "reasoning": "Brief explanation...",
    "proof_of_concept": "Exploit description..."
}}
"""

