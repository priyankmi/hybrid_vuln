"""
LLM triage engine for batch processing vulnerabilities.
"""
from typing import List
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..core.models import Vulnerability
from ..core.config import Config
from .prompt_builder import PromptBuilder
from .llm_client import LLMClient


class TriageEngine:
    """Engine for triaging vulnerabilities using LLM."""
    
    def __init__(self, config: Config):
        self.config = config
        self.prompt_builder = PromptBuilder()
        self.llm_client = LLMClient(config)
        self.batch_size = config.batch_size
        self.false_positive_threshold = config.false_positive_threshold
    
    def triage(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Triage a list of vulnerabilities."""
        triaged = []
        
        # Process in batches
        for i in range(0, len(vulnerabilities), self.batch_size):
            batch = vulnerabilities[i:i + self.batch_size]
            triaged_batch = self._triage_batch(batch)
            triaged.extend(triaged_batch)
        
        return triaged
    
    def _triage_batch(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Triage a batch of vulnerabilities."""
        # Use thread pool for parallel processing
        with ThreadPoolExecutor(max_workers=min(len(vulnerabilities), 5)) as executor:
            futures = {
                executor.submit(self._triage_single, vuln): vuln
                for vuln in vulnerabilities
            }
            
            triaged = []
            for future in as_completed(futures):
                try:
                    triaged_vuln = future.result()
                    triaged.append(triaged_vuln)
                except Exception as e:
                    # If triage fails, keep original vulnerability
                    original_vuln = futures[future]
                    triaged.append(original_vuln)
        
        return triaged
    
    def _triage_single(self, vulnerability: Vulnerability) -> Vulnerability:
        """Triage a single vulnerability."""
        # Build prompt
        prompt = self.prompt_builder.build_triage_prompt(vulnerability)
        
        # Get LLM response
        response = self.llm_client.generate(prompt)
        
        # Parse response
        triage_result = self.llm_client.parse_triage_response(response)
        
        # Update vulnerability with triage results
        vulnerability.is_false_positive = triage_result.is_false_positive
        
        if triage_result.refined_cwe_id:
            vulnerability.cwe_id = triage_result.refined_cwe_id
            vulnerability.cwe_name = triage_result.refined_cwe_name or vulnerability.cwe_name
        
        if triage_result.confidence_score:
            vulnerability.confidence_score = triage_result.confidence_score
        
        vulnerability.exploitability = triage_result.exploitability
        vulnerability.llm_reasoning = triage_result.reasoning
        vulnerability.proof_of_concept = triage_result.proof_of_concept
        
        return vulnerability
    
    def filter_false_positives(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Filter out false positives based on LLM triage."""
        return [
            vuln for vuln in vulnerabilities
            if not vuln.is_false_positive or vuln.confidence_score < self.false_positive_threshold
        ]

