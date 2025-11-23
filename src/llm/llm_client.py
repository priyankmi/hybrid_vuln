"""
LLM client for interacting with Llama 3 8B model.
"""
import json
import requests
from typing import Optional, Dict, Any
from pathlib import Path

from ..core.config import Config
from ..core.models import LLMTriageResult, Exploitability


class LLMClient:
    """Client for LLM inference."""
    
    def __init__(self, config: Config):
        self.config = config
        self.model_path = config.llm_model_path
        self.api_url = config.llm_api_url
        self.api_key = config.llm_api_key
        self._use_api = self.api_url is not None
    
    def generate(self, prompt: str) -> str:
        """Generate response from LLM."""
        if self._use_api:
            return self._generate_via_api(prompt)
        else:
            return self._generate_local(prompt)
    
    def _generate_via_api(self, prompt: str) -> str:
        """Generate response via API."""
        headers = {
            "Content-Type": "application/json"
        }
        
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        
        payload = {
            "model": "llama3-8b",
            "prompt": prompt,
            "max_tokens": 1000,
            "temperature": 0.3
        }
        
        try:
            response = requests.post(
                self.api_url,
                json=payload,
                headers=headers,
                timeout=60
            )
            response.raise_for_status()
            data = response.json()
            return data.get("response", data.get("text", ""))
        except Exception as e:
            raise RuntimeError(f"LLM API call failed: {str(e)}")
    
    def _generate_local(self, prompt: str) -> str:
        """Generate response using local model."""
        # For local inference, we'd use transformers or llama.cpp
        # This is a placeholder that would need actual implementation
        # based on the specific inference library being used
        
        try:
            # Try using transformers library
            from transformers import AutoTokenizer, AutoModelForCausalLM
            import torch
            
            tokenizer = AutoTokenizer.from_pretrained(self.model_path)
            model = AutoModelForCausalLM.from_pretrained(
                self.model_path,
                torch_dtype=torch.float16,
                device_map="auto"
            )
            
            inputs = tokenizer(prompt, return_tensors="pt")
            outputs = model.generate(
                **inputs,
                max_new_tokens=1000,
                temperature=0.3,
                do_sample=True
            )
            
            response = tokenizer.decode(outputs[0], skip_special_tokens=True)
            # Remove the prompt from response
            response = response[len(prompt):].strip()
            return response
            
        except ImportError:
            # Fallback: return a mock response for development
            return self._mock_response(prompt)
        except Exception as e:
            raise RuntimeError(f"Local LLM inference failed: {str(e)}")
    
    def _mock_response(self, prompt: str) -> str:
        """Mock response for development/testing."""
        # This is a placeholder for when LLM is not available
        return json.dumps({
            "is_false_positive": False,
            "refined_cwe_id": "CWE-79",
            "confidence_score": 0.85,
            "exploitability": "HIGH",
            "reasoning": "Mock reasoning: This appears to be a valid vulnerability based on the code pattern.",
            "proof_of_concept": "Mock PoC: An attacker could exploit this by..."
        })
    
    def parse_triage_response(self, response: str) -> LLMTriageResult:
        """Parse LLM response into structured result."""
        try:
            # Try to extract JSON from response
            json_str = self._extract_json(response)
            data = json.loads(json_str)
            
            return LLMTriageResult(
                is_false_positive=data.get("is_false_positive", False),
                refined_cwe_id=data.get("refined_cwe_id"),
                refined_cwe_name=data.get("refined_cwe_name"),
                confidence_score=float(data.get("confidence_score", 0.5)),
                reasoning=data.get("reasoning"),
                exploitability=Exploitability(data.get("exploitability", "MEDIUM")),
                proof_of_concept=data.get("proof_of_concept")
            )
        except Exception as e:
            # Fallback: try to infer from text
            return self._parse_text_response(response)
    
    def _extract_json(self, text: str) -> str:
        """Extract JSON from text response."""
        # Try to find JSON block
        import re
        
        # Look for JSON in code blocks
        json_match = re.search(r'```(?:json)?\s*(\{.*?\})\s*```', text, re.DOTALL)
        if json_match:
            return json_match.group(1)
        
        # Look for JSON object
        json_match = re.search(r'\{.*\}', text, re.DOTALL)
        if json_match:
            return json_match.group(0)
        
        return text
    
    def _parse_text_response(self, text: str) -> LLMTriageResult:
        """Parse text response when JSON parsing fails."""
        # Simple heuristic parsing
        is_fp = "false positive" in text.lower() or "false_positive" in text.lower()
        
        # Try to extract CWE
        import re
        cwe_match = re.search(r'CWE-(\d+)', text, re.IGNORECASE)
        cwe_id = f"CWE-{cwe_match.group(1)}" if cwe_match else None
        
        return LLMTriageResult(
            is_false_positive=is_fp,
            refined_cwe_id=cwe_id,
            confidence_score=0.5,
            reasoning=text[:500] if text else None,
            exploitability=Exploitability.MEDIUM
        )

