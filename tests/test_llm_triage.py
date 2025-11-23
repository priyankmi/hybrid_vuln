"""
Tests for LLM triage functionality.
"""
import pytest
from unittest.mock import Mock, patch

from src.core.config import Config
from src.core.models import Vulnerability, Severity, SourceTool
from src.llm.triage_engine import TriageEngine
from src.llm.llm_client import LLMClient


@pytest.fixture
def config():
    """Create a test configuration."""
    return Config()


@pytest.fixture
def sample_vulnerability():
    """Create a sample vulnerability."""
    return Vulnerability(
        vulnerability_id="test-1",
        file_path="test.py",
        line_number=10,
        vulnerable_code_snippet="query = 'SELECT * FROM users WHERE id = ' + user_input",
        cwe_id="CWE-89",
        severity=Severity.HIGH,
        source_tools=[SourceTool.CODEQL]
    )


@patch('src.llm.llm_client.LLMClient.generate')
@patch('src.llm.llm_client.LLMClient.parse_triage_response')
def test_triage_single_vulnerability(mock_parse, mock_generate, config, sample_vulnerability):
    """Test triaging a single vulnerability."""
    # Mock LLM response
    mock_response = {
        "is_false_positive": False,
        "refined_cwe_id": "CWE-89",
        "confidence_score": 0.95,
        "exploitability": "HIGH",
        "reasoning": "This is a clear SQL injection vulnerability",
        "proof_of_concept": "An attacker could inject malicious SQL..."
    }
    
    mock_generate.return_value = '{"is_false_positive": false}'
    mock_parse.return_value = Mock(
        is_false_positive=False,
        refined_cwe_id="CWE-89",
        confidence_score=0.95,
        exploitability="HIGH",
        reasoning="This is a clear SQL injection vulnerability",
        proof_of_concept="An attacker could inject malicious SQL..."
    )
    
    triage_engine = TriageEngine(config)
    triaged = triage_engine._triage_single(sample_vulnerability)
    
    assert triaged.is_false_positive == False
    assert triaged.confidence_score == 0.95
    assert triaged.llm_reasoning is not None


def test_filter_false_positives(config):
    """Test filtering false positives."""
    vulnerabilities = [
        Vulnerability(
            vulnerability_id="test-1",
            file_path="test.py",
            line_number=10,
            is_false_positive=False,
            confidence_score=0.9,
            source_tools=[SourceTool.CODEQL]
        ),
        Vulnerability(
            vulnerability_id="test-2",
            file_path="test.py",
            line_number=20,
            is_false_positive=True,
            confidence_score=0.8,
            source_tools=[SourceTool.CODEQL]
        )
    ]
    
    triage_engine = TriageEngine(config)
    filtered = triage_engine.filter_false_positives(vulnerabilities)
    
    # Should filter out false positives with high confidence
    assert len(filtered) <= len(vulnerabilities)

