"""
Tests for results aggregator.
"""
import pytest

from src.core.aggregator import Aggregator
from src.core.models import (
    Vulnerability,
    ScanResult,
    SourceTool,
    Severity
)


@pytest.fixture
def sample_vulnerabilities():
    """Create sample vulnerabilities for testing."""
    return [
        Vulnerability(
            vulnerability_id="test-1",
            file_path="test.py",
            line_number=10,
            cwe_id="CWE-79",
            severity=Severity.HIGH,
            source_tools=[SourceTool.CODEQL]
        ),
        Vulnerability(
            vulnerability_id="test-2",
            file_path="test.py",
            line_number=10,
            cwe_id="CWE-79",
            severity=Severity.HIGH,
            source_tools=[SourceTool.SEMGREP]
        ),
        Vulnerability(
            vulnerability_id="test-3",
            file_path="other.py",
            line_number=5,
            cwe_id="CWE-89",
            severity=Severity.CRITICAL,
            source_tools=[SourceTool.SONARQUBE]
        )
    ]


def test_aggregator_initialization():
    """Test aggregator initialization."""
    aggregator = Aggregator()
    assert aggregator is not None


def test_aggregation(sample_vulnerabilities):
    """Test vulnerability aggregation."""
    aggregator = Aggregator()
    
    scan_results = [
        ScanResult(
            tool=SourceTool.CODEQL,
            vulnerabilities=[sample_vulnerabilities[0]]
        ),
        ScanResult(
            tool=SourceTool.SEMGREP,
            vulnerabilities=[sample_vulnerabilities[1]]
        ),
        ScanResult(
            tool=SourceTool.SONARQUBE,
            vulnerabilities=[sample_vulnerabilities[2]]
        )
    ]
    
    result = aggregator.aggregate(scan_results)
    
    assert result.total_findings == 3
    # Should deduplicate the two findings at test.py:10
    assert len(result.unique_vulnerabilities) == 2
    assert len(aggregator.deduplication_stats) > 0


def test_deduplication_key_generation(sample_vulnerabilities):
    """Test deduplication key generation."""
    aggregator = Aggregator()
    
    key1 = aggregator._create_deduplication_key(sample_vulnerabilities[0])
    key2 = aggregator._create_deduplication_key(sample_vulnerabilities[1])
    key3 = aggregator._create_deduplication_key(sample_vulnerabilities[2])
    
    # First two should have same key (same location and CWE)
    assert key1 == key2
    # Third should be different
    assert key1 != key3


def test_merge_vulnerabilities(sample_vulnerabilities):
    """Test vulnerability merging."""
    aggregator = Aggregator()
    
    # Merge two findings of the same vulnerability
    merged = aggregator._merge_vulnerabilities([
        sample_vulnerabilities[0],
        sample_vulnerabilities[1]
    ])
    
    assert merged.file_path == "test.py"
    assert merged.line_number == 10
    assert SourceTool.CODEQL in merged.source_tools
    assert SourceTool.SEMGREP in merged.source_tools

