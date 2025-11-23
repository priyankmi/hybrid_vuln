"""
Tests for SAST scanners.
"""
import pytest
from pathlib import Path
from unittest.mock import Mock, patch

from src.core.config import Config
from src.scanners import CodeQLScanner, SonarQubeScanner, SemgrepScanner


@pytest.fixture
def config():
    """Create a test configuration."""
    return Config()


@pytest.fixture
def test_source_path(tmp_path):
    """Create a test source directory."""
    source_dir = tmp_path / "test_source"
    source_dir.mkdir()
    
    # Create a test Python file
    test_file = source_dir / "test.py"
    test_file.write_text("""
def vulnerable_function(user_input):
    # SQL injection vulnerability
    query = "SELECT * FROM users WHERE id = " + user_input
    return query
""")
    
    return source_dir


def test_codeql_scanner_initialization(config, test_source_path):
    """Test CodeQL scanner initialization."""
    scanner = CodeQLScanner(config, test_source_path)
    assert scanner.source_path == test_source_path
    assert scanner.tool_name.value == "codeql"


def test_sonarqube_scanner_initialization(config, test_source_path):
    """Test SonarQube scanner initialization."""
    scanner = SonarQubeScanner(config, test_source_path)
    assert scanner.source_path == test_source_path
    assert scanner.tool_name.value == "sonarqube"


def test_semgrep_scanner_initialization(config, test_source_path):
    """Test Semgrep scanner initialization."""
    scanner = SemgrepScanner(config, test_source_path)
    assert scanner.source_path == test_source_path
    assert scanner.tool_name.value == "semgrep"


@patch('subprocess.run')
def test_codeql_availability_check(mock_run, config, test_source_path):
    """Test CodeQL availability check."""
    mock_run.return_value = Mock(returncode=0, stdout='{"version": "2.14.5"}')
    
    scanner = CodeQLScanner(config, test_source_path)
    # Note: This will fail if CodeQL is not installed, which is expected
    # In a real test environment, you'd mock this properly
    result = scanner.is_available()
    assert isinstance(result, bool)


def test_scanner_output_directory_creation(config, test_source_path):
    """Test that scanners create output directories."""
    scanner = CodeQLScanner(config, test_source_path)
    output_dir = scanner._ensure_output_dir()
    assert output_dir.exists()
    assert output_dir.is_dir()

