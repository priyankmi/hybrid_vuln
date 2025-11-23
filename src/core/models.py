"""
Core data models for vulnerability representation.
"""
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from enum import Enum


class Severity(str, Enum):
    """Vulnerability severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Exploitability(str, Enum):
    """Exploitability levels."""
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"


class SourceTool(str, Enum):
    """SAST tool sources."""
    CODEQL = "codeql"
    SONARQUBE = "sonarqube"
    SEMGREP = "semgrep"


@dataclass
class CodeLocation:
    """Represents a code location."""
    file_path: str
    line_number: int
    column_number: Optional[int] = None
    end_line: Optional[int] = None
    end_column: Optional[int] = None


@dataclass
class DataflowPath:
    """Represents a dataflow path from source to sink."""
    source: CodeLocation
    sink: CodeLocation
    path: List[CodeLocation] = field(default_factory=list)


@dataclass
class Vulnerability:
    """Represents a vulnerability finding."""
    vulnerability_id: str
    file_path: str
    line_number: int
    function_name: Optional[str] = None
    vulnerable_code_snippet: Optional[str] = None
    cwe_id: Optional[str] = None
    cwe_name: Optional[str] = None
    cwe_description: Optional[str] = None
    severity: Severity = Severity.MEDIUM
    confidence_score: float = 0.5
    source_tools: List[SourceTool] = field(default_factory=list)
    exploitability: Exploitability = Exploitability.MEDIUM
    llm_reasoning: Optional[str] = None
    proof_of_concept: Optional[str] = None
    is_false_positive: bool = False
    dataflow_path: Optional[DataflowPath] = None
    context_code: Optional[str] = None
    raw_finding: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    """Results from a single SAST tool scan."""
    tool: SourceTool
    vulnerabilities: List[Vulnerability]
    scan_metadata: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


@dataclass
class AggregatedResults:
    """Aggregated results from all SAST tools."""
    total_findings: int
    unique_vulnerabilities: List[Vulnerability]
    deduplication_stats: Dict[str, int] = field(default_factory=dict)
    tool_coverage: Dict[SourceTool, int] = field(default_factory=dict)


@dataclass
class LLMTriageResult:
    """Result from LLM triage analysis."""
    is_false_positive: bool
    refined_cwe_id: Optional[str] = None
    refined_cwe_name: Optional[str] = None
    confidence_score: float = 0.5
    reasoning: Optional[str] = None
    exploitability: Exploitability = Exploitability.MEDIUM
    proof_of_concept: Optional[str] = None

