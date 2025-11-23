"""
HTML report generator for visual vulnerability analysis.
"""
from pathlib import Path
from typing import List
from datetime import datetime

from ..core.models import Vulnerability, AggregatedResults


class HTMLReporter:
    """Generates HTML reports for vulnerability findings."""
    
    def __init__(self, output_path: Path):
        self.output_path = Path(output_path)
    
    def generate(
        self,
        vulnerabilities: List[Vulnerability],
        aggregated_results: AggregatedResults
    ):
        """Generate HTML report."""
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        
        html_content = self._build_html(vulnerabilities, aggregated_results)
        
        with open(self.output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    def _build_html(
        self,
        vulnerabilities: List[Vulnerability],
        aggregated_results: AggregatedResults
    ) -> str:
        """Build HTML content."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Calculate statistics
        severity_counts = self._count_by_severity(vulnerabilities)
        tool_coverage = aggregated_results.tool_coverage
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Hybrid SAST Vulnerability Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background-color: #2c3e50;
            color: white;
            padding: 20px;
            border-radius: 5px;
            margin-bottom: 20px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }}
        .stat-card {{
            background: white;
            padding: 15px;
            border-radius: 5px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .stat-card h3 {{
            margin: 0 0 10px 0;
            color: #2c3e50;
        }}
        .stat-value {{
            font-size: 2em;
            font-weight: bold;
            color: #e74c3c;
        }}
        .vulnerability {{
            background: white;
            padding: 15px;
            margin-bottom: 15px;
            border-radius: 5px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            border-left: 4px solid #e74c3c;
        }}
        .vulnerability.critical {{ border-left-color: #c0392b; }}
        .vulnerability.high {{ border-left-color: #e67e22; }}
        .vulnerability.medium {{ border-left-color: #f39c12; }}
        .vulnerability.low {{ border-left-color: #95a5a6; }}
        .vuln-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        .vuln-id {{
            font-weight: bold;
            color: #2c3e50;
        }}
        .severity-badge {{
            padding: 5px 10px;
            border-radius: 3px;
            color: white;
            font-size: 0.9em;
        }}
        .severity-critical {{ background-color: #c0392b; }}
        .severity-high {{ background-color: #e67e22; }}
        .severity-medium {{ background-color: #f39c12; }}
        .severity-low {{ background-color: #95a5a6; }}
        .code-snippet {{
            background: #f8f9fa;
            padding: 10px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
            overflow-x: auto;
            margin: 10px 0;
        }}
        .metadata {{
            color: #7f8c8d;
            font-size: 0.9em;
            margin-top: 10px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Hybrid SAST Vulnerability Report</h1>
        <p>Generated: {timestamp}</p>
    </div>
    
    <div class="stats">
        <div class="stat-card">
            <h3>Total Vulnerabilities</h3>
            <div class="stat-value">{len(vulnerabilities)}</div>
        </div>
        <div class="stat-card">
            <h3>Critical</h3>
            <div class="stat-value">{severity_counts.get('CRITICAL', 0)}</div>
        </div>
        <div class="stat-card">
            <h3>High</h3>
            <div class="stat-value">{severity_counts.get('HIGH', 0)}</div>
        </div>
        <div class="stat-card">
            <h3>Medium</h3>
            <div class="stat-value">{severity_counts.get('MEDIUM', 0)}</div>
        </div>
        <div class="stat-card">
            <h3>Low</h3>
            <div class="stat-value">{severity_counts.get('LOW', 0)}</div>
        </div>
    </div>
    
    <h2>Vulnerabilities</h2>
    {self._build_vulnerability_list(vulnerabilities)}
</body>
</html>
"""
        return html
    
    def _count_by_severity(self, vulnerabilities: List[Vulnerability]) -> dict:
        """Count vulnerabilities by severity."""
        counts = {}
        for vuln in vulnerabilities:
            severity = vuln.severity.value
            counts[severity] = counts.get(severity, 0) + 1
        return counts
    
    def _build_vulnerability_list(self, vulnerabilities: List[Vulnerability]) -> str:
        """Build HTML list of vulnerabilities."""
        html_parts = []
        
        for vuln in vulnerabilities:
            severity_class = vuln.severity.value.lower()
            code_snippet = self._escape_html(vuln.vulnerable_code_snippet or "N/A")
            
            html = f"""
    <div class="vulnerability {severity_class}">
        <div class="vuln-header">
            <span class="vuln-id">{vuln.vulnerability_id}</span>
            <span class="severity-badge severity-{severity_class}">{vuln.severity.value}</span>
        </div>
        <p><strong>File:</strong> {vuln.file_path}:{vuln.line_number}</p>
        {f'<p><strong>Function:</strong> {vuln.function_name}</p>' if vuln.function_name else ''}
        {f'<p><strong>CWE:</strong> {vuln.cwe_id} - {vuln.cwe_name}</p>' if vuln.cwe_id else ''}
        <div class="code-snippet">{code_snippet}</div>
        {f'<p><strong>LLM Reasoning:</strong> {self._escape_html(vuln.llm_reasoning or "")}</p>' if vuln.llm_reasoning else ''}
        <div class="metadata">
            <strong>Tools:</strong> {', '.join([tool.value for tool in vuln.source_tools])} |
            <strong>Confidence:</strong> {vuln.confidence_score:.2f} |
            <strong>Exploitability:</strong> {vuln.exploitability.value}
        </div>
    </div>
"""
            html_parts.append(html)
        
        return "\n".join(html_parts)
    
    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters."""
        return (text
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#x27;"))

