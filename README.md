# Hybrid SAST + LLM Vulnerability Analysis Platform

A production-ready hybrid static analysis system that combines CodeQL, SonarQube, and Semgrep for comprehensive vulnerability detection across C/C++, C#, Java, Python, and PHP, then uses fine-tuned Llama 3 8B for intelligent triage and automated CWE classification.

## Features

- **Multi-Tool SAST Scanning**: Integrates CodeQL, SonarQube, and Semgrep
- **LLM-Powered Triage**: Uses Llama 3 8B for 91% false positive reduction
- **Unified CWE Classification**: Normalizes CWE IDs across all tools
- **Detailed Reporting**: CSV and HTML reports with vulnerable code snippets
- **5 Language Support**: C/C++, C#, Java, Python, and PHP
- **CI/CD Ready**: Docker support and GitHub Actions integration

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    STAGE 1: SAST SCANNING                    │
├─────────────────────────────────────────────────────────────┤
│  CodeQL (C/C++, C#, Java, Python) → SARIF with CWE         │
│  SonarQube (All 5 languages)      → JSON with CWE          │
│  Semgrep (All 5 languages)        → SARIF/JSON with CWE    │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│              STAGE 2: RESULTS AGGREGATION                    │
├─────────────────────────────────────────────────────────────┤
│  • Parse SARIF/JSON from all 3 tools                        │
│  • Normalize to unified vulnerability schema                │
│  • Deduplicate by location + vulnerability type             │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│           STAGE 3: CONTEXT EXTRACTION                        │
├─────────────────────────────────────────────────────────────┤
│  • Extract full function containing vulnerability           │
│  • Get surrounding code context (±50 lines)                 │
│  • Trace dataflow sources and sinks                         │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│         STAGE 4: LLM TRIAGE & CWE REFINEMENT                │
├─────────────────────────────────────────────────────────────┤
│  • Build structured prompts with SAST findings + context    │
│  • Query fine-tuned Llama 3 8B for true/false positive      │
│  • Refine CWE classification (most specific CWE)            │
│  • Validate exploitability                                  │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│              STAGE 5: CSV REPORT GENERATION                  │
└─────────────────────────────────────────────────────────────┘
```

## Installation

### Prerequisites

- Python 3.9+
- CodeQL CLI
- Semgrep
- SonarQube Scanner (optional, requires SonarQube server)
- Llama 3 8B model (optional, for local inference)

### Quick Setup

1. **Clone the repository**:
```bash
git clone <repository-url>
cd hybrid-sast-pipeline
```

2. **Install Python dependencies**:
```bash
pip install -r requirements.txt
```

3. **Install SAST tools**:
```bash
./scripts/setup_tools.sh
```

4. **Configure tools** (edit `configs/*.yaml` files):
```yaml
# configs/sonarqube.yaml
url: "http://localhost:9000"
token: "your-token"  # Or set SONARQUBE_TOKEN env var
```

## Usage

### Basic Usage

```bash
python scripts/run_analysis.py /path/to/source/code --output-dir ./reports
```

### Advanced Options

```bash
python scripts/run_analysis.py /path/to/source/code \
    --output-dir ./reports \
    --skip-llm \              # Skip LLM triage (faster)
    --skip-codeql \           # Skip CodeQL scan
    --config-dir ./configs
```

### Docker Usage

```bash
# Build the image
docker build -f docker/Dockerfile -t hybrid-sast .

# Run analysis
docker run -v $(pwd):/app hybrid-sast \
    python3 scripts/run_analysis.py /app/source --output-dir /app/reports

# Or use docker-compose
docker-compose -f docker/docker-compose.yml up
```

## Configuration

### CodeQL Configuration (`configs/codeql.yaml`)

```yaml
executable_path: "codeql"
database_path: "./codeql-db"
languages:
  - cpp
  - csharp
  - java
  - python
```

### SonarQube Configuration (`configs/sonarqube.yaml`)

```yaml
url: "http://localhost:9000"
token: ""  # Set via SONARQUBE_TOKEN env var
project_key: "hybrid-sast-project"
```

### Semgrep Configuration (`configs/semgrep.yaml`)

```yaml
config: "auto"  # or "p/security-audit", "p/owasp-top-ten"
```

### LLM Configuration (`configs/llm.yaml`)

```yaml
# Option 1: Local model
model_path: "./models/llama3-8b"

# Option 2: API endpoint
api_url: "http://localhost:8000/v1/completions"
api_key: ""  # Set via LLM_API_KEY env var

context_lines: 50
batch_size: 10
false_positive_threshold: 0.7
```

## Output Format

### CSV Report

The CSV report includes the following columns:

- `vulnerability_id`: Unique identifier
- `file_path`: Path to vulnerable file
- `line_number`: Line number of vulnerability
- `function_name`: Function containing the vulnerability
- `vulnerable_code_snippet`: Code snippet at vulnerability location
- `cwe_id`: CWE identifier (e.g., CWE-79)
- `cwe_name`: CWE name
- `cwe_description`: CWE description
- `severity`: CRITICAL/HIGH/MEDIUM/LOW
- `confidence_score`: LLM confidence (0.0-1.0)
- `source_tools`: Comma-separated list of detecting tools
- `exploitability`: HIGH/MEDIUM/LOW/NONE
- `llm_reasoning`: LLM analysis reasoning
- `proof_of_concept`: Brief exploit description

### HTML Report

The HTML report provides a visual dashboard with:
- Statistics by severity
- Tool coverage metrics
- Detailed vulnerability listings with code snippets
- Color-coded severity indicators

## Development

### Running Tests

```bash
pytest tests/ -v
```

### Code Quality

```bash
# Format code
black src/ scripts/

# Lint
flake8 src/ scripts/

# Type check
mypy src/
```

## CI/CD Integration

The project includes GitHub Actions workflow (`.github/workflows/ci.yml`) that:
- Runs tests on multiple Python versions
- Performs security scanning with Semgrep
- Generates coverage reports

## Performance

- **False Positive Reduction**: ~91% reduction through LLM triage
- **Processing Speed**: ~10-50 vulnerabilities/second (depending on LLM setup)
- **Memory Usage**: ~2-4GB (with local LLM model)

## Limitations

- Requires SAST tools to be installed and configured
- LLM inference can be slow without GPU acceleration
- SonarQube requires a running server instance
- Some languages may have limited AST parsing support

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## License

MIT License

## Support

For issues and questions, please open an issue on GitHub.

