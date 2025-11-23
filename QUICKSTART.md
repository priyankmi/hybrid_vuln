# Quick Start Guide

## Installation Steps

1. **Install Python dependencies**:
```bash
pip install -r requirements.txt
```

2. **Install SAST tools** (choose one or all):
```bash
# Run the setup script
./scripts/setup_tools.sh

# Or install manually:
# CodeQL: https://codeql.github.com/docs/codeql-cli/
# Semgrep: pip install semgrep
# SonarQube: https://docs.sonarqube.org/latest/analysis/scan/sonarscanner/
```

3. **Configure tools** (edit `configs/*.yaml` files):
   - Set SonarQube URL and token (or use `SONARQUBE_TOKEN` env var)
   - Adjust CodeQL database path if needed
   - Configure LLM (local model or API endpoint)

## Running Analysis

### Basic Usage
```bash
python scripts/run_analysis.py /path/to/your/source/code --output-dir ./reports
```

### With Docker
```bash
docker build -f docker/Dockerfile -t hybrid-sast .
docker run -v $(pwd):/app hybrid-sast \
    python3 scripts/run_analysis.py /app/source --output-dir /app/reports
```

## Output Files

After running analysis, you'll find:
- `reports/vulnerabilities.csv` - Detailed CSV report
- `reports/vulnerabilities.html` - Visual HTML dashboard
- `scan-results/` - Raw scan outputs from each tool

## Example Workflow

1. **Prepare your code**:
```bash
mkdir test-project
cd test-project
# Add your source code files
```

2. **Run analysis**:
```bash
python scripts/run_analysis.py . --output-dir ./reports
```

3. **Review results**:
```bash
# View CSV
cat reports/vulnerabilities.csv

# View HTML (open in browser)
open reports/vulnerabilities.html
```

## Troubleshooting

### CodeQL not found
- Install CodeQL CLI and ensure it's in PATH
- Or set `executable_path` in `configs/codeql.yaml`

### SonarQube connection failed
- Ensure SonarQube server is running
- Set `SONARQUBE_TOKEN` environment variable
- Or configure token in `configs/sonarqube.yaml`

### LLM inference slow
- Use GPU-accelerated inference if available
- Or use API endpoint instead of local model
- Reduce `batch_size` in `configs/llm.yaml`

### No vulnerabilities found
- Check that source code contains actual vulnerabilities
- Verify SAST tools are properly configured
- Review scan logs in `scan-results/` directory

## Next Steps

- Customize prompt templates in `data/prompt_templates/`
- Add more CWE definitions to `data/cwe_database.json`
- Fine-tune LLM model using `scripts/fine_tune_llama.py`
- Integrate into CI/CD pipeline (see `.github/workflows/ci.yml`)

