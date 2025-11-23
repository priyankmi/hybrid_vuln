FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    wget \
    unzip \
    curl \
    git \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Install CodeQL
RUN CODEQL_VERSION="v2.14.5" && \
    mkdir -p /opt/codeql && \
    cd /opt/codeql && \
    wget "https://github.com/github/codeql-cli-binaries/releases/download/${CODEQL_VERSION}/codeql-bundle-linux64.tar.gz" && \
    tar -xzf "codeql-bundle-linux64.tar.gz" && \
    rm "codeql-bundle-linux64.tar.gz" && \
    chmod +x codeql/codeql

ENV PATH="/opt/codeql/codeql:${PATH}"

# Install Semgrep
RUN pip3 install --no-cache-dir semgrep

# Install SonarQube Scanner
RUN SONAR_VERSION="5.0.1.3006" && \
    mkdir -p /opt/sonar-scanner && \
    cd /opt/sonar-scanner && \
    wget "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_VERSION}-linux.zip" && \
    unzip "sonar-scanner-cli-${SONAR_VERSION}-linux.zip" && \
    rm "sonar-scanner-cli-${SONAR_VERSION}-linux.zip" && \
    chmod +x sonar-scanner-${SONAR_VERSION}-linux/bin/sonar-scanner

ENV PATH="/opt/sonar-scanner/sonar-scanner-${SONAR_VERSION}-linux/bin:${PATH}"

# Set working directory
WORKDIR /app

# Copy project files
COPY requirements.txt .
COPY pyproject.toml .
RUN pip3 install --no-cache-dir -r requirements.txt

# Copy source code
COPY . .

# Create necessary directories
RUN mkdir -p reports scan-results data/models

# Set Python path
ENV PYTHONPATH="/app:${PYTHONPATH}"

# Default command
CMD ["python3", "scripts/run_analysis.py", "--help"]

