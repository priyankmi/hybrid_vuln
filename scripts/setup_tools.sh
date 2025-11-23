#!/bin/bash
# Setup script for installing SAST tools

set -e

echo "Hybrid SAST Pipeline - Tool Setup"
echo "=================================="

# Check if running on macOS or Linux
if [[ "$OSTYPE" == "darwin"* ]]; then
    OS="macos"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    OS="linux"
else
    echo "Unsupported OS: $OSTYPE"
    exit 1
fi

# Install CodeQL
echo ""
echo "Installing CodeQL..."
if ! command -v codeql &> /dev/null; then
    echo "CodeQL not found. Installing..."
    
    if [ "$OS" == "macos" ]; then
        brew install codeql
    else
        # Linux installation
        CODEQL_VERSION="v2.14.5"
        CODEQL_DIR="$HOME/codeql-home"
        mkdir -p "$CODEQL_DIR"
        cd "$CODEQL_DIR"
        
        wget "https://github.com/github/codeql-cli-binaries/releases/download/${CODEQL_VERSION}/codeql-bundle-${OS}64.tar.gz"
        tar -xzf "codeql-bundle-${OS}64.tar.gz"
        
        export PATH="$CODEQL_DIR/codeql:$PATH"
        echo "export PATH=\"$CODEQL_DIR/codeql:\$PATH\"" >> ~/.bashrc
    fi
    
    echo "CodeQL installed successfully"
else
    echo "CodeQL is already installed"
fi

# Install Semgrep
echo ""
echo "Installing Semgrep..."
if ! command -v semgrep &> /dev/null; then
    echo "Semgrep not found. Installing..."
    pip3 install semgrep
    echo "Semgrep installed successfully"
else
    echo "Semgrep is already installed"
fi

# Install SonarQube Scanner
echo ""
echo "Installing SonarQube Scanner..."
if ! command -v sonar-scanner &> /dev/null; then
    echo "SonarQube Scanner not found. Installing..."
    
    if [ "$OS" == "macos" ]; then
        brew install sonar-scanner
    else
        # Linux installation
        SONAR_VERSION="5.0.1.3006"
        SONAR_DIR="$HOME/sonar-scanner"
        mkdir -p "$SONAR_DIR"
        cd "$SONAR_DIR"
        
        wget "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_VERSION}-linux.zip"
        unzip "sonar-scanner-cli-${SONAR_VERSION}-linux.zip"
        
        export PATH="$SONAR_DIR/sonar-scanner-${SONAR_VERSION}-linux/bin:$PATH"
        echo "export PATH=\"$SONAR_DIR/sonar-scanner-${SONAR_VERSION}-linux/bin:\$PATH\"" >> ~/.bashrc
    fi
    
    echo "SonarQube Scanner installed successfully"
else
    echo "SonarQube Scanner is already installed"
fi

# Verify installations
echo ""
echo "Verifying installations..."
echo "=========================="

if command -v codeql &> /dev/null; then
    echo "✓ CodeQL: $(codeql version --format=json | grep version | head -1)"
else
    echo "✗ CodeQL: Not found"
fi

if command -v semgrep &> /dev/null; then
    echo "✓ Semgrep: $(semgrep --version)"
else
    echo "✗ Semgrep: Not found"
fi

if command -v sonar-scanner &> /dev/null; then
    echo "✓ SonarQube Scanner: $(sonar-scanner --version)"
else
    echo "✗ SonarQube Scanner: Not found"
fi

echo ""
echo "Setup complete!"
echo ""
echo "Note: For SonarQube, you'll need to:"
echo "  1. Start a SonarQube server (or use SonarCloud)"
echo "  2. Set SONARQUBE_TOKEN environment variable"
echo ""
echo "For LLM, you can either:"
echo "  1. Download Llama 3 8B model to ./models/llama3-8b"
echo "  2. Or configure an API endpoint in configs/llm.yaml"

