"""
Configuration management for the hybrid SAST pipeline.
"""
import os
from pathlib import Path
from typing import Dict, Any, Optional
import yaml


class Config:
    """Central configuration manager."""
    
    def __init__(self, config_dir: Optional[Path] = None):
        self.config_dir = config_dir or Path(__file__).parent.parent.parent / "configs"
        self._configs: Dict[str, Dict[str, Any]] = {}
        self._load_configs()
    
    def _load_configs(self):
        """Load all configuration files."""
        config_files = {
            "codeql": "codeql.yaml",
            "sonarqube": "sonarqube.yaml",
            "semgrep": "semgrep.yaml",
            "llm": "llm.yaml"
        }
        
        for key, filename in config_files.items():
            config_path = self.config_dir / filename
            if config_path.exists():
                with open(config_path, 'r') as f:
                    self._configs[key] = yaml.safe_load(f) or {}
            else:
                self._configs[key] = {}
    
    def get(self, tool: str, key: str, default: Any = None) -> Any:
        """Get a configuration value."""
        return self._configs.get(tool, {}).get(key, default)
    
    def get_tool_config(self, tool: str) -> Dict[str, Any]:
        """Get full configuration for a tool."""
        return self._configs.get(tool, {})
    
    @property
    def codeql_path(self) -> str:
        """Get CodeQL executable path."""
        return self.get("codeql", "executable_path", "codeql")
    
    @property
    def codeql_database_path(self) -> str:
        """Get CodeQL database path."""
        return self.get("codeql", "database_path", "./codeql-db")
    
    @property
    def sonarqube_url(self) -> str:
        """Get SonarQube server URL."""
        return self.get("sonarqube", "url", "http://localhost:9000")
    
    @property
    def sonarqube_token(self) -> str:
        """Get SonarQube authentication token."""
        return os.getenv("SONARQUBE_TOKEN", self.get("sonarqube", "token", ""))
    
    @property
    def semgrep_config(self) -> str:
        """Get Semgrep configuration."""
        return self.get("semgrep", "config", "auto")
    
    @property
    def llm_model_path(self) -> str:
        """Get LLM model path."""
        return self.get("llm", "model_path", "./models/llama3-8b")
    
    @property
    def llm_api_url(self) -> Optional[str]:
        """Get LLM API URL if using API."""
        return self.get("llm", "api_url")
    
    @property
    def llm_api_key(self) -> Optional[str]:
        """Get LLM API key if using API."""
        return os.getenv("LLM_API_KEY", self.get("llm", "api_key"))
    
    @property
    def context_lines(self) -> int:
        """Get number of context lines to extract."""
        return self.get("llm", "context_lines", 50)
    
    @property
    def batch_size(self) -> int:
        """Get batch size for LLM processing."""
        return self.get("llm", "batch_size", 10)
    
    @property
    def false_positive_threshold(self) -> float:
        """Get false positive confidence threshold."""
        return self.get("llm", "false_positive_threshold", 0.7)

