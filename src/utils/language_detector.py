"""
Language detection utilities.
"""
from pathlib import Path
from typing import List, Optional


SUPPORTED_LANGUAGES = {
    "c": [".c", ".h"],
    "cpp": [".cpp", ".cxx", ".cc", ".c++", ".hpp", ".h"],
    "csharp": [".cs"],
    "java": [".java"],
    "python": [".py", ".pyw"],
    "php": [".php", ".php3", ".php4", ".php5", ".phtml"]
}


def detect_language(file_path: Path) -> Optional[str]:
    """Detect programming language from file extension."""
    suffix = file_path.suffix.lower()
    
    for lang, extensions in SUPPORTED_LANGUAGES.items():
        if suffix in extensions:
            return lang
    
    return None


def detect_languages_in_directory(directory: Path) -> List[str]:
    """Detect all languages present in a directory."""
    detected = set()
    
    for file_path in directory.rglob("*"):
        if file_path.is_file():
            lang = detect_language(file_path)
            if lang:
                detected.add(lang)
    
    return sorted(list(detected))

