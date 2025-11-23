"""
Code context extraction for vulnerability analysis.
"""
from pathlib import Path
from typing import Optional, List, Tuple
import re

from ..core.models import Vulnerability
from ..core.config import Config


class CodeExtractor:
    """Extracts code context around vulnerabilities."""
    
    def __init__(self, config: Config, source_path: Path):
        self.config = config
        self.source_path = Path(source_path)
        self.context_lines = config.context_lines
    
    def extract_context(self, vulnerability: Vulnerability) -> Vulnerability:
        """Extract code context for a vulnerability."""
        file_path = self.source_path / vulnerability.file_path
        
        if not file_path.exists():
            return vulnerability
        
        try:
            # Read file content
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            # Extract surrounding context
            context_code = self._extract_surrounding_context(
                lines,
                vulnerability.line_number,
                self.context_lines
            )
            
            # Extract function containing the vulnerability
            function_name, function_code = self._extract_function(
                lines,
                vulnerability.line_number,
                file_path.suffix
            )
            
            # Extract code snippet at the vulnerability location
            code_snippet = self._extract_code_snippet(
                lines,
                vulnerability.line_number
            )
            
            # Update vulnerability with extracted context
            vulnerability.context_code = context_code
            vulnerability.function_name = function_name or vulnerability.function_name
            vulnerability.vulnerable_code_snippet = code_snippet or vulnerability.vulnerable_code_snippet
            
        except Exception as e:
            # If extraction fails, continue without context
            pass
        
        return vulnerability
    
    def _extract_surrounding_context(
        self,
        lines: List[str],
        line_number: int,
        context_lines: int
    ) -> str:
        """Extract surrounding code context."""
        start_line = max(0, line_number - context_lines - 1)
        end_line = min(len(lines), line_number + context_lines)
        
        context = lines[start_line:end_line]
        return "".join(context)
    
    def _extract_code_snippet(
        self,
        lines: List[str],
        line_number: int,
        snippet_lines: int = 5
    ) -> str:
        """Extract code snippet at the vulnerability location."""
        start_line = max(0, line_number - snippet_lines - 1)
        end_line = min(len(lines), line_number + snippet_lines)
        
        snippet = lines[start_line:end_line]
        return "".join(snippet)
    
    def _extract_function(
        self,
        lines: List[str],
        line_number: int,
        file_extension: str
    ) -> Tuple[Optional[str], Optional[str]]:
        """Extract function containing the vulnerability."""
        # This is a simplified implementation
        # For production, use ASTParser for language-specific parsing
        
        # Try to find function definition before the vulnerability line
        function_start = None
        function_name = None
        
        # Look backwards for function definition
        for i in range(line_number - 1, -1, -1):
            line = lines[i].strip()
            
            # Pattern matching for common function definitions
            patterns = [
                r'^\s*(?:public|private|protected)?\s*(?:static)?\s*\w+\s+(\w+)\s*\(',
                r'^\s*def\s+(\w+)\s*\(',
                r'^\s*function\s+(\w+)\s*\(',
                r'^\s*(\w+)\s*:\s*function\s*\(',
            ]
            
            for pattern in patterns:
                match = re.search(pattern, line)
                if match:
                    function_name = match.group(1)
                    function_start = i
                    break
            
            if function_start is not None:
                break
        
        if function_start is None:
            return None, None
        
        # Find function end (simplified - looks for closing brace)
        function_end = line_number
        brace_count = 0
        in_function = False
        
        for i in range(function_start, len(lines)):
            line = lines[i]
            brace_count += line.count('{') - line.count('}')
            
            if brace_count > 0:
                in_function = True
            elif in_function and brace_count == 0:
                function_end = i + 1
                break
        
        # Extract function code
        function_code = "".join(lines[function_start:function_end])
        
        return function_name, function_code

