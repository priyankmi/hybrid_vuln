"""
AST (Abstract Syntax Tree) parser for language-specific parsing.
"""
from pathlib import Path
from typing import Optional, Dict, Any, List
import ast
import javalang
import subprocess
import json


class ASTParser:
    """Language-specific AST parsing."""
    
    def __init__(self, source_path: Path):
        self.source_path = Path(source_path)
    
    def parse_file(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """Parse a file and return AST representation."""
        lang = self._detect_language(file_path)
        
        if lang == "python":
            return self._parse_python(file_path)
        elif lang == "java":
            return self._parse_java(file_path)
        elif lang in ["c", "cpp"]:
            return self._parse_c_cpp(file_path)
        elif lang == "csharp":
            return self._parse_csharp(file_path)
        elif lang == "php":
            return self._parse_php(file_path)
        
        return None
    
    def find_function_at_line(self, file_path: Path, line_number: int) -> Optional[str]:
        """Find function name at a specific line number."""
        ast_data = self.parse_file(file_path)
        if not ast_data:
            return None
        
        # Traverse AST to find function at line
        return self._find_function_in_ast(ast_data, line_number)
    
    def _detect_language(self, file_path: Path) -> Optional[str]:
        """Detect programming language from file extension."""
        ext = file_path.suffix.lower()
        lang_map = {
            ".py": "python",
            ".java": "java",
            ".c": "c",
            ".cpp": "cpp",
            ".cxx": "cpp",
            ".cc": "cpp",
            ".cs": "csharp",
            ".php": "php"
        }
        return lang_map.get(ext)
    
    def _parse_python(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """Parse Python file using ast module."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            tree = ast.parse(content, filename=str(file_path))
            
            # Convert AST to dict representation
            return {
                "type": "python",
                "tree": self._ast_to_dict(tree),
                "functions": self._extract_python_functions(tree)
            }
        except Exception:
            return None
    
    def _parse_java(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """Parse Java file using javalang."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            tree = javalang.parse.parse(content)
            
            return {
                "type": "java",
                "tree": tree,
                "functions": self._extract_java_functions(tree)
            }
        except Exception:
            return None
    
    def _parse_c_cpp(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """Parse C/C++ file (requires external tool like clang)."""
        # For C/C++, we'd typically use clang or similar
        # This is a placeholder
        return None
    
    def _parse_csharp(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """Parse C# file (requires external tool)."""
        # Placeholder
        return None
    
    def _parse_php(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """Parse PHP file (requires external tool)."""
        # Placeholder
        return None
    
    def _ast_to_dict(self, node: ast.AST) -> Dict[str, Any]:
        """Convert Python AST node to dictionary."""
        if isinstance(node, ast.AST):
            result = {"type": type(node).__name__}
            for field, value in ast.iter_fields(node):
                if isinstance(value, list):
                    result[field] = [self._ast_to_dict(item) for item in value]
                elif isinstance(value, ast.AST):
                    result[field] = self._ast_to_dict(value)
                else:
                    result[field] = value
            return result
        return node
    
    def _extract_python_functions(self, tree: ast.AST) -> List[Dict[str, Any]]:
        """Extract function definitions from Python AST."""
        functions = []
        
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                functions.append({
                    "name": node.name,
                    "line": node.lineno,
                    "end_line": getattr(node, 'end_lineno', node.lineno)
                })
        
        return functions
    
    def _extract_java_functions(self, tree) -> List[Dict[str, Any]]:
        """Extract method definitions from Java AST."""
        functions = []
        
        for path, node in tree:
            if isinstance(node, javalang.tree.MethodDeclaration):
                functions.append({
                    "name": node.name,
                    "line": node.position.line if hasattr(node.position, 'line') else None
                })
        
        return functions
    
    def _find_function_in_ast(self, ast_data: Dict[str, Any], line_number: int) -> Optional[str]:
        """Find function name at a specific line number."""
        functions = ast_data.get("functions", [])
        
        for func in functions:
            func_line = func.get("line")
            func_end = func.get("end_line", func_line)
            
            if func_line and func_line <= line_number <= func_end:
                return func.get("name")
        
        return None

