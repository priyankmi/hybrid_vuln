"""
CWE (Common Weakness Enumeration) database for lookups.
"""
import json
from pathlib import Path
from typing import Dict, Optional, Any


class CWEDatabase:
    """CWE database for looking up CWE definitions."""
    
    def __init__(self, database_path: Optional[Path] = None):
        if database_path is None:
            database_path = Path(__file__).parent.parent.parent / "data" / "cwe_database.json"
        
        self.database_path = database_path
        self._cwe_data: Dict[str, Dict[str, Any]] = {}
        self._load_database()
    
    def _load_database(self):
        """Load CWE database from JSON file."""
        if self.database_path.exists():
            with open(self.database_path, 'r', encoding='utf-8') as f:
                self._cwe_data = json.load(f)
        else:
            # Initialize with empty database
            self._cwe_data = {}
    
    def get_cwe(self, cwe_id: str) -> Optional[Dict[str, Any]]:
        """Get CWE information by ID."""
        # Normalize CWE ID (e.g., "CWE-79" or "79" -> "CWE-79")
        normalized_id = self._normalize_cwe_id(cwe_id)
        return self._cwe_data.get(normalized_id)
    
    def get_cwe_name(self, cwe_id: str) -> Optional[str]:
        """Get CWE name by ID."""
        cwe = self.get_cwe(cwe_id)
        return cwe.get("name") if cwe else None
    
    def get_cwe_description(self, cwe_id: str) -> Optional[str]:
        """Get CWE description by ID."""
        cwe = self.get_cwe(cwe_id)
        return cwe.get("description") if cwe else None
    
    def enrich_vulnerability(self, cwe_id: Optional[str]) -> Dict[str, Optional[str]]:
        """Enrich vulnerability with CWE information."""
        if not cwe_id:
            return {
                "cwe_id": None,
                "cwe_name": None,
                "cwe_description": None
            }
        
        cwe = self.get_cwe(cwe_id)
        if cwe:
            return {
                "cwe_id": cwe_id,
                "cwe_name": cwe.get("name"),
                "cwe_description": cwe.get("description")
            }
        
        return {
            "cwe_id": cwe_id,
            "cwe_name": None,
            "cwe_description": None
        }
    
    def _normalize_cwe_id(self, cwe_id: str) -> str:
        """Normalize CWE ID format."""
        cwe_id = str(cwe_id).strip().upper()
        
        # Remove "CWE-" prefix if present, then add it back
        if cwe_id.startswith("CWE-"):
            return cwe_id
        elif cwe_id.isdigit():
            return f"CWE-{cwe_id}"
        else:
            return cwe_id
    
    def add_cwe(self, cwe_id: str, name: str, description: str):
        """Add or update a CWE entry."""
        normalized_id = self._normalize_cwe_id(cwe_id)
        self._cwe_data[normalized_id] = {
            "id": normalized_id,
            "name": name,
            "description": description
        }
    
    def save(self):
        """Save CWE database to file."""
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.database_path, 'w', encoding='utf-8') as f:
            json.dump(self._cwe_data, f, indent=2, ensure_ascii=False)

