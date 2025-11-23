"""
SARIF (Static Analysis Results Interchange Format) parser.
"""
import json
from pathlib import Path
from typing import Dict, Any, List


def parse_sarif_file(file_path: Path) -> Dict[str, Any]:
    """Parse a SARIF file and return structured data."""
    with open(file_path, 'r', encoding='utf-8') as f:
        return json.load(f)


def extract_cwe_from_sarif(sarif_data: Dict[str, Any]) -> Dict[str, str]:
    """Extract CWE mappings from SARIF rules."""
    cwe_map = {}
    
    for run in sarif_data.get("runs", []):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        for rule in rules:
            rule_id = rule.get("id", "")
            properties = rule.get("properties", {})
            
            # Extract CWE from various possible locations
            cwe = None
            if "cwe" in properties:
                cwe_list = properties["cwe"]
                if isinstance(cwe_list, list) and cwe_list:
                    cwe = cwe_list[0]
                elif isinstance(cwe_list, str):
                    cwe = cwe_list
            
            if cwe:
                cwe_map[rule_id] = cwe
    
    return cwe_map


def extract_locations_from_sarif(sarif_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract all locations from SARIF results."""
    locations = []
    
    for run in sarif_data.get("runs", []):
        for result in run.get("results", []):
            for location in result.get("locations", []):
                locations.append(location)
    
    return locations

