"""
Utility functions for Bug Bounty AI
"""

import json
import os
from datetime import datetime
from typing import Dict, Any


def print_banner():
    """Print the Bug Bounty AI banner"""
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🏴‍☠️  BUG BOUNTY AI - Automated Security Testing  🏴‍☠️        ║
║                                                               ║
║   Version: 1.0.0                                              ║
║   Author: brainlabors-dot                                     ║
║                                                               ║
║   ⚠️  Use responsibly and only on authorized targets!         ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def load_config(config_path: str = "config.json") -> Dict[str, Any]:
    """
    Load configuration file
    
    Args:
        config_path: Path to config file
        
    Returns:
        Configuration dictionary
    """
    default_config = {
        "target": "",
        "threads": 10,
        "timeout": 10,
        "delay": 0.5,
        "scan_options": {
            "subdomain_enum": True,
            "port_scan": True,
            "tech_fingerprint": True,
            "vuln_scan": True,
        },
        "output": {
            "format": "markdown",
            "directory": "reports",
        }
    }
    
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r') as f:
                config = json.load(f)
                # Merge with defaults
                for key, value in default_config.items():
                    if key not in config:
                        config[key] = value
                return config
        except Exception as e:
            print(f"[-] Error loading config: {e}")
            return default_config
    
    return default_config


def save_results(results: Dict, output_dir: str = "reports", filename: str = None):
    """
    Save scan results to file
    
    Args:
        results: Results dictionary
        output_dir: Output directory
        filename: Output filename (auto-generated if None)
    """
    # Create output directory
    os.makedirs(output_dir, exist_ok=True)
    
    # Generate filename
    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = results.get('target', 'unknown').replace('.', '_')
        filename = f"{target}_{timestamp}.json"
    
    filepath = os.path.join(output_dir, filename)
    
    try:
        with open(filepath, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        print(f"[+] Results saved to {filepath}")
        return filepath
    except Exception as e:
        print(f"[-] Error saving results: {e}")
        return None


def format_scan_summary(results: Dict) -> str:
    """
    Format scan results as summary
    
    Args:
        results: Scan results
        
    Returns:
        Formatted summary string
    """
    summary = f"""
{'='*60}
SCAN SUMMARY
{'='*60}

Target: {results.get('target', 'Unknown')}
Scan Date: {results.get('scan_date', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}

📊 Statistics:
- Subdomains Found: {len(results.get('subdomains', []))}
- Technologies Detected: {len(set(results.get('technologies', [])))}
- Open Ports: {len(results.get('open_ports', []))}
- Vulnerabilities: {len(results.get('vulnerabilities', []))}

🔍 Subdomains:
{chr(10).join(f'  - {sub}' for sub in results.get('subdomains', [])[:10])}

🛠️ Technologies:
{chr(10).join(f'  - {tech}' for tech in set(results.get('technologies', [])))}

🔓 Open Ports:
{chr(10).join(f'  - {port}' for port in results.get('open_ports', []))}

⚠️ Vulnerabilities:
{chr(10).join(f'  - [{v.get("severity", "Unknown")}] {v.get("type", "Unknown")}' for v in results.get('vulnerabilities', []))}

{'='*60}
"""
    return summary


def validate_url(url: str) -> bool:
    """
    Validate URL format
    
    Args:
        url: URL to validate
        
    Returns:
        True if valid, False otherwise
    """
    from urllib.parse import urlparse
    
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except:
        return False


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename for safe file system usage
    
    Args:
        filename: Filename to sanitize
        
    Returns:
        Sanitized filename
    """
    # Remove or replace invalid characters
    invalid_chars = '<>:"/\\|?*'
    for char in invalid_chars:
        filename = filename.replace(char, '_')
    
    # Limit length
    if len(filename) > 255:
        filename = filename[:255]
    
    return filename


def calculate_risk_score(vulnerabilities: list) -> Dict:
    """
    Calculate overall risk score based on vulnerabilities
    
    Args:
        vulnerabilities: List of vulnerability dictionaries
        
    Returns:
        Risk score breakdown
    """
    severity_weights = {
        'Critical': 10,
        'High': 7,
        'Medium': 4,
        'Low': 1,
        'Informational': 0,
    }
    
    scores = []
    for vuln in vulnerabilities:
        severity = vuln.get('severity', 'Medium')
        score = severity_weights.get(severity, 0)
        scores.append(score)
    
    if not scores:
        return {'total_score': 0, 'average': 0, 'risk_level': 'Low'}
    
    total = sum(scores)
    average = total / len(scores)
    
    # Determine risk level
    if average >= 7:
        risk_level = 'Critical'
    elif average >= 4:
        risk_level = 'High'
    elif average >= 2:
        risk_level = 'Medium'
    else:
        risk_level = 'Low'
    
    return {
        'total_score': total,
        'average': average,
        'risk_level': risk_level,
        'vulnerability_count': len(vulnerabilities),
        'severity_breakdown': {
            'Critical': len([v for v in vulnerabilities if v.get('severity') == 'Critical']),
            'High': len([v for v in vulnerabilities if v.get('severity') == 'High']),
            'Medium': len([v for v in vulnerabilities if v.get('severity') == 'Medium']),
            'Low': len([v for v in vulnerabilities if v.get('severity') == 'Low']),
        }
    }
