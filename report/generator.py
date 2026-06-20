"""
Report Generator for Bug Bounty AI
Generates professional vulnerability reports for bug bounty submissions
"""

import json
from datetime import datetime
from typing import List, Dict, Optional
from dataclasses import dataclass


@dataclass
class VulnerabilityReport:
    """Complete vulnerability report"""
    title: str
    severity: str
    cvss_score: float
    cwe_id: str
    url: str
    parameter: str
    description: str
    impact: str
    steps_to_reproduce: List[str]
    proof_of_concept: str
    remediation: str
    references: List[str]


class ReportGenerator:
    """
    Generate professional bug bounty reports
    
    Usage:
        generator = ReportGenerator()
        report = generator.generate_report(vuln_data)
        markdown = generator.export_markdown(report)
    """
    
    def __init__(self):
        self.severity_templates = {
            'Critical': {
                'color': '🔴',
                'description': 'Critical vulnerabilities allow complete system compromise',
                'examples': ['Remote Code Execution', 'SQL Injection', 'Authentication Bypass'],
            },
            'High': {
                'color': '🟠',
                'description': 'High vulnerabilities allow significant data access or system impact',
                'examples': ['XSS', 'IDOR', 'Privilege Escalation'],
            },
            'Medium': {
                'color': '🟡',
                'description': 'Medium vulnerabilities require specific conditions to exploit',
                'examples': ['CSRF', 'Information Disclosure', 'Missing Headers'],
            },
            'Low': {
                'color': '🟢',
                'description': 'Low vulnerabilities have limited security impact',
                'examples': ['Missing Security Headers', 'Verbose Errors'],
            },
        }
    
    def generate_report(self, vuln_data: Dict) -> VulnerabilityReport:
        """
        Generate a complete vulnerability report
        
        Args:
            vuln_data: Dictionary with vulnerability information
            
        Returns:
            VulnerabilityReport object
        """
        # Extract data
        vuln_type = vuln_data.get('type', 'Unknown Vulnerability')
        url = vuln_data.get('url', '')
        parameter = vuln_data.get('parameter', 'N/A')
        payload = vuln_data.get('payload', '')
        evidence = vuln_data.get('evidence', '')
        
        # Generate title
        title = self._generate_title(vuln_type, url, parameter)
        
        # Determine severity
        severity = vuln_data.get('severity', 'Medium')
        cvss = vuln_data.get('cvss_score', 5.0)
        cwe = vuln_data.get('cwe_id', 'CWE-0')
        
        # Generate description
        description = self._generate_description(vuln_type, url, parameter)
        
        # Generate impact
        impact = self._generate_impact(vuln_type)
        
        # Generate steps to reproduce
        steps = self._generate_steps(url, parameter, payload)
        
        # Generate PoC
        poc = self._generate_poc(url, parameter, payload)
        
        # Generate remediation
        remediation = self._generate_remediation(vuln_type)
        
        # References
        references = self._get_references(vuln_type, cwe)
        
        return VulnerabilityReport(
            title=title,
            severity=severity,
            cvss_score=cvss,
            cwe_id=cwe,
            url=url,
            parameter=parameter,
            description=description,
            impact=impact,
            steps_to_reproduce=steps,
            proof_of_concept=poc,
            remediation=remediation,
            references=references,
        )
    
    def _generate_title(self, vuln_type: str, url: str, parameter: str) -> str:
        """Generate a descriptive title"""
        # Extract domain from URL
        try:
            domain = url.split('//')[1].split('/')[0]
        except:
            domain = url
        
        return f"{vuln_type} in {domain} via {parameter} parameter"
    
    def _generate_description(self, vuln_type: str, url: str, parameter: str) -> str:
        """Generate vulnerability description"""
        descriptions = {
            'SQL Injection': f"A SQL Injection vulnerability was discovered in the {parameter} parameter at {url}. This vulnerability allows an attacker to inject malicious SQL queries, potentially leading to unauthorized data access, data modification, or complete system compromise.",
            
            'Cross-Site Scripting (XSS)': f"A Cross-Site Scripting (XSS) vulnerability was found in the {parameter} parameter at {url}. This vulnerability allows an attacker to inject malicious scripts that execute in victims' browsers, potentially leading to session hijacking, credential theft, or account compromise.",
            
            'Server-Side Request Forgery (SSRF)': f"A Server-Side Request Forgery (SSRF) vulnerability was discovered at {url}. This vulnerability allows an attacker to make the server send requests to internal resources, potentially leading to cloud metadata access, internal network scanning, or file system access.",
            
            'Insecure Direct Object Reference (IDOR)': f"An Insecure Direct Object Reference (IDOR) vulnerability was found in the {parameter} parameter at {url}. This vulnerability allows an attacker to access unauthorized resources by manipulating object references.",
            
            'Command Injection': f"A Command Injection vulnerability was discovered in the {parameter} parameter at {url}. This vulnerability allows an attacker to execute arbitrary operating system commands, potentially leading to complete system compromise.",
            
            'Path Traversal / Local File Inclusion': f"A Path Traversal vulnerability was found in the {parameter} parameter at {url}. This vulnerability allows an attacker to access files outside the intended directory, potentially leading to sensitive file disclosure.",
        }
        
        return descriptions.get(vuln_type, f"A {vuln_type} vulnerability was discovered at {url} in the {parameter} parameter.")
    
    def _generate_impact(self, vuln_type: str) -> str:
        """Generate impact description"""
        impacts = {
            'SQL Injection': """The impact of this vulnerability includes:
- **Data Theft**: Access to sensitive user data, credentials, and business information
- **Data Modification**: Ability to modify or delete database records
- **Authentication Bypass**: Potential to bypass login mechanisms
- **Remote Code Execution**: In some cases, ability to execute system commands
- **Compliance Violations**: Potential violations of GDPR, PCI-DSS, HIPAA""",
            
            'Cross-Site Scripting (XSS)': """The impact of this vulnerability includes:
- **Session Hijacking**: Stealing user session cookies
- **Credential Theft**: Capturing login credentials
- **Account Takeover**: Taking control of user accounts
- **Malware Distribution**: Redirecting users to malicious sites
- **Defacement**: Modifying page content for victims""",
            
            'Server-Side Request Forgery (SSRF)': """The impact of this vulnerability includes:
- **Cloud Metadata Access**: Access to AWS/Azure/GCP metadata endpoints
- **Internal Network Scanning**: Mapping internal infrastructure
- **File System Access**: Reading sensitive files
- **Service Discovery**: Identifying internal services
- **Remote Code Execution**: In some configurations""",
            
            'Insecure Direct Object Reference (IDOR)': """The impact of this vulnerability includes:
- **Unauthorized Data Access**: Viewing other users' data
- **Privilege Escalation**: Accessing admin functionality
- **Data Modification**: Modifying other users' records
- **Privacy Violations**: Exposure of sensitive information""",
            
            'Command Injection': """The impact of this vulnerability includes:
- **Remote Code Execution**: Complete system compromise
- **Data Theft**: Access to all system data
- **Lateral Movement**: Pivoting to other systems
- **Backdoor Installation**: Persistent access
- **Ransomware Deployment**: Encrypting system files""",
        }
        
        return impacts.get(vuln_type, "This vulnerability could lead to significant security impact.")
    
    def _generate_steps(self, url: str, parameter: str, payload: str) -> List[str]:
        """Generate steps to reproduce"""
        return [
            f"1. Navigate to: {url}",
            f"2. Locate the '{parameter}' parameter",
            f"3. Enter the following payload: {payload}",
            f"4. Observe the vulnerable response",
            "5. Document the impact and evidence",
        ]
    
    def _generate_poc(self, url: str, parameter: str, payload: str) -> str:
        """Generate proof of concept"""
        return f"""### Proof of Concept

**Request:**
```
GET {url}?{parameter}={payload} HTTP/1.1
Host: {url.split('//')[1].split('/')[0]}
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
```

**Response:**
```
[Insert vulnerable response here]
```

**Evidence:**
[Insert screenshots or response snippets showing the vulnerability]"""
    
    def _generate_remediation(self, vuln_type: str) -> str:
        """Generate remediation recommendations"""
        remediations = {
            'SQL Injection': """### Remediation

1. **Use Parameterized Queries**: Replace string concatenation with prepared statements
   ```python
   # Bad
   query = f"SELECT * FROM users WHERE id = {user_input}"
   
   # Good
   cursor.execute("SELECT * FROM users WHERE id = %s", (user_input,))
   ```

2. **Implement Input Validation**: Validate and sanitize all user inputs
3. **Use ORM Frameworks**: Use established ORMs like SQLAlchemy, Django ORM
4. **Apply Least Privilege**: Database users should have minimal permissions
5. **Enable WAF**: Deploy Web Application Firewall rules
6. **Regular Security Testing**: Conduct periodic code reviews and penetration tests""",
            
            'Cross-Site Scripting (XSS)': """### Remediation

1. **Encode Output**: Encode all user input before rendering
   ```python
   # Use context-appropriate encoding
   from html import escape
   safe_output = escape(user_input)
   ```

2. **Implement Content Security Policy (CSP)**:
   ```
   Content-Security-Policy: default-src 'self'; script-src 'self'
   ```

3. **Use HTTPOnly Cookies**: Prevent JavaScript access to sensitive cookies
4. **Validate Input**: Whitelist acceptable input patterns
5. **Use Security Libraries**: Leverage framework-provided escaping functions""",
            
            'Server-Side Request Forgery (SSRF)': """### Remediation

1. **Validate URLs**: Implement strict URL validation
   ```python
   from urllib.parse import urlparse
   
   def is_valid_url(url):
       parsed = urlparse(url)
       return parsed.scheme in ['http', 'https'] and \
              parsed.hostname not in ['localhost', '127.0.0.1', '169.254.169.254']
   ```

2. **Use Allowlists**: Only allow connections to trusted domains
3. **Block Internal IPs**: Prevent requests to private IP ranges
4. **Segment Networks**: Isolate internal services
5. **Monitor Outbound Traffic**: Log and alert on suspicious requests""",
            
            'Command Injection': """### Remediation

1. **Avoid Shell Commands**: Use language-native APIs instead
   ```python
   # Bad
   import os
   os.system(f"ping {user_input}")
   
   # Good
   import subprocess
   subprocess.run(['ping', user_input], shell=False)
   ```

2. **Validate Input**: Strictly validate and sanitize inputs
3. **Use Whitelists**: Only allow expected characters
4. **Apply Least Privilege**: Run with minimal permissions
5. **Use Sandboxing**: Isolate command execution""",
            
            'Path Traversal': """### Remediation

1. **Validate Paths**: Ensure paths stay within allowed directories
   ```python
   import os
   
   def safe_path(user_input, base_dir):
       path = os.path.join(base_dir, user_input)
       if not os.path.abspath(path).startswith(os.path.abspath(base_dir)):
           raise ValueError("Invalid path")
       return path
   ```

2. **Use Chroot/Jails**: Restrict file system access
3. **Normalize Paths**: Resolve symbolic links and relative paths
4. **Apply Least Privilege**: Run with minimal file system permissions""",
        }
        
        return remediations.get(vuln_type, "Implement security best practices for this vulnerability type.")
    
    def _get_references(self, vuln_type: str, cwe_id: str) -> List[str]:
        """Get relevant references"""
        base_refs = [
            f"https://cwe.mitre.org/data/definitions/{cwe_id.split('-')[1]}.html",
        ]
        
        type_refs = {
            'SQL Injection': [
                "https://owasp.org/www-community/attacks/SQL_Injection",
                "https://portswigger.net/web-security/sql-injection",
            ],
            'Cross-Site Scripting (XSS)': [
                "https://owasp.org/www-community/attacks/xss/",
                "https://portswigger.net/web-security/cross-site-scripting",
            ],
            'Server-Side Request Forgery (SSRF)': [
                "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
                "https://portswigger.net/web-security/ssrf",
            ],
            'Command Injection': [
                "https://owasp.org/www-community/attacks/Command_Injection",
                "https://portswigger.net/web-security/os-command-injection",
            ],
        }
        
        return base_refs + type_refs.get(vuln_type, [])
    
    def export_markdown(self, report: VulnerabilityReport) -> str:
        """
        Export report as Markdown
        
        Args:
            report: VulnerabilityReport object
            
        Returns:
            Markdown formatted report
        """
        severity_info = self.severity_templates.get(report.severity, {})
        severity_color = severity_info.get('color', '⚪')
        
        md = f"""# {severity_color} {report.title}

## Severity
**{report.severity}** (CVSS: {report.cvss_score})

## Vulnerability Details

| Field | Value |
|-------|-------|
| **Type** | {report.title.split(' in ')[0]} |
| **CWE** | {report.cwe_id} |
| **URL** | {report.url} |
| **Parameter** | {report.parameter} |

## Description

{report.description}

## Impact

{report.impact}

## Steps to Reproduce

{chr(10).join(report.steps_to_reproduce)}

{report.proof_of_concept}

## Remediation

{report.remediation}

## References

{chr(10).join(f'- {ref}' for ref in report.references)}

---
*Report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*
"""
        return md
    
    def export_json(self, report: VulnerabilityReport) -> str:
        """
        Export report as JSON
        
        Args:
            report: VulnerabilityReport object
            
        Returns:
            JSON formatted report
        """
        return json.dumps({
            'title': report.title,
            'severity': report.severity,
            'cvss_score': report.cvss_score,
            'cwe_id': report.cwe_id,
            'url': report.url,
            'parameter': report.parameter,
            'description': report.description,
            'impact': report.impact,
            'steps_to_reproduce': report.steps_to_reproduce,
            'proof_of_concept': report.proof_of_concept,
            'remediation': report.remediation,
            'references': report.references,
        }, indent=2)
    
    def export_hackerone_format(self, report: VulnerabilityReport) -> str:
        """
        Export report in HackerOne format
        
        Args:
            report: VulnerabilityReport object
            
        Returns:
            HackerOne formatted report
        """
        return f"""## Vulnerability Summary

| Field | Value |
|-------|-------|
| **Title** | {report.title} |
| **Severity** | {report.severity} |
| **CVSS** | {report.cvss_score} |
| **CWE** | {report.cwe_id} |

## Vulnerability Description

{report.description}

## Steps to Reproduce

{chr(10).join(report.steps_to_reproduce)}

{report.proof_of_concept}

## Impact

{report.impact}

## Remediation

{report.remediation}
"""


# Convenience function
def generate_report(vuln_data: Dict, output_format: str = 'markdown') -> str:
    """
    Generate a report from vulnerability data
    
    Args:
        vuln_data: Vulnerability information
        output_format: 'markdown', 'json', or 'hackerone'
        
    Returns:
        Formatted report string
    """
    generator = ReportGenerator()
    report = generator.generate_report(vuln_data)
    
    if output_format == 'json':
        return generator.export_json(report)
    elif output_format == 'hackerone':
        return generator.export_hackerone_format(report)
    else:
        return generator.export_markdown(report)


if __name__ == "__main__":
    # Example usage
    vuln_data = {
        'type': 'SQL Injection',
        'severity': 'Critical',
        'url': 'https://example.com/user?id=1',
        'parameter': 'id',
        'payload': "' OR '1'='1",
        'evidence': 'SQL error in response',
        'cvss_score': 9.8,
        'cwe_id': 'CWE-89',
    }
    
    generator = ReportGenerator()
    report = generator.generate_report(vuln_data)
    
    print(generator.export_markdown(report))
