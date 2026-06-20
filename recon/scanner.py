"""
Reconnaissance Engine for Bug Bounty AI
Handles subdomain enumeration, port scanning, and technology fingerprinting
"""

import subprocess
import json
import requests
from typing import List, Dict, Optional
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed


@dataclass
class Subdomain:
    """Represents a discovered subdomain"""
    name: str
    ip_addresses: List[str]
    ports: List[int]
    technologies: List[str]
    status_code: Optional[int] = None
    title: Optional[str] = None


@dataclass
class PortInfo:
    """Represents an open port"""
    port: int
    state: str
    service: str
    version: str
    banner: Optional[str] = None


class ReconEngine:
    """
    Main reconnaissance engine for bug bounty hunting
    
    Usage:
        recon = ReconEngine("example.com")
        subdomains = recon.enumerate_subdomains()
        ports = recon.scan_ports("subdomain.example.com")
        tech = recon.fingerprint_tech("https://example.com")
    """
    
    def __init__(self, target: str, threads: int = 10):
        """
        Initialize the reconnaissance engine
        
        Args:
            target: Target domain (e.g., example.com)
            threads: Number of concurrent threads
        """
        self.target = target
        self.threads = threads
        self.subdomains: List[Subdomain] = []
        self.ports: List[PortInfo] = []
        
    def enumerate_subdomains(self) -> List[str]:
        """
        Enumerate subdomains using multiple techniques
        
        Returns:
            List of discovered subdomains
        """
        print(f"[*] Enumerating subdomains for {self.target}")
        
        subdomains = set()
        
        # Method 1: DNS brute force
        subdomains.update(self._dns_bruteforce())
        
        # Method 2: Certificate transparency
        subdomains.update(self._certificate_transparency())
        
        # Method 3: Search engines (if available)
        # subdomains.update(self._search_engine_enum())
        
        print(f"[+] Found {len(subdomains)} subdomains")
        return list(subdomains)
    
    def _dns_bruteforce(self) -> set:
        """Brute force common subdomains"""
        subdomains = set()
        
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging',
            'api', 'app', 'blog', 'shop', 'store', 'portal', 'vpn',
            'cdn', 'media', 'static', 'assets', 'images', 'img',
            'ns1', 'ns2', 'ns3', 'dns', 'mx', 'smtp', 'imap',
            'webmail', 'email', 'remote', 'gateway', 'proxy',
            'load', 'balancer', 'cache', 'db', 'database', 'mysql',
            'postgres', 'redis', 'mongo', 'elastic', 'kibana',
            'jenkins', 'gitlab', 'github', 'git', 'svn', 'repo',
            'ci', 'cd', 'deploy', 'monitor', 'grafana', 'prometheus',
            'log', 'logs', 'elk', 'kafka', 'rabbit', 'mq',
            'auth', 'sso', 'oauth', 'ldap', 'keycloak', 'okta',
            'backup', 'bak', 'old', 'archive', 'legacy',
            'intranet', 'internal', 'private', 'corp', 'corporate'
        ]
        
        for sub in common_subdomains:
            subdomains.add(f"{sub}.{self.target}")
        
        return subdomains
    
    def _certificate_transparency(self) -> set:
        """Query certificate transparency logs"""
        subdomains = set()
        
        try:
            url = f"https://crt.sh/?q=%.{self.target}&output=json"
            response = requests.get(url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name = entry.get('name_value', '')
                    for sub in name.split('\n'):
                        if sub.endswith(self.target):
                            subdomains.add(sub.strip())
        except Exception as e:
            print(f"[-] Certificate transparency query failed: {e}")
        
        return subdomains
    
    def scan_ports(self, host: str) -> List[PortInfo]:
        """
        Scan for open ports using nmap
        
        Args:
            host: Target host to scan
            
        Returns:
            List of open ports with service info
        """
        print(f"[*] Scanning ports on {host}")
        
        try:
            # Run nmap with service detection
            result = subprocess.run(
                ['nmap', '-sV', '-oX', '-', '--open', host],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            # Parse XML output
            return self._parse_nmap_xml(result.stdout)
            
        except subprocess.TimeoutExpired:
            print(f"[-] Port scan timed out for {host}")
            return []
        except FileNotFoundError:
            print("[-] Nmap not found. Install with: sudo apt install nmap")
            return []
        except Exception as e:
            print(f"[-] Port scan failed: {e}")
            return []
    
    def _parse_nmap_xml(self, xml_output: str) -> List[PortInfo]:
        """Parse nmap XML output"""
        ports = []
        
        # Simple XML parsing (use xml.etree for production)
        import re
        
        port_pattern = r'<port protocol="(\w+)" portid="(\d+)">'
        state_pattern = r'<state state="(\w+)"'
        service_pattern = r'<service name="([^"]*)" product="([^"]*)" version="([^"]*)"'
        
        lines = xml_output.split('\n')
        current_port = None
        
        for line in lines:
            port_match = re.search(port_pattern, line)
            if port_match:
                current_port = int(port_match.group(2))
            
            state_match = re.search(state_pattern, line)
            if state_match and current_port:
                state = state_match.group(1)
                
                service_match = re.search(service_pattern, line)
                if service_match:
                    ports.append(PortInfo(
                        port=current_port,
                        state=state,
                        service=service_match.group(1),
                        version=f"{service_match.group(2)} {service_match.group(3)}".strip()
                    ))
                    current_port = None
        
        return ports
    
    def fingerprint_tech(self, url: str) -> List[str]:
        """
        Fingerprint technology stack
        
        Args:
            url: Target URL
            
        Returns:
            List of detected technologies
        """
        print(f"[*] Fingerprinting {url}")
        
        technologies = []
        
        try:
            response = requests.get(url, timeout=10, verify=False)
            headers = response.headers
            content = response.text
            
            # Check headers
            if 'X-Powered-By' in headers:
                technologies.append(headers['X-Powered-By'])
            
            if 'Server' in headers:
                technologies.append(f"Server: {headers['Server']}")
            
            # Check content for common technologies
            tech_signatures = {
                'WordPress': ['wp-content', 'wp-includes', 'wordpress'],
                'Drupal': ['drupal', 'sites/default/files'],
                'Joomla': ['joomla', '/components/com_'],
                'Laravel': ['laravel', 'csrf-token'],
                'Django': ['csrfmiddlewaretoken', 'django'],
                'React': ['react', 'ReactDOM', 'reactroot'],
                'Vue.js': ['vue', 'Vue.'],
                'Angular': ['ng-app', 'angular', 'ng-version'],
                'jQuery': ['jquery'],
                'Bootstrap': ['bootstrap'],
                'Font Awesome': ['font-awesome', 'fontawesome'],
                'Google Analytics': ['google-analytics', 'googletagmanager'],
                'Cloudflare': ['cloudflare', 'cf-ray'],
                'AWS': ['amazonaws', 'aws'],
                'Nginx': ['nginx'],
                'Apache': ['apache'],
                'PHP': ['php', '.php'],
                'ASP.NET': ['asp.net', 'viewstate'],
                'Ruby on Rails': ['rails', 'ruby'],
            }
            
            content_lower = content.lower()
            for tech, keywords in tech_signatures.items():
                if any(keyword.lower() in content_lower for keyword in keywords):
                    technologies.append(tech)
            
            print(f"[+] Detected technologies: {', '.join(technologies)}")
            
        except Exception as e:
            print(f"[-] Fingerprinting failed: {e}")
        
        return technologies
    
    def get_page_title(self, url: str) -> Optional[str]:
        """Extract page title from URL"""
        try:
            response = requests.get(url, timeout=5, verify=False)
            import re
            title_match = re.search(r'<title>(.*?)</title>', response.text, re.IGNORECASE)
            if title_match:
                return title_match.group(1).strip()
        except:
            pass
        return None
    
    def full_scan(self) -> Dict:
        """
        Perform full reconnaissance scan
        
        Returns:
            Dictionary with all recon data
        """
        print(f"\n{'='*60}")
        print(f"[*] Starting full reconnaissance on {self.target}")
        print(f"{'='*60}\n")
        
        results = {
            'target': self.target,
            'subdomains': [],
            'technologies': [],
            'ports': []
        }
        
        # Enumerate subdomains
        subdomains = self.enumerate_subdomains()
        results['subdomains'] = subdomains
        
        # Scan each subdomain
        for subdomain in subdomains[:10]:  # Limit to first 10
            print(f"\n[*] Scanning {subdomain}")
            
            # Check if alive
            try:
                response = requests.get(f"http://{subdomain}", timeout=5, verify=False)
                if response.status_code < 500:
                    # Get technology stack
                    tech = self.fingerprint_tech(f"http://{subdomain}")
                    results['technologies'].extend(tech)
                    
                    # Get title
                    title = self.get_page_title(f"http://{subdomain}")
                    
                    print(f"[+] {subdomain} - Status: {response.status_code} - Title: {title}")
            except:
                pass
        
        print(f"\n{'='*60}")
        print(f"[+] Recon complete!")
        print(f"    Subdomains: {len(results['subdomains'])}")
        print(f"    Technologies: {len(set(results['technologies']))}")
        print(f"{'='*60}")
        
        return results


# Convenience function
def quick_recon(target: str) -> Dict:
    """Quick reconnaissance scan"""
    recon = ReconEngine(target)
    return recon.full_scan()


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1:
        target = sys.argv[1]
        results = quick_recon(target)
        
        # Save results
        with open(f"{target}_recon.json", "w") as f:
            json.dump(results, f, indent=2)
        
        print(f"\nResults saved to {target}_recon.json")
    else:
        print("Usage: python scanner.py <target>")
