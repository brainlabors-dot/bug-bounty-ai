"""
Bug Bounty AI - Main Orchestrator
Automated security testing and vulnerability detection
"""

import sys
import json
import argparse
from datetime import datetime

from recon.scanner import ReconEngine
from vuln_detector.scanner import VulnDetector
from ai.prioritizer import BugBountyAI, Target
from report.generator import ReportGenerator
from utils.helpers import print_banner, load_config, save_results, format_scan_summary


class BugBountyOrchestrator:
    """
    Main orchestrator for Bug Bounty AI
    
    Coordinates recon, vulnerability detection, AI analysis, and reporting
    """
    
    def __init__(self, config: dict = None):
        self.config = config or load_config()
        self.recon = None
        self.detector = None
        self.ai = BugBountyAI()
        self.reporter = ReportGenerator()
        
    def run_full_scan(self, target: str) -> dict:
        """
        Run a complete bug bounty scan
        
        Args:
            target: Target domain or URL
            
        Returns:
            Complete scan results
        """
        print_banner()
        
        print(f"\n{'='*60}")
        print(f"[*] Starting scan on: {target}")
        print(f"[*] Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}\n")
        
        results = {
            'target': target,
            'scan_date': datetime.now().isoformat(),
            'subdomains': [],
            'technologies': [],
            'open_ports': [],
            'vulnerabilities': [],
            'ai_analysis': {},
        }
        
        # Phase 1: Reconnaissance
        print("\n[PHASE 1] RECONNAISSANCE")
        print("-" * 40)
        
        self.recon = ReconEngine(target, threads=self.config.get('threads', 10))
        
        # Subdomain enumeration
        subdomains = self.recon.enumerate_subdomains()
        results['subdomains'] = subdomains
        
        # Technology fingerprinting
        tech = self.recon.fingerprint_tech(f"http://{target}")
        results['technologies'] = tech
        
        # Phase 2: Vulnerability Detection
        print("\n[PHASE 2] VULNERABILITY DETECTION")
        print("-" * 40)
        
        self.detector = VulnDetector(
            timeout=self.config.get('timeout', 10),
            delay=self.config.get('delay', 0.5)
        )
        
        # Scan target URL
        try:
            vulns = self.detector.scan_url(f"http://{target}")
            results['vulnerabilities'] = [
                {
                    'type': v.vuln_type,
                    'severity': v.severity.value,
                    'url': v.url,
                    'parameter': v.parameter,
                    'payload': v.payload,
                    'evidence': v.evidence,
                    'description': v.description,
                    'remediation': v.remediation,
                    'cwe_id': v.cwe_id,
                    'cvss_score': v.cvss_score,
                }
                for v in vulns
            ]
        except Exception as e:
            print(f"[-] Vulnerability scan error: {e}")
        
        # Phase 3: AI Analysis
        print("\n[PHASE 3] AI ANALYSIS")
        print("-" * 40)
        
        target_obj = Target(
            url=f"http://{target}",
            subdomain=target,
            technologies=results['technologies'],
            open_ports=results['open_ports'],
        )
        
        ai_analysis = self.ai.analyze_target(target_obj, results['vulnerabilities'])
        results['ai_analysis'] = ai_analysis
        
        # Phase 4: Report Generation
        print("\n[PHASE 4] REPORT GENERATION")
        print("-" * 40)
        
        # Generate summary
        summary = format_scan_results(results)
        print(summary)
        
        # Save results
        save_results(results, output_dir="reports")
        
        # Generate vulnerability reports
        if results['vulnerabilities']:
            print("\n[*] Generating vulnerability reports...")
            for i, vuln in enumerate(results['vulnerabilities'], 1):
                report = self.reporter.generate_report(vuln)
                report_md = self.reporter.export_markdown(report)
                
                # Save report
                report_filename = f"vuln_{i}_{vuln['type'].replace(' ', '_').lower()}.md"
                report_path = f"reports/{report_filename}"
                
                with open(report_path, 'w') as f:
                    f.write(report_md)
                
                print(f"[+] Report saved: {report_path}")
        
        print(f"\n{'='*60}")
        print(f"[+] Scan complete!")
        print(f"[+] Total vulnerabilities found: {len(results['vulnerabilities'])}")
        print(f"[+] Reports saved to: reports/")
        print(f"{'='*60}\n")
        
        return results
    
    def run_recon_only(self, target: str) -> dict:
        """Run reconnaissance only"""
        print_banner()
        
        print(f"\n[*] Running reconnaissance on: {target}\n")
        
        self.recon = ReconEngine(target)
        results = self.recon.full_scan()
        
        save_results(results, output_dir="reports")
        
        return results
    
    def run_vuln_scan(self, url: str) -> list:
        """Run vulnerability scan on specific URL"""
        print_banner()
        
        print(f"\n[*] Running vulnerability scan on: {url}\n")
        
        self.detector = VulnDetector()
        vulns = self.detector.scan_url(url)
        
        # Print results
        for vuln in vulns:
            print(f"\n{'='*60}")
            print(f"Type: {vuln.vuln_type}")
            print(f"Severity: {vuln.severity.value}")
            print(f"URL: {vuln.url}")
            print(f"Parameter: {vuln.parameter}")
            print(f"Payload: {vuln.payload}")
            print(f"{'='*60}")
        
        return vulns


def format_scan_results(results: dict) -> str:
    """Format scan results as string"""
    summary = f"""
{'='*60}
SCAN SUMMARY
{'='*60}

Target: {results['target']}
Scan Date: {results['scan_date']}

📊 Statistics:
- Subdomains Found: {len(results['subdomains'])}
- Technologies Detected: {len(set(results['technologies']))}
- Vulnerabilities: {len(results['vulnerabilities'])}

🔍 Subdomains:
{chr(10).join(f'  - {sub}' for sub in results['subdomains'][:10])}

🛠️ Technologies:
{chr(10).join(f'  - {tech}' for tech in set(results['technologies']))}

⚠️ Vulnerabilities:
{chr(10).join(f'  - [{v["severity"]}] {v["type"]}' for v in results['vulnerabilities'])}

🤖 AI Analysis:
- Priority: {results['ai_analysis'].get('priority', 'N/A')}
- Score: {results['ai_analysis'].get('score', 'N/A')}/100
- Reasoning: {results['ai_analysis'].get('reasoning', 'N/A')}

{'='*60}
"""
    return summary


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Bug Bounty AI - Automated Security Testing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full scan
  python main.py scan example.com
  
  # Recon only
  python main.py recon example.com
  
  # Vuln scan
  python main.py vuln http://example.com/page?id=1
  
  # Load config
  python main.py scan example.com --config myconfig.json
        """
    )
    
    parser.add_argument('command', choices=['scan', 'recon', 'vuln'],
                       help='Command to execute')
    parser.add_argument('target', help='Target domain or URL')
    parser.add_argument('--config', default='config.json',
                       help='Path to config file (default: config.json)')
    parser.add_argument('--output', default='reports',
                       help='Output directory (default: reports)')
    
    args = parser.parse_args()
    
    # Load config
    config = load_config(args.config)
    config['output']['directory'] = args.output
    
    # Initialize orchestrator
    orchestrator = BugBountyOrchestrator(config)
    
    # Execute command
    try:
        if args.command == 'scan':
            results = orchestrator.run_full_scan(args.target)
        elif args.command == 'recon':
            results = orchestrator.run_recon_only(args.target)
        elif args.command == 'vuln':
            results = orchestrator.run_vuln_scan(args.target)
    except KeyboardInterrupt:
        print("\n[-] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[-] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
