"""
AI Decision Engine for Bug Bounty AI
Handles target prioritization, attack strategy, and intelligent decisions
"""

import json
import math
from typing import List, Dict, Optional
from dataclasses import dataclass
from enum import Enum


class Priority(Enum):
    """Target priority levels"""
    CRITICAL = "Critical - Attack Immediately"
    HIGH = "High - Attack Soon"
    MEDIUM = "Medium - When Available"
    LOW = "Low - When Bored"


@dataclass
class Target:
    """Represents a target to attack"""
    url: str
    subdomain: str
    technologies: List[str]
    open_ports: List[int]
    bounty_range: Optional[str] = None
    program_name: Optional[str] = None
    notes: Optional[str] = None


@dataclass
class AttackVector:
    """Represents a potential attack vector"""
    name: str
    description: str
    tools: List[str]
    difficulty: str
    potential_impact: str
    success_probability: float


class TargetPrioritizer:
    """
    AI-powered target prioritization
    
    Usage:
        prioritizer = TargetPrioritizer()
        ranked = prioritizer.prioritize_targets(targets)
    """
    
    def __init__(self):
        # Weight factors for scoring
        self.weights = {
            'bounty_potential': 0.3,
            'attack_surface': 0.25,
            'technology_risk': 0.2,
            'competition_level': 0.15,
            'ease_of_testing': 0.1,
        }
        
        # Technology risk scores
        self.tech_risks = {
            'WordPress': 0.7,
            'Drupal': 0.6,
            'Joomla': 0.7,
            'PHP': 0.5,
            'ASP.NET': 0.4,
            'Java': 0.4,
            'Python': 0.3,
            'Node.js': 0.5,
            'React': 0.3,
            'Angular': 0.3,
            'Vue.js': 0.3,
            'Laravel': 0.5,
            'Django': 0.3,
            'Ruby on Rails': 0.4,
            'Nginx': 0.2,
            'Apache': 0.3,
            'IIS': 0.4,
            'Cloudflare': 0.1,
            'AWS': 0.4,
            'Google Cloud': 0.4,
            'Azure': 0.4,
        }
    
    def calculate_priority_score(self, target: Target) -> float:
        """
        Calculate priority score for a target
        
        Args:
            target: Target to score
            
        Returns:
            Priority score (0-100)
        """
        scores = {}
        
        # Bounty potential
        scores['bounty_potential'] = self._score_bounty(target.bounty_range)
        
        # Attack surface
        scores['attack_surface'] = self._score_attack_surface(target)
        
        # Technology risk
        scores['technology_risk'] = self._score_tech_risk(target.technologies)
        
        # Competition (inverse - less competition is better)
        scores['competition_level'] = self._score_competition(target)
        
        # Ease of testing
        scores['ease_of_testing'] = self._score_ease(target)
        
        # Calculate weighted score
        total_score = sum(
            scores[factor] * self.weights[factor]
            for factor in self.weights
        )
        
        return round(total_score, 2)
    
    def _score_bounty(self, bounty_range: Optional[str]) -> float:
        """Score based on bounty range"""
        if not bounty_range:
            return 50  # Default
        
        bounty_scores = {
            '$0-500': 30,
            '$500-1000': 50,
            '$1000-5000': 70,
            '$5000-10000': 85,
            '$10000+': 100,
        }
        
        return bounty_scores.get(bounty_range, 50)
    
    def _score_attack_surface(self, target: Target) -> float:
        """Score based on attack surface size"""
        score = 0
        
        # More subdomains = more surface
        score += min(len(target.technologies) * 5, 30)
        
        # More open ports = more surface
        score += min(len(target.open_ports) * 10, 40)
        
        # Common ports indicate more services
        risky_ports = [22, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017]
        score += sum(5 for port in target.open_ports if port in risky_ports)
        
        return min(score, 100)
    
    def _score_tech_risk(self, technologies: List[str]) -> float:
        """Score based on technology risk"""
        if not technologies:
            return 50
        
        risk_scores = []
        for tech in technologies:
            risk = self.tech_risks.get(tech, 0.5)
            risk_scores.append(risk * 100)
        
        return sum(risk_scores) / len(risk_scores) if risk_scores else 50
    
    def _score_competition(self, target: Target) -> float:
        """Score based on competition level"""
        # Lower competition = higher score
        # This is a simplified heuristic
        
        if target.bounty_range and '$10000+' in target.bounty_range:
            return 30  # High bounty = high competition
        
        return 70  # Default
    
    def _score_ease(self, target: Target) -> float:
        """Score based on ease of testing"""
        score = 50
        
        # More technologies might mean more complexity
        if len(target.technologies) > 10:
            score -= 20
        
        # Standard ports are easier to test
        standard_ports = [80, 443, 8080, 8443]
        if any(port in standard_ports for port in target.open_ports):
            score += 20
        
        return min(max(score, 0), 100)
    
    def prioritize_targets(self, targets: List[Target]) -> List[Dict]:
        """
        Prioritize a list of targets
        
        Args:
            targets: List of targets
            
        Returns:
            Sorted list with priority scores
        """
        scored_targets = []
        
        for target in targets:
            score = self.calculate_priority_score(target)
            priority = self._score_to_priority(score)
            
            scored_targets.append({
                'target': target,
                'score': score,
                'priority': priority.value,
                'reasoning': self._generate_reasoning(target, score),
            })
        
        # Sort by score (highest first)
        return sorted(scored_targets, key=lambda x: x['score'], reverse=True)
    
    def _score_to_priority(self, score: float) -> Priority:
        """Convert score to priority level"""
        if score >= 80:
            return Priority.CRITICAL
        elif score >= 60:
            return Priority.HIGH
        elif score >= 40:
            return Priority.MEDIUM
        else:
            return Priority.LOW
    
    def _generate_reasoning(self, target: Target, score: float) -> str:
        """Generate reasoning for the score"""
        reasons = []
        
        if target.bounty_range and '$5000' in target.bounty_range:
            reasons.append("High bounty potential")
        
        if len(target.open_ports) > 5:
            reasons.append("Large attack surface")
        
        if len(target.technologies) > 5:
            reasons.append("Multiple technologies to test")
        
        if any(tech in ['WordPress', 'Joomla', 'Drupal'] for tech in target.technologies):
            reasons.append("CMS detected - common vulnerabilities")
        
        if not reasons:
            reasons.append("Standard target profile")
        
        return "; ".join(reasons)


class AttackStrategist:
    """
    AI-powered attack strategy generation
    
    Usage:
        strategist = AttackStrategist()
        strategies = strategist.generate_strategies(target, vulnerabilities)
    """
    
    def __init__(self):
        # Attack patterns based on vulnerability type
        self.attack_patterns = {
            'SQL Injection': {
                'tools': ['sqlmap', 'Burp Suite', 'Havij'],
                'techniques': ['Union-based', 'Error-based', 'Blind', 'Time-based'],
                'impact': 'Data theft, authentication bypass, remote code execution',
            },
            'XSS': {
                'tools': ['XSStrike', 'Burp Suite', 'dalfox'],
                'techniques': ['Reflected', 'Stored', 'DOM-based'],
                'impact': 'Session hijacking, credential theft, defacement',
            },
            'SSRF': {
                'tools': ['Burp Suite', 'SSRFmap', 'Gopherus'],
                'techniques': ['Cloud metadata', 'Internal network', 'File read'],
                'impact': 'Internal access, cloud compromise, data exfiltration',
            },
            'IDOR': {
                'tools': ['Burp Suite', 'Autorize', 'InQL'],
                'techniques': ['Parameter manipulation', 'Force browsing'],
                'impact': 'Unauthorized data access, privilege escalation',
            },
            'Command Injection': {
                'tools': ['Commix', 'Burp Suite', 'Custom scripts'],
                'techniques': ['Blind', 'Direct', 'Time-based'],
                'impact': 'Remote code execution, full system compromise',
            },
        }
    
    def generate_strategies(self, target: Target, vulnerabilities: List[Dict]) -> List[AttackVector]:
        """
        Generate attack strategies based on target and vulnerabilities
        
        Args:
            target: Target information
            vulnerabilities: Known vulnerabilities
            
        Returns:
            List of attack strategies
        """
        strategies = []
        
        # Analyze target technologies
        tech_strategies = self._analyze_technologies(target.technologies)
        strategies.extend(tech_strategies)
        
        # Analyze known vulnerabilities
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', '')
            if vuln_type in self.attack_patterns:
                pattern = self.attack_patterns[vuln_type]
                strategies.append(AttackVector(
                    name=f"Exploit {vuln_type}",
                    description=f"Leverage {vuln_type} at {vuln.get('url', 'unknown')}",
                    tools=pattern['tools'],
                    difficulty="Medium",
                    potential_impact=pattern['impact'],
                    success_probability=0.7,
                ))
        
        # Add general strategies
        strategies.extend(self._general_strategies(target))
        
        return strategies
    
    def _analyze_technologies(self, technologies: List[str]) -> List[AttackVector]:
        """Analyze technologies for attack vectors"""
        strategies = []
        
        tech_attacks = {
            'WordPress': AttackVector(
                name="WordPress Security Audit",
                description="Test for WordPress-specific vulnerabilities",
                tools=['WPScan', 'Burp Suite', 'wpscan'],
                difficulty="Easy",
                potential_impact="Admin access, data theft, site takeover",
                success_probability=0.8,
            ),
            'PHP': AttackVector(
                name="PHP Security Testing",
                description="Test for PHP-specific vulnerabilities",
                tools=['Burp Suite', 'PHPMeterpreter'],
                difficulty="Medium",
                potential_impact="Code execution, file inclusion",
                success_probability=0.6,
            ),
            'Apache': AttackVector(
                name="Apache Security Audit",
                description="Check for Apache misconfigurations",
                tools=['Nikto', 'Burp Suite'],
                difficulty="Easy",
                potential_impact="Information disclosure, path traversal",
                success_probability=0.5,
            ),
        }
        
        for tech in technologies:
            if tech in tech_attacks:
                strategies.append(tech_attacks[tech])
        
        return strategies
    
    def _general_strategies(self, target: Target) -> List[AttackVector]:
        """Generate general attack strategies"""
        strategies = []
        
        # Directory enumeration
        strategies.append(AttackVector(
            name="Directory & File Enumeration",
            description="Discover hidden directories and files",
            tools=['gobuster', 'dirsearch', 'ffuf'],
            difficulty="Easy",
            potential_impact="Hidden endpoints, backup files, config files",
            success_probability=0.9,
        ))
        
        # Subdomain takeover
        if target.subdomain:
            strategies.append(AttackVector(
                name="Subdomain Takeover Check",
                description="Check for dangling DNS records",
                tools=['subjack', 'can-i-take-over-xyz'],
                difficulty="Easy",
                potential_impact="Full subdomain takeover",
                success_probability=0.3,
            ))
        
        # CORS testing
        strategies.append(AttackVector(
            name="CORS Misconfiguration Test",
            description="Test for Cross-Origin Resource Sharing issues",
            tools=['Burp Suite', 'CORScanner'],
            difficulty="Easy",
            potential_impact="Cross-origin data theft",
            success_probability=0.4,
        ))
        
        return strategies


class BugBountyAI:
    """
    Main AI engine for bug bounty hunting
    
    Combines prioritization and strategy generation
    """
    
    def __init__(self):
        self.prioritizer = TargetPrioritizer()
        self.strategist = AttackStrategist()
    
    def analyze_target(self, target: Target, vulnerabilities: List[Dict] = None) -> Dict:
        """
        Complete AI analysis of a target
        
        Args:
            target: Target to analyze
            vulnerabilities: Known vulnerabilities
            
        Returns:
            Complete analysis with priorities and strategies
        """
        # Prioritize target
        priority_result = self.prioritizer.prioritize_targets([target])[0]
        
        # Generate strategies
        strategies = self.strategist.generate_strategies(target, vulnerabilities or [])
        
        return {
            'target': {
                'url': target.url,
                'subdomain': target.subdomain,
                'technologies': target.technologies,
                'open_ports': target.open_ports,
            },
            'priority': priority_result['priority'],
            'score': priority_result['score'],
            'reasoning': priority_result['reasoning'],
            'strategies': [
                {
                    'name': s.name,
                    'description': s.description,
                    'tools': s.tools,
                    'difficulty': s.difficulty,
                    'impact': s.potential_impact,
                    'success_probability': s.success_probability,
                }
                for s in strategies
            ],
            'recommended_next_steps': self._generate_next_steps(target, strategies),
        }
    
    def _generate_next_steps(self, target: Target, strategies: List[AttackVector]) -> List[str]:
        """Generate recommended next steps"""
        steps = []
        
        # Sort by success probability
        sorted_strategies = sorted(strategies, 
                                  key=lambda x: x.success_probability, 
                                  reverse=True)
        
        for i, strategy in enumerate(sorted_strategies[:3], 1):
            steps.append(f"{i}. {strategy.name}: {strategy.description}")
        
        steps.append(f"{len(steps)+1}. Document all findings for potential report")
        
        return steps


# Convenience functions
def quick_prioritize(urls: List[str], bounty_ranges: List[str] = None) -> List[Dict]:
    """Quickly prioritize a list of URLs"""
    targets = []
    
    for i, url in enumerate(urls):
        bounty = bounty_ranges[i] if bounty_ranges and i < len(bounty_ranges) else None
        targets.append(Target(
            url=url,
            subdomain=url.split('//')[1].split('.')[0] if '//' in url else '',
            technologies=[],
            open_ports=[],
            bounty_range=bounty,
        ))
    
    prioritizer = TargetPrioritizer()
    return prioritizer.prioritize_targets(targets)


if __name__ == "__main__":
    # Example usage
    target = Target(
        url="https://example.com",
        subdomain="www",
        technologies=["PHP", "Apache", "MySQL"],
        open_ports=[80, 443, 3306],
        bounty_range="$1000-5000",
    )
    
    ai = BugBountyAI()
    analysis = ai.analyze_target(target)
    
    print(json.dumps(analysis, indent=2))
