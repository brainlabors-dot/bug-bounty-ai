# 🏴‍☠️ Bug Bounty AI

An automated security testing and vulnerability detection tool powered by AI.

> **⚠️ Disclaimer:** Use this tool responsibly and only on systems you have authorization to test. Unauthorized testing is illegal.

## 🚀 Features

| Feature | Description |
|---------|-------------|
| 🔍 **Recon Automation** | Subdomain enumeration, port scanning, technology fingerprinting |
| 🐛 **Vulnerability Detection** | SQLi, XSS, SSRF, IDOR, Command Injection, Path Traversal |
| 🧠 **AI Prioritization** | Intelligent target prioritization and attack strategy |
| 📝 **Report Generation** | Professional vulnerability reports for bug bounty submissions |

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/brainlabors-dot/bug-bounty-ai.git
cd bug-bounty-ai

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## 🎯 Usage

### Full Scan
```bash
python main.py scan example.com
```

### Reconnaissance Only
```bash
python main.py recon example.com
```

### Vulnerability Scan
```bash
python main.py vuln http://example.com/page?id=1
```

### Custom Configuration
```bash
python main.py scan example.com --config myconfig.json
```

## 📁 Project Structure

```
bug-bounty-ai/
├── main.py                 # Main orchestrator
├── config.json            # Configuration file
├── requirements.txt       # Dependencies
├── README.md             # This file
│
├── recon/                # Reconnaissance module
│   ├── __init__.py
│   └── scanner.py       # Subdomain enum, port scan, tech fingerprint
│
├── vuln_detector/        # Vulnerability detection
│   ├── __init__.py
│   └── scanner.py       # SQLi, XSS, SSRF, IDOR, etc.
│
├── ai/                   # AI decision engine
│   ├── __init__.py
│   └── prioritizer.py   # Target prioritization, attack strategy
│
├── report/               # Report generation
│   ├── __init__.py
│   └── generator.py     # Markdown, JSON, HackerOne format
│
├── utils/                # Utility functions
│   ├── __init__.py
│   └── helpers.py       # Config, save results, formatting
│
└── reports/              # Generated reports (auto-created)
```

## 🔧 Configuration

Edit `config.json` to customize the tool:

```json
{
  "target": "",
  "threads": 10,
  "timeout": 10,
  "delay": 0.5,
  "scan_options": {
    "subdomain_enum": true,
    "port_scan": true,
    "tech_fingerprint": true,
    "vuln_scan": true
  }
}
```

## 📊 Vulnerability Types Detected

| Type | Severity | CWE |
|------|----------|-----|
| SQL Injection | Critical | CWE-89 |
| Cross-Site Scripting (XSS) | High | CWE-79 |
| Server-Side Request Forgery (SSRF) | Critical | CWE-918 |
| Insecure Direct Object Reference (IDOR) | High | CWE-639 |
| Command Injection | Critical | CWE-78 |
| Path Traversal | Critical | CWE-22 |

## 🛠️ Requirements

- Python 3.8+
- Nmap (for port scanning)
- Internet connection

## 📝 Report Formats

The tool generates reports in multiple formats:

- **Markdown** (`.md`) - Default format
- **JSON** (`.json`) - Machine-readable
- **HackerOne** - Ready for submission

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

This tool is provided for educational and authorized security testing purposes only. The authors are not responsible for any misuse or damage caused by this tool. Always obtain proper authorization before testing.

## 🔗 Resources

- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [HackerOne](https://www.hackerone.com/)
- [Bugcrowd](https://www.bugcrowd.com/)

## 📧 Contact

- GitHub: [@brainlabors-dot](https://github.com/brainlabors-dot)

---

**⚡ Built with ❤️ for the bug bounty community**
