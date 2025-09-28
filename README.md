# 🚀 Pro Pentest Kit - Complete Penetration Testing Framework

![Status](https://img.shields.io/badge/status-ready-green) ![Platform](https://img.shields.io/badge/platform-windows-blue) ![AI Powered](https://img.shields.io/badge/AI-powered-purple)

A comprehensive, AI-powered penetration testing framework that combines industry-standard tools with intelligent analysis and professional reporting.

## 🎯 Features

### 🤖 **AI-Powered Analysis**
- Advanced vulnerability analysis with pattern recognition
- Intelligent risk assessment and prioritization
- Automated attack path planning
- Smart remediation recommendations

### ⚡ **One-Click Comprehensive Scanning**
- Parallel execution of multiple tools (nmap, nuclei, gobuster, subfinder, ffuf)
- Primary + backup scan modes for maximum coverage
- Intelligent output parsing and correlation
- Real-time progress tracking

### 📊 **Professional Reporting**
- Interactive HTML dashboard with charts and visualizations
- JSON exports for integration with other tools
- Executive summary reports
- Split output files (HTML, CSS, JS, JSON)

### 🛠️ **Built-in Tool Suite**
- **Reconnaissance**: nmap, nuclei, subfinder, masscan
- **Enumeration**: gobuster, ffuf, dirsearch, whatweb
- **Analysis**: AI-powered vulnerability correlation
- **Reporting**: Automated professional reports

## 🚀 Quick Start

### Prerequisites
- Windows 10/11 with PowerShell 5.1+
- Python 3.7+ installed and in PATH
- Go installed (for tool compilation)

### Installation
```powershell
# Clone or extract to ~/ProPentestKit
cd ~/ProPentestKit

# Install Python dependencies (if needed)
pip install asyncio aiofiles

# Test your environment
./scripts/pentest.ps1 example.com -Test
```

### Basic Usage

**Simple scan:**
```powershell
./scripts/pentest.ps1 target.com
```

**Aggressive scan with backup scans:**
```powershell
./scripts/pentest.ps1 target.com -Intensity aggressive
```

**Quick scan without backup scans:**
```powershell
./scripts/pentest.ps1 target.com -NoBackup -Intensity light
```

### Python Interface (Advanced)
```bash
# Run comprehensive scan with AI analysis
python scripts/run_full_scan.py target.com

# Light scan without backup
python scripts/run_full_scan.py target.com --intensity light --no-backup

# Custom output directory
python scripts/run_full_scan.py target.com --output-dir /custom/path
```

## 📁 Project Structure

```
ProPentestKit/
├── ai_agent/                 # 🤖 AI Analysis Engine
│   ├── pentest_agent.py     # Main AI agent
│   └── pentest_memory.db    # Knowledge database
├── scans/                    # 📡 Scan Results
│   ├── nmap/
│   ├── nuclei/
│   ├── gobuster/
│   └── subfinder/
├── reports/                  # 📊 Generated Reports
│   ├── html/                # Interactive dashboard
│   │   ├── index.html       # Main dashboard
│   │   ├── app.css         # Styling
│   │   └── main.js         # Interactivity
│   ├── json/               # Machine-readable data
│   └── summary_*.txt       # Executive summaries
├── scripts/                 # 🚀 Execution Scripts
│   ├── pentest.ps1         # PowerShell launcher
│   └── run_full_scan.py    # Python orchestrator
└── logs/                   # 📝 System Logs
    ├── system/
    └── tool_logs/
```

## 🔧 Configuration

### Scan Intensity Levels

**Light** - Basic reconnaissance
- nmap: Quick TCP scan (-T4)
- nuclei: Critical/High severity only
- Skip: gobuster, backup scans

**Normal** (Default) - Comprehensive scanning
- nmap: Service detection + scripts (-sC -sV)
- nuclei: Critical/High/Medium severities
- gobuster: Common wordlists
- Backup scans: Enabled

**Aggressive** - Maximum coverage
- nmap: Full port scan (-p-)
- nuclei: All templates
- gobuster: Large wordlists
- Extended timeouts

### Tool Integration

The framework automatically detects and uses these tools if available:
- `nmap` - Network discovery and port scanning
- `nuclei` - Vulnerability scanner with templates
- `gobuster` - Directory/file brute forcing  
- `subfinder` - Passive subdomain discovery
- `ffuf` - Fast web fuzzer

## 📊 Dashboard Features

### Overview Panel
- Total findings count
- Critical/High risk summary
- Tools execution status
- Scan completion metrics

### Interactive Charts
- Vulnerability severity distribution (pie chart)
- Findings per tool (bar chart)
- Risk trend analysis

### Critical Findings
- Top 10 high-risk vulnerabilities
- Severity-based color coding
- Remediation recommendations

### AI Analysis
- Risk level assessment
- Confidence scoring
- Strategic recommendations
- Attack path suggestions

## 🤖 AI Agent Capabilities

### Vulnerability Analysis
- Pattern recognition in scan outputs
- False positive reduction
- Risk scoring and prioritization
- Context-aware recommendations

### Attack Path Planning
- Multi-vector attack scenarios
- Tool selection guidance
- Exploitation prioritization
- Lateral movement paths

### Remediation Planning
- Priority-based fix ordering
- Timeline recommendations
- Security control suggestions
- Compliance mapping

## 🔍 Usage Examples

### External Web Application Test
```powershell
# Comprehensive web app assessment
./scripts/pentest.ps1 webapp.example.com -Intensity aggressive

# Results: HTTP service enum, directory brute-force, vuln scanning
```

### Network Infrastructure Scan  
```powershell
# Network range reconnaissance
./scripts/pentest.ps1 192.168.1.0/24 -NoBackup

# Results: Port discovery, service enumeration, basic vuln check
```

### Bug Bounty Reconnaissance
```powershell
# Subdomain discovery and analysis
./scripts/pentest.ps1 example.com -Intensity light

# Results: Subdomain enum, HTTP probing, quick vuln scan
```

## 📈 Output Formats

### HTML Dashboard
- **Location**: `reports/html/index.html`
- **Features**: Interactive charts, real-time filtering, export options
- **Best for**: Executive presentations, detailed analysis

### JSON Data
- **Location**: `reports/json/scan_*.json`
- **Features**: Machine-readable, API integration ready
- **Best for**: Tool integration, automated processing

### Text Summary
- **Location**: `reports/summary_*.txt`  
- **Features**: Executive summary, key findings, recommendations
- **Best for**: Quick review, client reports

## 🔒 Security & Ethics

### Responsible Usage
⚠️ **IMPORTANT**: Only test systems you own or have explicit written permission to test.

### Data Protection
- All scan data stored locally
- No external data transmission (unless configured)
- Secure credential handling
- Audit logging enabled

### Legal Compliance
- Designed for authorized testing only
- Built-in safety mechanisms
- Extensive logging for compliance
- Professional reporting standards

## 🛠️ Advanced Configuration

### Custom Tool Paths
Edit `scripts/run_full_scan.py` to modify tool commands:
```python
scan_tools = {
    "nmap": {
        "primary": f"nmap -sC -sV -T4 {target}",
        "backup": f"nmap -sS -sV -T5 -p- {target}"
    },
    # ... customize other tools
}
```

### AI Agent Tuning
Modify `ai_agent/pentest_agent.py` for custom analysis:
```python
# Adjust confidence thresholds
self.confidence_threshold = 0.85

# Add custom vulnerability patterns
self.vuln_knowledge["custom_vuln"] = {
    "patterns": ["custom_pattern"],
    "severity": "HIGH",
    "remediation": "Custom fix"
}
```

### Report Customization
Modify dashboard styling in `reports/html/app.css`:
```css
/* Custom color scheme */
:root {
    --primary-color: #your-color;
    --accent-color: #your-accent;
}
```

## 🔧 Troubleshooting

### Common Issues

**Python not found**
```powershell
# Install Python from python.org
# Ensure it's added to PATH
python --version
```

**Tools not found**
```powershell
# Test tool availability
./scripts/pentest.ps1 target.com -Test

# Install missing tools via your package manager
```

**Permission denied**
```powershell
# Run PowerShell as Administrator for first execution
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

**AI agent errors**
- Check Python dependencies are installed
- Verify sufficient disk space for database
- Check logs in `logs/system/` for details

### Log Locations
- **System logs**: `logs/system/pentest_agent_YYYYMMDD.log`
- **Tool logs**: `logs/tool_logs/scan_*.log`
- **Scan outputs**: `scans/[tool]/`

## 🚀 Contributing

### Adding New Tools
1. Add tool configuration to `scan_tools` dictionary
2. Implement parsing logic in `_parse_tool_output()`
3. Add vulnerability patterns to AI knowledge base
4. Update documentation

### Enhancing AI Analysis
1. Extend vulnerability knowledge in `_load_vulnerability_knowledge()`
2. Add new reasoning patterns to `PentestReasoningEngine`
3. Implement custom analysis methods
4. Update confidence scoring

## 📄 License

This project is provided for educational and authorized security testing purposes only. Users are responsible for ensuring compliance with all applicable laws and regulations.

## 🤝 Support

For issues, questions, or contributions:
- Review logs in `logs/system/` for error details
- Check tool availability with `-Test` flag
- Ensure proper permissions and environment setup

---

**🔥 Ready to dominate? Start your first scan:**
```powershell
cd ~/ProPentestKit
./scripts/pentest.ps1 your-target.com
```

## 🧰 High-Impact Tools (Immediate Use)

The following zero-dependency tools have been added for rapid deployment and analysis. All output reports are saved under `./reports/`.

1) Advanced App Analyzer (PE EXE/DLL)
- Purpose: Static inspection of Windows executables: headers, sections, entropy, hashes, signature, and imports.
- Usage:
```powershell
./scripts/Advanced-App-Analyzer.ps1 C:\Windows\System32\notepad.exe -Json
```
- Output: `reports/application_analysis/<name>/<name>.analysis_YYYYMMDD_HHMMSS.json`

2) Security Analyzer Suite (Web)
- Purpose: Lightweight checks for SQLi error indicators, reflective XSS, credential exposure, key endpoints, and security headers.
- Usage:
```powershell
./scripts/Invoke-SecurityAnalyzer.ps1 -Url https://example.com -Json
```
- Output: `reports/security_analysis/security_analysis_YYYYMMDD_HHMMSS.json`

3) Mobile Cloner (APK/IPA)
- Purpose: Extracts package metadata, unpacks contents (if possible), and summarizes key artifacts.
- Usage:
```powershell
./scripts/MobileCloner.ps1 -Path C:\path\to\app.apk -Json
# or
./scripts/MobileCloner.ps1 -Path C:\path\to\app.ipa -Json
```
- Output: `reports/mobile_analysis/<package>/<package>_analysis.json`

4) AI Blueprint Analyzer
- Purpose: Multi-format blueprint intelligence (Images, SVG, PDF, DXF/DWG, Figma JSON).
- Usage:
```powershell
./scripts/AI-Blueprint-Analyzer.ps1 -Path .\blueprints -Json
```
- Output: `reports/blueprint_analysis/blueprint_analysis_YYYYMMDD_HHMMSS.json`

5) Dynamic Runtime Analyzer (Frida)
- Purpose: Hook common APIs for file, registry, HTTP, and socket activity.
- Usage (attach by process name):
```powershell
./scripts/Dynamic-Runtime-Analyzer.ps1 -ProcessName notepad
```
- Usage (spawn target):
```powershell
./scripts/Dynamic-Runtime-Analyzer.ps1 -Spawn C:\path\to\app.exe
```
- Note: Requires frida CLI if you want live hooking. The script generates a hook file regardless.

6) Desktop App Cloner
- Purpose: Clone app folder and build dependency map from PE imports; copy local non-system DLLs.
- Usage:
```powershell
./scripts/Desktop-App-Cloner.ps1 -ExePath C:\apps\MyApp\MyApp.exe -Json
```
- Output: `./clones/<appname>_<timestamp>/dependency_map.json`

7) Game Engine Reverse Toolkit
- Purpose: Detect Unity/Unreal layouts and enumerate assets for quick triage.
- Usage:
```powershell
./scripts/GameEngine-Reverse-Toolkit.ps1 -Path C:\Games\MyGame -Json
```
- Output: `reports/game_reverse/game_reverse_YYYYMMDD_HHMMSS.json`

8) LocalAI Launcher
- Purpose: Start a privacy-focused LocalAI server using your local models.
- Usage:
```powershell
./scripts/LocalAI-Launcher.ps1 -BinaryPath C:\tools\localai.exe -ModelDir C:\models
```

9) Behavioral Analyzer
- Purpose: Heuristic sentiment/emotion/PII indicators and social engineering risk of text.
- Usage (file):
```powershell
./scripts/Behavioral-Analyzer.ps1 -InputFile .\notes.txt -Json
```
- Usage (inline):
```powershell
./scripts/Behavioral-Analyzer.ps1 -InputText "Please wire funds ASAP" -Json
```
- Output: `reports/behavioral/behavioral_YYYYMMDD_HHMMSS.json`

Notes
- These tools use only built-in PowerShell + .NET (Frida optional for runtime hooking).
- Use responsibly and only on targets/samples you have rights to analyze.

*Happy hunting! 🕵️‍♂️*
