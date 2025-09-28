#!/usr/bin/env python3
"""
[SCAN] PRO PENTEST KIT - FULL SCAN ORCHESTRATOR
One-command comprehensive scanning with AI analysis and split output generation
"""

import asyncio
import argparse
import json
import os
import sys
import platform
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any
import logging
import io

# Add the AI agent to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'ai_agent'))

try:
    from pentest_agent import PentestAgent, Memory
except ImportError:
    print("[WARNING] Warning: Could not import PentestAgent. Running without AI features.")
    PentestAgent = None
    Memory = None

class PentestOrchestrator:
    async def _cloud_upload(self, files: Dict[str, str], bucket_name: str, gcp_project: str):
        """Upload files to Google Cloud Storage bucket"""
        from google.cloud import storage
        storage_client = storage.Client(project=gcp_project)
        bucket = storage_client.bucket(bucket_name)
        for file_type, file_path in files.items():
            if file_path and os.path.exists(file_path):
                blob = bucket.blob(os.path.basename(file_path))
                blob.upload_from_filename(file_path)
                self.logger.info(f"[CLOUD] Uploaded {file_type} to GCS: {blob.public_url}")

    async def _cloud_sql_sync(self, findings: List[Dict], db_user: str, db_pass: str, db_name: str, db_host: str):
        """Sync findings to Google Cloud SQL (Postgres)"""
        import psycopg2
        conn = psycopg2.connect(
            dbname=db_name,
            user=db_user,
            password=db_pass,
            host=db_host
        )
        cursor = conn.cursor()
        for finding in findings:
            cursor.execute(
                """
                INSERT INTO findings (type, severity, description, recommendation, timestamp)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT DO NOTHING
                """,
                (
                    finding.get('type'),
                    finding.get('severity'),
                    finding.get('description'),
                    finding.get('recommendation'),
                    datetime.now().isoformat()
                )
            )
        conn.commit()
        cursor.close()
        conn.close()
        self.logger.info(f"[CLOUD] Synced findings to Cloud SQL: {db_name}@{db_host}")
    """Main orchestrator for comprehensive penetration testing"""
    
    def __init__(self, target: str, output_dir: str = None):
        self.target = target
        self.target_clean = target.replace(':', '_').replace('/', '_').replace('\\', '_')
        
        if output_dir is None:
            self.output_dir = os.path.join(os.path.expanduser("~"), "ProPentestKit")
        else:
            self.output_dir = output_dir
        
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.scan_id = f"{self.target_clean}_{self.timestamp}"
        
        # Initialize directories
        self.scans_dir = os.path.join(self.output_dir, "scans")
        self.reports_dir = os.path.join(self.output_dir, "reports")
        self.logs_dir = os.path.join(self.output_dir, "logs", "tool_logs")
        
        for directory in [self.scans_dir, self.reports_dir, self.logs_dir]:
            os.makedirs(directory, exist_ok=True)
        
        # Initialize AI agent if available
        self.ai_agent = None
        if PentestAgent:
            try:
                self.ai_agent = PentestAgent("ScanOrchestrator")
                print("[AI] AI Agent initialized")
            except Exception as e:
                print(f"[WARNING] Warning: Could not initialize AI agent: {e}")
        
        # Setup logging
        log_file = os.path.join(self.logs_dir, f"scan_{self.scan_id}.log")
        self.logger = logging.getLogger("PentestOrchestrator")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False # Prevent logs from being passed to the root logger

        # Create formatter
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')

        # File handler
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setFormatter(formatter)
        self.logger.addHandler(file_handler)

        # Stream handler for console output (UTF-8, tolerate unsupported glyphs)
        try:
            utf8_stream = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        except Exception:
            utf8_stream = sys.stdout
        stream_handler = logging.StreamHandler(utf8_stream)
        stream_handler.setFormatter(formatter)
        self.logger.addHandler(stream_handler)
        
        self.logger.info(f"[TARGET] Initialized scan orchestrator for target: {target}")
        
        # Scan results storage
        self.scan_results = {}
        self.backup_scan_results = {}
        self.vulnerabilities = []
        self.all_findings = []
    
    async def run_comprehensive_scan(self, enable_backup: bool = True, scan_intensity: str = "normal") -> Dict:
        """Run comprehensive scan suite with optional backup scan"""
        self.logger.info(f"[SCAN] Starting comprehensive scan of {self.target}")
        
        # Start engagement with AI agent
        if self.ai_agent:
            try:
                await self.ai_agent.start_engagement(self.target, "external")
                self.logger.info("[SUCCESS] AI engagement started")
            except Exception as e:
                self.logger.warning(f"AI engagement failed: {e}")
        
        # Define scan tools and their configurations
        scan_tools = {
            "nmap": {
                "primary": f"nmap -sC -sV -T4 {self.target}",
                "backup": f"nmap -sS -sV -T5 -p- {self.target}" if enable_backup else None
            },
            "masscan": {
                "primary": f"masscan -p1-65535 {self.target} --rate=1000",
                "backup": None
            },
            "nikto": {
                "primary": f"nikto -h http://{self.target}",
                "backup": None
            },
            "sqlmap": {
                "primary": f"sqlmap -u http://{self.target} --batch --output-dir={os.path.join(self.scans_dir, 'sqlmap')}",
                "backup": None
            },
            "wpscan": {
                "primary": f"wpscan --url http://{self.target} --enumerate u,vp,vt",
                "backup": None
            },
            "enum4linux": {
                "primary": f"enum4linux -a {self.target}",
                "backup": None
            },
            "hydra": {
                "primary": f"hydra -L users.txt -P passwords.txt {self.target} ssh",
                "backup": None
            },
            "nuclei": {
                "primary": f"nuclei -u http://{self.target} -severity critical,high,medium",
                "backup": f"nuclei -u http://{self.target} -t /usr/share/nuclei-templates/" if enable_backup else None
            },
            "subfinder": {
                "primary": f"subfinder -d {self.target}",
                "backup": None
            },
            "gobuster": {
                "primary": f"gobuster dir -u http://{self.target} -w C:\\SecLists\\Discovery\\Web-Content\\common.txt -x txt,php,html",
                "backup": f"gobuster dir -u http://{self.target} -w C:\\SecLists\\Discovery\\Web-Content\\big.txt" if enable_backup else None
            },
            "ffuf": {
                "primary": f"ffuf -u http://{self.target}/FUZZ -w C:\\SecLists\\Discovery\\Web-Content\\common.txt -mc 200,401,403 -ac -of json",
                "backup": None
            },
            "spiderfoot": {
                "primary": f"python spiderfoot/sfcli.py -s {self.target} -t IP_ADDRESS,INTERNETNAME -o json",
                "backup": f"python spiderfoot/sfcli.py -s {self.target} -t ALL -o json" if enable_backup else None
            }
        }
        
        # Run primary scans in parallel
        self.logger.info("[SCAN] Running primary scans...")
        primary_tasks = [
            self._execute_tool_scan(tool, config["primary"], "primary")
            for tool, config in scan_tools.items()
            if config["primary"]
        ]
        
        primary_results = await asyncio.gather(*primary_tasks, return_exceptions=True)
        
        # Process primary results
        for i, result in enumerate(primary_results):
            tool = list(scan_tools.keys())[i]
            if isinstance(result, dict) and not result.get("error"):
                self.scan_results[tool] = result
                self.logger.info(f"[SUCCESS] {tool} scan completed successfully")
            else:
                self.scan_results[tool] = {"error": str(result)}
                self.logger.error(f"[ERROR] {tool} scan failed: {result}")
        
        # Run backup scans if enabled
        if enable_backup:
            self.logger.info("[BACKUP] Running backup scans...")
            backup_tasks = [
                self._execute_tool_scan(tool, config["backup"], "backup")
                for tool, config in scan_tools.items()
                if config["backup"]
            ]
            
            if backup_tasks:
                backup_results = await asyncio.gather(*backup_tasks, return_exceptions=True)
                
                # Process backup results
                backup_tool_names = [tool for tool, config in scan_tools.items() if config["backup"]]
                for i, result in enumerate(backup_results):
                    tool = backup_tool_names[i]
                    if isinstance(result, dict) and not result.get("error"):
                        self.backup_scan_results[tool] = result
                        self.logger.info(f"[SUCCESS] {tool} backup scan completed")
                    else:
                        self.backup_scan_results[tool] = {"error": str(result)}
                        self.logger.error(f"[ERROR] {tool} backup scan failed: {result}")
        
        # Dedupe vulnerabilities before analysis/output
        self.vulnerabilities = self._dedupe_vulnerabilities(self.vulnerabilities)
        
        # Analyze results with AI if available
        ai_analysis = None
        if self.ai_agent:
            try:
                ai_analysis = await self._perform_ai_analysis()
                self.logger.info("[AI] AI analysis completed")
            except Exception as e:
                self.logger.error(f"[ERROR] AI analysis failed: {e}")
        
        # Generate all output formats
        await self._generate_all_outputs(ai_analysis)

        # Cloud sync: upload results and dashboard to GCS, sync findings to Cloud SQL
        cloud_bucket = os.getenv("GCP_BUCKET", "pentest-results-bucket")
        gcp_project = os.getenv("GCP_PROJECT", "precise-armor-472300-i8")
        db_user = os.getenv("CLOUDSQL_USER", "postgres")
        db_pass = os.getenv("CLOUDSQL_PASS", "password")
        db_name = os.getenv("CLOUDSQL_DB", "pentestdb")
        db_host = os.getenv("CLOUDSQL_HOST", "127.0.0.1")
        output_files = self._get_output_file_paths()
        await self._cloud_upload(output_files, cloud_bucket, gcp_project)
        await self._cloud_sql_sync(self.vulnerabilities, db_user, db_pass, db_name, db_host)

        # Compile final summary
        actionable_count = len([v for v in self.vulnerabilities if v.get('severity') in ['CRITICAL','HIGH','MEDIUM']])
        summary = {
            "scan_id": self.scan_id,
            "target": self.target,
            "timestamp": self.timestamp,
            "primary_scans": len([r for r in self.scan_results.values() if not r.get("error")]),
            "backup_scans": len([r for r in self.backup_scan_results.values() if not r.get("error")]),
            "total_vulnerabilities": len(self.vulnerabilities),
            "actionable_findings": actionable_count,
            "ai_analysis": ai_analysis,
            "output_files": output_files
        }

        self.logger.info(f"[FINISHED] Comprehensive scan completed for {self.target}")
        self.logger.info(f"[RESULTS] Found {len(self.vulnerabilities)} potential vulnerabilities")

        return summary
    
    async def _execute_tool_scan(self, tool: str, command: str, scan_type: str) -> Dict:
        """Execute a single tool scan"""
        if not command:
            return {"error": "No command provided"}
        
        # Create tool-specific output directory
        tool_output_dir = os.path.join(self.scans_dir, tool)
        os.makedirs(tool_output_dir, exist_ok=True)
        
        # Generate output file path
        output_file = os.path.join(tool_output_dir, f"{self.scan_id}_{scan_type}.txt")
        
        # Modify command to include output redirection
        if tool == "nmap":
            command += f" -oN \"{output_file}\""
        elif tool == "nuclei":
            command += f" -o \"{output_file}\""
        elif tool == "gobuster":
            command += f" -o \"{output_file}\""
        elif tool == "subfinder":
            command += f" -o \"{output_file}\""
        elif tool == "ffuf":
            command += f" -o \"{output_file}\""
        
        self.logger.info(f"[TOOLS] Executing {tool} ({scan_type}): {command}")
        
        try:
            # Execute command based on platform
            if platform.system() == "Windows":
                # Use PowerShell on Windows
                full_command = ["powershell", "-Command", command]
            else:
                # Use bash on Unix-like systems
                full_command = ["bash", "-c", command]
            
            # Run the command with timeout
            process = await asyncio.create_subprocess_exec(
                *full_command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=os.path.dirname(output_file)
            )
            
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=900)  # 15 minute timeout
            
            # Read output file content
            output_content = ""
            if os.path.exists(output_file):
                with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                    output_content = f.read()
            
            # Parse output for vulnerabilities
            vulnerabilities = self._parse_tool_output(tool, output_content)
            self.vulnerabilities.extend(vulnerabilities)
            
            return {
                "tool": tool,
                "scan_type": scan_type,
                "command": command,
                "output_file": output_file,
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "stdout": stdout.decode('utf-8', errors='ignore')[:1000],  # Truncate for brevity
                "stderr": stderr.decode('utf-8', errors='ignore')[:1000],
                "return_code": process.returncode,
                "success": process.returncode == 0
            }
            
        except asyncio.TimeoutError:
            return {"error": f"{tool} scan timed out after 15 minutes"}
        except Exception as e:
            return {"error": f"{tool} scan failed: {str(e)}"}
    
    def _parse_tool_output(self, tool: str, output: str) -> List[Dict]:
        """Parse tool output for vulnerabilities and findings"""
        vulnerabilities = []
        
        if tool == "nmap":
            # Parse nmap output for open ports and services
            lines = output.split('\n')
            for line in lines:
                if "/tcp open" in line or "/udp open" in line:
                    vulnerabilities.append({
                        "tool": tool,
                        "type": "open_port",
                        "severity": "INFO",
                        "description": line.strip(),
                        "recommendation": "Review service configuration and necessity"
                    })
                if "NSE:" in line or "script" in line.lower():
                    vulnerabilities.append({
                        "tool": tool,
                        "type": "script_result",
                        "severity": "MEDIUM",
                        "description": line.strip(),
                        "recommendation": "Review NSE script output for security implications"
                    })
        
        elif tool == "nuclei":
            # Parse nuclei output for vulnerabilities
            lines = output.split('\n')
            for line in lines:
                if "[critical]" in line.lower():
                    vulnerabilities.append({
                        "tool": tool,
                        "type": "critical_vulnerability",
                        "severity": "CRITICAL",
                        "description": line.strip(),
                        "recommendation": "Immediate remediation required"
                    })
                elif "[high]" in line.lower():
                    vulnerabilities.append({
                        "tool": tool,
                        "type": "high_vulnerability",
                        "severity": "HIGH",
                        "description": line.strip(),
                        "recommendation": "Priority remediation required"
                    })
                elif "[medium]" in line.lower():
                    vulnerabilities.append({
                        "tool": tool,
                        "type": "medium_vulnerability", 
                        "severity": "MEDIUM",
                        "description": line.strip(),
                        "recommendation": "Remediation recommended"
                    })
        
        elif tool == "gobuster":
            # Parse gobuster output for discovered directories
            lines = output.split('\n')
            for line in lines:
                if "Status: 200" in line or "Status: 301" in line or "Status: 302" in line:
                    vulnerabilities.append({
                        "tool": tool,
                        "type": "directory_discovery",
                        "severity": "INFO",
                        "description": line.strip(),
                        "recommendation": "Review discovered directories for sensitive information"
                    })
        
        elif tool == "subfinder":
            # Parse subfinder output for subdomains
            lines = output.split('\n')
            for line in lines:
                if line.strip() and "." in line:
                    vulnerabilities.append({
                        "tool": tool,
                        "type": "subdomain_discovery",
                        "severity": "INFO", 
                        "description": f"Subdomain found: {line.strip()}",
                        "recommendation": "Assess subdomain for additional attack surface"
                    })
        
        elif tool == "ffuf":
            # Parse ffuf JSON output for discovered paths (noise-reduced)
            try:
                data = None
                text = output.strip()
                if text.startswith('{'):
                    data = json.loads(text)
                else:
                    # Try to extract JSON block if embedded
                    start = text.find('{')
                    end = text.rfind('}')
                    if start != -1 and end != -1 and end > start:
                        data = json.loads(text[start:end+1])
                dedup = set()
                sensitive_names = {".env", ".git", ".gitignore", ".git_release", ".git-rewrite", ".bash_history", ".bashrc", ".passwd", ".mysql_history", ".sh_history", ".svn", ".svnignore", ".subversion", ".history", ".cvsignore"}
                if data and isinstance(data, dict) and 'results' in data:
                    for r in data.get('results', []):
                        url = (r.get('url') or r.get('input', {}).get('FUZZ') or '').strip()
                        status = r.get('status')
                        redirect = r.get('redirectlocation')
                        # Skip redirect-only noise unless sensitive
                        lower_url = url.lower()
                        looks_sensitive = lower_url.endswith(tuple(sensitive_names)) or "/." in lower_url or lower_url.split('/')[-1].startswith('.')
                        if status in [301, 302, 307, 308] and not looks_sensitive:
                            continue
                        # Severity heuristic
                        if status in [200, 206] and ('.env' in lower_url or '/.git' in lower_url):
                            severity = "HIGH"
                        elif status in [200, 206]:
                            severity = "MEDIUM"
                        elif status in [401, 403]:
                            severity = "LOW"
                        else:
                            severity = "INFO"
                        desc = f"{status} {url}" if url else f"Status {status}"
                        if redirect:
                            desc += f" -> {redirect}"
                        key = (desc, severity)
                        if key in dedup:
                            continue
                        dedup.add(key)
                        vulnerabilities.append({
                            "tool": tool,
                            "type": "discovered_path",
                            "description": desc,
                            "severity": severity,
                            "url": url or "",
                            "status": status
                        })
            except Exception as e:
                self.logger.warning(f"Failed to parse ffuf output: {e}")

        return vulnerabilities
    
    def _dedupe_vulnerabilities(self, vulns: List[Dict]) -> List[Dict]:
        seen = set()
        out = []
        for v in vulns:
            key = (v.get('tool'), v.get('type'), v.get('description'))
            if key not in seen:
                seen.add(key)
                out.append(v)
        return out
    
    async def _perform_ai_analysis(self, reasoning_type: str = "vulnerability_analysis") -> Dict:
        """Perform AI analysis on scan results with selectable reasoning type"""
        if not self.ai_agent:
            return {"error": "AI agent not available"}
        try:
            combined_output = ""
            for tool, result in self.scan_results.items():
                if not result.get("error"):
                    if result.get("output_file") and os.path.exists(result["output_file"]):
                        with open(result["output_file"], 'r', encoding='utf-8', errors='ignore') as f:
                            combined_output += f"\n=== {tool.upper()} OUTPUT ===\n"
                            combined_output += f.read()[:5000]
            context = {
                "scan_output": combined_output,
                "vulnerabilities": self.vulnerabilities,
                "target": self.target,
                "scan_tools": list(self.scan_results.keys())
            }
            analysis = self.ai_agent.reasoning_engine.reason(
                f"Analyze comprehensive scan results for {self.target}",
                context,
                reasoning_type
            )
            memory = Memory(
                id=f"analysis_{self.scan_id}_{reasoning_type}",
                content=f"AI {reasoning_type} of {self.target} scan results",
                context=json.dumps(analysis, default=str),
                importance=0.9,
                timestamp=datetime.now(),
                tags=["analysis", "scan", reasoning_type]
            )
            self.ai_agent.store_memory(memory)
            return analysis
        except Exception as e:
            self.logger.error(f"AI analysis failed: {e}")
            return {"error": str(e)}
    
    async def _generate_all_outputs(self, ai_analysis: Dict = None):
        """Generate all output formats"""
        # Generate JSON outputs
        await self._generate_json_outputs(ai_analysis)
        
        # Generate HTML dashboard
        await self._generate_html_dashboard(ai_analysis)
        
        # Generate summary report
        await self._generate_summary_report(ai_analysis)
    
    async def _generate_json_outputs(self, ai_analysis: Dict = None):
        """Generate JSON output files"""
        json_dir = os.path.join(self.reports_dir, "json")
        os.makedirs(json_dir, exist_ok=True)
        
        # Primary scan results
        primary_json = os.path.join(json_dir, f"scan_{self.scan_id}_primary.json")
        with open(primary_json, 'w', encoding='utf-8') as f:
            json.dump({
                "scan_id": self.scan_id,
                "target": self.target,
                "timestamp": self.timestamp,
                "scan_type": "primary",
                "results": self.scan_results,
                "vulnerabilities": self.vulnerabilities,
                "ai_analysis": ai_analysis
            }, f, indent=2, default=str)
        
        # Backup scan results
        if self.backup_scan_results:
            backup_json = os.path.join(json_dir, f"backup_scan_{self.scan_id}.json")
            with open(backup_json, 'w', encoding='utf-8') as f:
                json.dump({
                    "scan_id": self.scan_id,
                    "target": self.target,
                    "timestamp": self.timestamp,
                    "scan_type": "backup",
                    "results": self.backup_scan_results
                }, f, indent=2, default=str)
        
        self.logger.info(f"[RESULTS] JSON reports generated in {json_dir}")
    
    async def _generate_html_dashboard(self, ai_analysis: Dict = None):
        """Generate HTML dashboard with CSS and JS"""
        html_dir = os.path.join(self.reports_dir, "html")
        os.makedirs(html_dir, exist_ok=True)
        
        # Generate index.html
        await self._create_index_html(html_dir, ai_analysis)
        
        # Generate app.css
        await self._create_app_css(html_dir)
        
        # Generate main.js
        await self._create_main_js(html_dir)
        
        self.logger.info(f"[DASHBOARD] HTML dashboard generated in {html_dir}")
    
    async def _create_index_html(self, html_dir: str, ai_analysis: Dict = None):
        """Create the main HTML dashboard"""
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pentest Dashboard - {self.target}</title>
    <link rel="stylesheet" href="app.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body>
    <div class="container">
        <header class="header">
            <h1>[HUNTING] Pentest Dashboard</h1>
            <div class="target-info">
                <h2>Target: {self.target}</h2>
                <p>Scan ID: {self.scan_id}</p>
                <p>Timestamp: {self.timestamp}</p>
            </div>
        </header>
        
        <div class="dashboard-grid">
            <div class="card overview-card">
                <h3>[RESULTS] Overview</h3>
                <div class="stats-grid">
                    <div class="stat">
                        <span class="stat-number">{len(self.vulnerabilities)}</span>
                        <span class="stat-label">Total Findings</span>
                    </div>
                    <div class="stat">
                        <span class="stat-number">{len([v for v in self.vulnerabilities if v.get('severity') in ['CRITICAL', 'HIGH']])}</span>
                        <span class="stat-label">Critical/High</span>
                    </div>
                    <div class="stat">
                        <span class="stat-number">{len([v for v in self.vulnerabilities if v.get('severity') in ['CRITICAL','HIGH','MEDIUM']])}</span>
                        <span class="stat-label">Actionable</span>
                    </div>
                    <div class="stat">
                        <span class="stat-number">{len(self.scan_results)}</span>
                        <span class="stat-label">Tools Used</span>
                    </div>
                    <div class="stat">
                        <span class="stat-number">{len(self.backup_scan_results)}</span>
                        <span class="stat-label">Backup Scans</span>
                    </div>
                </div>
            </div>
            
            <div class="card chart-card">
                <h3>[RESULTS] Vulnerability Severity</h3>
                <canvas id="severityChart"></canvas>
            </div>
            
            <div class="card chart-card">
                <h3>[TOOLS] Tools Performance</h3>
                <canvas id="toolsChart"></canvas>
            </div>
            
            <div class="card findings-card">
                <h3>[WARNING] Critical Findings</h3>
                <div id="criticalFindings">
                    <!-- Populated by JavaScript -->
                </div>
            </div>
            
            {"<div class='card ai-analysis-card'><h3>[AI] AI Analysis</h3><div id='aiAnalysis'><pre>" + json.dumps(ai_analysis, indent=2, default=str) + "</pre></div></div>" if ai_analysis else ""}
            
            <div class="card tools-results-card">
                <h3>[TOOLS] Scan Results</h3>
                <div id="toolResults">
                    <!-- Populated by JavaScript -->
                </div>
            </div>
        </div>
    </div>
    
    <script>
        // Embed scan data for JavaScript
        window.scanData = {{
            vulnerabilities: {json.dumps(self.vulnerabilities, default=str)},
            scanResults: {json.dumps(self.scan_results, default=str)},
            backupResults: {json.dumps(self.backup_scan_results, default=str)},
            target: "{self.target}",
            scanId: "{self.scan_id}"
        }};
    </script>
    <script src="main.js"></script>
</body>
</html>"""
        
        with open(os.path.join(html_dir, "index.html"), 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    async def _create_app_css(self, html_dir: str):
        """Create CSS stylesheet"""
        css_content = """/* Pro Pentest Dashboard Styles */
* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
    background: linear-gradient(135deg, #0f0f0f 0%, #1a1a1a 100%);
    color: #ffffff;
    line-height: 1.6;
    min-height: 100vh;
}

.container {
    max-width: 1400px;
    margin: 0 auto;
    padding: 20px;
}

.header {
    text-align: center;
    margin-bottom: 30px;
    padding: 30px;
    background: linear-gradient(135deg, #2d3748 0%, #1a202c 100%);
    border-radius: 15px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.3);
}

.header h1 {
    font-size: 2.5em;
    margin-bottom: 10px;
    background: linear-gradient(135deg, #ff6b6b, #ee5a24);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.target-info h2 {
    color: #48bb78;
    font-size: 1.5em;
    margin-bottom: 5px;
}

.target-info p {
    color: #a0aec0;
    font-size: 0.9em;
}

.dashboard-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
    gap: 25px;
}

.card {
    background: linear-gradient(135deg, #2d3748 0%, #1a202c 100%);
    border-radius: 15px;
    padding: 25px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.2);
    border: 1px solid rgba(255, 255, 255, 0.1);
    transition: transform 0.3s ease, box-shadow 0.3s ease;
}

.card:hover {
    transform: translateY(-5px);
    box-shadow: 0 20px 40px rgba(0, 0, 0, 0.3);
}

.card h3 {
    color: #48bb78;
    margin-bottom: 20px;
    font-size: 1.3em;
    display: flex;
    align-items: center;
    gap: 10px;
}

.overview-card {
    grid-column: 1 / -1;
}

.stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 20px;
}

.stat {
    text-align: center;
    padding: 20px;
    background: rgba(255, 255, 255, 0.05);
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.1);
}

.stat-number {
    display: block;
    font-size: 2.5em;
    font-weight: bold;
    color: #ff6b6b;
    margin-bottom: 5px;
}

.stat-label {
    color: #a0aec0;
    font-size: 0.9em;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.chart-card canvas {
    max-height: 300px;
}

.findings-list {
    max-height: 400px;
    overflow-y: auto;
}

.finding-item {
    padding: 15px;
    margin-bottom: 10px;
    border-radius: 8px;
    border-left: 4px solid;
}

.finding-item.critical {
    background: rgba(255, 107, 107, 0.1);
    border-left-color: #ff6b6b;
}

.finding-item.high {
    background: rgba(255, 159, 67, 0.1);
    border-left-color: #ff9f43;
}

.finding-item.medium {
    background: rgba(255, 221, 87, 0.1);
    border-left-color: #ffdd57;
}

.finding-item.low {
    background: rgba(72, 187, 120, 0.1);
    border-left-color: #48bb78;
}

.finding-severity {
    font-weight: bold;
    text-transform: uppercase;
    font-size: 0.8em;
    padding: 2px 8px;
    border-radius: 4px;
    margin-right: 10px;
}

.severity-critical { background: #ff6b6b; color: white; }
.severity-high { background: #ff9f43; color: white; }
.severity-medium { background: #ffdd57; color: black; }
.severity-low { background: #48bb78; color: white; }

.tool-result {
    margin-bottom: 15px;
    padding: 15px;
    background: rgba(255, 255, 255, 0.05);
    border-radius: 8px;
    border: 1px solid rgba(255, 255, 255, 0.1);
}

.tool-name {
    font-weight: bold;
    color: #48bb78;
    margin-bottom: 5px;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.tool-status {
    font-size: 0.9em;
    color: #a0aec0;
}

.success { color: #48bb78; }
.error { color: #ff6b6b; }

pre {
    background: rgba(0, 0, 0, 0.3);
    padding: 15px;
    border-radius: 8px;
    overflow-x: auto;
    font-size: 0.9em;
    line-height: 1.4;
}

/* Responsive design */
@media (max-width: 768px) {
    .dashboard-grid {
        grid-template-columns: 1fr;
    }
    
    .stats-grid {
        grid-template-columns: repeat(2, 1fr);
    }
    
    .header h1 {
        font-size: 2em;
    }
}

/* Scrollbar styling */
::-webkit-scrollbar {
    width: 8px;
}

::-webkit-scrollbar-track {
    background: rgba(255, 255, 255, 0.1);
    border-radius: 4px;
}

::-webkit-scrollbar-thumb {
    background: rgba(255, 255, 255, 0.3);
    border-radius: 4px;
}

::-webkit-scrollbar-thumb:hover {
    background: rgba(255, 255, 255, 0.5);
}

/* Animation keyframes */
@keyframes fadeIn {
    from { opacity: 0; transform: translateY(20px); }
    to { opacity: 1; transform: translateY(0); }
}

.card {
    animation: fadeIn 0.6s ease-out;
}
"""
        
        with open(os.path.join(html_dir, "app.css"), 'w', encoding='utf-8') as f:
            f.write(css_content)
    
    async def _create_main_js(self, html_dir: str):
        """Create JavaScript for dashboard interactivity"""
        js_content = """// Pro Pentest Dashboard JavaScript
document.addEventListener('DOMContentLoaded', function() {
    // Initialize dashboard
    initializeDashboard();
    
    // Create charts
    createSeverityChart();
    createToolsChart();
    
    // Populate findings
    populateCriticalFindings();
    
    // Populate tool results
    populateToolResults();
});

function initializeDashboard() {
    console.log('[SCAN] Initializing Pentest Dashboard');
    console.log('Target:', window.scanData.target);
    console.log('Vulnerabilities found:', window.scanData.vulnerabilities.length);
}

function createSeverityChart() {
    const ctx = document.getElementById('severityChart').getContext('2d');
    
    // Count vulnerabilities by severity
    const severityCounts = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        INFO: 0
    };
    
    window.scanData.vulnerabilities.forEach(vuln => {
        const severity = vuln.severity || 'INFO';
        severityCounts[severity] = (severityCounts[severity] || 0) + 1;
    });
    
    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: Object.keys(severityCounts),
            datasets: [{
                data: Object.values(severityCounts),
                backgroundColor: [
                    '#ff6b6b', // CRITICAL
                    '#ff9f43', // HIGH
                    '#ffdd57', // MEDIUM
                    '#48bb78', // LOW
                    '#74b9ff'  // INFO
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#ffffff',
                        padding: 20
                    }
                }
            }
        }
    });
}

function createToolsChart() {
    const ctx = document.getElementById('toolsChart').getContext('2d');
    
    // Count findings by tool
    const toolCounts = {};
    window.scanData.vulnerabilities.forEach(vuln => {
        const tool = vuln.tool || 'unknown';
        toolCounts[tool] = (toolCounts[tool] || 0) + 1;
    });
    
    new Chart(ctx, {
        type: 'bar',
        data: {
            labels: Object.keys(toolCounts),
            datasets: [{
                label: 'Findings',
                data: Object.values(toolCounts),
                backgroundColor: '#48bb78',
                borderColor: '#48bb78',
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: {
                        color: '#ffffff'
                    }
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        color: '#a0aec0'
                    },
                    grid: {
                        color: 'rgba(255, 255, 255, 0.1)'
                    }
                },
                x: {
                    ticks: {
                        color: '#a0aec0'
                    },
                    grid: {
                        color: 'rgba(255, 255, 255, 0.1)'
                    }
                }
            }
        }
    });
}

function populateCriticalFindings() {
    const criticalContainer = document.getElementById('criticalFindings');
    
    // Filter for critical and high severity findings
    const criticalFindings = window.scanData.vulnerabilities.filter(vuln => 
        ['CRITICAL', 'HIGH'].includes(vuln.severity)
    );
    
    if (criticalFindings.length === 0) {
        criticalContainer.innerHTML = '<p style="color: #48bb78;">[SUCCESS] No critical findings detected</p>';
        return;
    }
    
    const findingsHtml = criticalFindings.slice(0, 10).map(finding => `
        <div class="finding-item ${finding.severity.toLowerCase()}">
            <span class="finding-severity severity-${finding.severity.toLowerCase()}">
                ${finding.severity}
            </span>
            <strong>${finding.description}</strong>
            ${finding.recommendation ? `<br><small style="color: #a0aec0;">[INFO] ${finding.recommendation}</small>` : ''}
        </div>
    `).join('');
    
    criticalContainer.innerHTML = findingsHtml;
}

function populateToolResults() {
    const toolsContainer = document.getElementById('toolResults');
    
    const toolsHtml = Object.entries(window.scanData.scanResults).map(([tool, result]) => {
        const isSuccess = result.success || !result.error;
        const statusClass = isSuccess ? 'success' : 'error';
        const statusText = isSuccess ? '[SUCCESS] Success' : '[ERROR] Error';
        
        return `
            <div class="tool-result">
                <div class="tool-name">${tool}</div>
                <div class="tool-status ${statusClass}">${statusText}</div>
                ${result.vulnerability_count !== undefined ? 
                    `<div style="color: #a0aec0; font-size: 0.9em;">Findings: ${result.vulnerability_count}</div>` : 
                    ''
                }
                ${result.error ? `<div style="color: #ff6b6b; font-size: 0.9em;">Error: ${result.error}</div>` : ''}
            </div>
        `;
    }).join('');
    
    toolsContainer.innerHTML = toolsHtml;
}

// Utility functions
function formatTimestamp(timestamp) {
    return new Date(timestamp).toLocaleString();
}

function getSeverityColor(severity) {
    const colors = {
        CRITICAL: '#ff6b6b',
        HIGH: '#ff9f43',
        MEDIUM: '#ffdd57',
        LOW: '#48bb78',
        INFO: '#74b9ff'
    };
    return colors[severity] || colors.INFO;
}

// Export functions for console access
window.pentestDashboard = {
    scanData: window.scanData,
    refreshCharts: function() {
        createSeverityChart();
        createToolsChart();
    },
    exportData: function() {
        const dataStr = JSON.stringify(window.scanData, null, 2);
        const dataBlob = new Blob([dataStr], {type: 'application/json'});
        const url = URL.createObjectURL(dataBlob);
        const link = document.createElement('a');
        link.href = url;
        link.download = `pentest_data_${window.scanData.scanId}.json`;
        link.click();
    }
};

console.log('[RESULTS] Dashboard JavaScript loaded successfully');
"""
        
        with open(os.path.join(html_dir, "main.js"), 'w', encoding='utf-8') as f:
            f.write(js_content)
    
    async def _generate_summary_report(self, ai_analysis: Dict = None):
        """Generate text summary report"""
        reports_dir = self.reports_dir
        summary_file = os.path.join(reports_dir, f"summary_{self.scan_id}.txt")
        
        with open(summary_file, 'w', encoding='utf-8') as f:
            f.write(f"""
[HUNTING] PENETRATION TEST SUMMARY REPORT
===============================================

Target: {self.target}
Scan ID: {self.scan_id}
Timestamp: {self.timestamp}
Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

[RESULTS] EXECUTIVE SUMMARY
--------------------
Total Findings: {len(self.vulnerabilities)}
Critical/High Risk: {len([v for v in self.vulnerabilities if v.get('severity') in ['CRITICAL', 'HIGH']])}
Tools Executed: {len(self.scan_results)}
Backup Scans: {len(self.backup_scan_results)}

[TARGET] RISK ASSESSMENT
------------------
""")
            
            # Risk summary
            severity_counts = {}
            for vuln in self.vulnerabilities:
                severity = vuln.get('severity', 'INFO')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            for severity, count in sorted(severity_counts.items(), 
                                        key=lambda x: {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}.get(x[0], 5)):
                f.write(f"{severity:>10}: {count:>3} findings\n")
            
            # AI Analysis section
            if ai_analysis and not ai_analysis.get('error'):
                f.write(f"\n[AI] AI ANALYSIS\n")
                f.write(f"--------------\n")
                f.write(f"Risk Level: {ai_analysis.get('risk_level', 'UNKNOWN')}\n")
                f.write(f"Confidence: {ai_analysis.get('confidence', 0):.1%}\n")
                
                if ai_analysis.get('recommendations'):
                    f.write(f"\nRecommendations:\n")
                    for i, rec in enumerate(ai_analysis['recommendations'], 1):
                        f.write(f"{i}. {rec}\n")
            
            # Actionable count
            actionable_count = len([v for v in self.vulnerabilities if v.get('severity') in ['CRITICAL','HIGH','MEDIUM']])
            f.write(f"\nActionable findings: {actionable_count}\n")
            
            # Top findings
            critical_findings = [v for v in self.vulnerabilities if v.get('severity') in ['CRITICAL', 'HIGH']]
            if critical_findings:
                f.write(f"\n[WARNING] CRITICAL/HIGH FINDINGS\n")
                f.write(f"-------------------------\n")
                for i, finding in enumerate(critical_findings[:10], 1):
                    f.write(f"\n{i}. {finding.get('severity', 'UNKNOWN')} - {finding.get('description', 'No description')}\n")
                    if finding.get('recommendation'):
                        f.write(f"   [INFO] {finding['recommendation']}\n")
            
            # Tool results
            f.write(f"\n[TOOLS] TOOL EXECUTION RESULTS\n")
            f.write(f"-------------------------\n")
            for tool, result in self.scan_results.items():
                status = "[SUCCESS] SUCCESS" if result.get('success') else "[ERROR] FAILED"
                f.write(f"{tool.upper():>12}: {status}\n")
                if result.get('error'):
                    f.write(f"                Error: {result['error']}\n")
        
        self.logger.info(f"[RESULTS] Summary report generated: {summary_file}")
    
    def _get_output_file_paths(self) -> Dict:
        """Get paths to all generated output files"""
        return {
            "html_dashboard": os.path.join(self.reports_dir, "html", "index.html"),
            "json_primary": os.path.join(self.reports_dir, "json", f"scan_{self.scan_id}_primary.json"),
            "json_backup": os.path.join(self.reports_dir, "json", f"backup_scan_{self.scan_id}.json"),
            "summary_report": os.path.join(self.reports_dir, f"summary_{self.scan_id}.txt"),
            "scan_outputs": {
                tool: result.get("output_file")
                for tool, result in self.scan_results.items()
                if result.get("output_file")
            }
        }

async def main():
    """Main entry point for the scan orchestrator"""
    parser = argparse.ArgumentParser(description="Pro Pentest Kit - Comprehensive Scanner")
    parser.add_argument("target", help="Target to scan (domain/IP)")
    parser.add_argument("--no-backup", action="store_true", help="Disable backup scans")
    parser.add_argument("--intensity", choices=["light", "normal", "aggressive"], 
                       default="normal", help="Scan intensity level")
    parser.add_argument("--output-dir", help="Custom output directory")
    
    args = parser.parse_args()
    
    print("[SCAN] Pro Pentest Kit - Comprehensive Scanner")
    print("=" * 50)
    print(f"[TARGET] Target: {args.target}")
    print(f"[INTENSITY] Intensity: {args.intensity}")
    print(f"[BACKUP] Backup scans: {'Disabled' if args.no_backup else 'Enabled'}")
    print("=" * 50)
    
    # Initialize orchestrator
    orchestrator = PentestOrchestrator(args.target, args.output_dir)
    
    try:
        # Run comprehensive scan
        results = await orchestrator.run_comprehensive_scan(
            enable_backup=not args.no_backup,
            scan_intensity=args.intensity
        )
        
        print("\n" + "=" * 50)
        print("[FINISHED] SCAN COMPLETED")
        print("=" * 50)
        print(f"[RESULTS] Total findings (signals): {results['total_vulnerabilities']}")
        print(f"[ACTIONABLE] Actionable findings: {results['actionable_findings']}")
        print(f"[TOOLS] Primary scans completed: {results['primary_scans']}")
        print(f"[BACKUP] Backup scans completed: {results['backup_scans']}")
        
        # Display output file locations
        print(f"\n[RESULTS] Output files generated:")
        for file_type, file_path in results['output_files'].items():
            if file_path and not isinstance(file_path, dict):
                print(f"   {file_type}: {file_path}")
        
        print(f"\n[DASHBOARD] Open HTML dashboard: {results['output_files']['html_dashboard']}")
        print("[COMPLETE] Scan complete! Happy hunting!")
        
        return 0
        
    except KeyboardInterrupt:
        print("\n[WARNING] Scan interrupted by user")
        return 1
    except Exception as e:
        print(f"\n[ERROR] Scan failed: {str(e)}")
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())